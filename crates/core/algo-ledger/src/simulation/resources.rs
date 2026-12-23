// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The resources that a simulation with `allow_unnamed_resources` lets the
//! programs of a group use though the group does not name them, within what
//! the group could still have named (go's `ledger/simulation/resources.go`).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use algo_types::{Address, ConsensusParams, SignedTransaction, Transaction};

use super::trace::UnnamedResourcesAccessed;

/// From this version on the account of an available application is available.
const APP_ADDRESS_AVAILABLE_VERSION: u8 = 7;

/// How much more a transaction or a group could name.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Limits {
    pub max_accounts: usize,
    pub max_assets: usize,
    pub max_apps: usize,
    pub max_boxes: usize,
    /// References of any kind.
    pub max_total_refs: usize,
    /// Asset holdings and local states.
    pub max_cross_product_references: usize,
}

/// A box that the group did not name.
#[derive(Debug, Clone, Copy)]
struct BoxStat {
    /// Its size before the group.
    read_size: u64,
    /// Whether its application was created in the group.
    new_app: bool,
}

/// go's `ResourceTracker`: what a transaction or the group uses unnamed.
#[derive(Debug, Default)]
struct ResourceTracker {
    limits: Limits,
    accounts: BTreeSet<Address>,
    assets: BTreeSet<u64>,
    apps: BTreeSet<u64>,
    boxes: BTreeMap<(u64, Vec<u8>), BoxStat>,
    asset_holdings: BTreeSet<(Address, u64)>,
    app_locals: BTreeSet<(Address, u64)>,
    /// Box references without a name, needed only for their I/O budget.
    empty_box_refs: usize,
    /// The most bytes of boxes that were dirty at one time.
    max_write_budget: u64,
    /// What the named references allow to read beyond what they read.
    initial_read_surplus: i64,
    /// What reading the programs of large unnamed applications takes.
    app_read_budget: BTreeMap<u64, u64>,
}

impl ResourceTracker {
    /// What `txn` could name besides: nothing if it calls no application.
    fn of_txn(txn: &Transaction, p: &ConsensusParams) -> Self {
        if txn.txn_type != "appl" {
            return Self::default();
        }
        let accounts = txn.accounts.as_ref().map_or(0, Vec::len);
        let assets = txn.foreign_assets.as_ref().map_or(0, Vec::len);
        let apps = txn.foreign_apps.as_ref().map_or(0, Vec::len);
        let boxes = txn.boxes.as_ref().map_or(0, Vec::len);
        let limits = Limits {
            // An application makes its account available: an unknown account
            // may be one of those.
            max_accounts: (p.max_app_txn_accounts + p.max_app_txn_foreign_apps)
                .saturating_sub(accounts + apps),
            max_assets: p.max_app_txn_foreign_assets.saturating_sub(assets),
            max_apps: p.max_app_txn_foreign_apps.saturating_sub(apps),
            max_boxes: p.max_app_box_references.saturating_sub(boxes),
            max_total_refs: p
                .max_app_total_txn_references
                .saturating_sub(accounts + assets + apps + boxes),
            max_cross_product_references: 0,
        };
        Self {
            limits,
            ..Self::default()
        }
    }

    /// What a group of `txns` could name besides, if it were filled up with
    /// calls of applications that name nothing.
    fn of_group(txns: &[Self], non_app_calls: usize, p: &ConsensusParams) -> Self {
        let unused = p.max_tx_group_size.saturating_sub(txns.len());
        // Of one call with all the foreign applications it can have: every
        // application with every account, but not with the application's own
        // and not the called one with the sender.
        let cross_products = p.max_app_txn_foreign_apps * (p.max_app_txn_foreign_apps + 2);
        let mut limits = Limits {
            max_accounts: unused * (p.max_app_txn_accounts + p.max_app_txn_foreign_apps),
            max_assets: unused * p.max_app_txn_foreign_assets,
            max_apps: unused * p.max_app_txn_foreign_apps,
            max_boxes: unused * p.max_app_box_references,
            max_total_refs: unused * p.max_app_total_txn_references,
            max_cross_product_references: cross_products
                * p.max_tx_group_size.saturating_sub(non_app_calls),
        };
        for txn in txns {
            limits.max_accounts += txn.limits.max_accounts;
            limits.max_assets += txn.limits.max_assets;
            limits.max_apps += txn.limits.max_apps;
            limits.max_boxes += txn.limits.max_boxes;
            limits.max_total_refs += txn.limits.max_total_refs;
        }
        Self {
            limits,
            ..Self::default()
        }
    }

    fn box_count(&self) -> usize {
        self.boxes.len() + self.empty_box_refs
    }

    fn ref_count(&self) -> usize {
        self.accounts.len() + self.assets.len() + self.apps.len() + self.box_count()
    }

    /// Whether one reference more is possible.
    fn has_room(&self) -> bool {
        self.ref_count() < self.limits.max_total_refs
    }

    fn has_account(&self, account: &Address, version: u8) -> bool {
        self.accounts.contains(account)
            || version >= APP_ADDRESS_AVAILABLE_VERSION
                && self.apps.iter().any(|&app| app_account(app) == *account)
    }

    fn add_account(&mut self, account: Address) -> bool {
        let ok = self.accounts.len() < self.limits.max_accounts && self.has_room();
        ok && self.accounts.insert(account)
    }

    /// Takes the room of an account that a transaction uses alone.
    fn remove_account_slot(&mut self) -> bool {
        let ok = self.accounts.len() < self.limits.max_accounts && self.has_room();
        if ok {
            self.limits.max_accounts -= 1;
            self.limits.max_total_refs -= 1;
        }
        ok
    }

    fn add_asset(&mut self, asset: u64) -> bool {
        let ok = self.assets.len() < self.limits.max_assets && self.has_room();
        ok && self.assets.insert(asset)
    }

    fn remove_asset_slot(&mut self) -> bool {
        let ok = self.assets.len() < self.limits.max_assets && self.has_room();
        if ok {
            self.limits.max_assets -= 1;
            self.limits.max_total_refs -= 1;
        }
        ok
    }

    fn add_app(&mut self, app: u64, version: u8) -> bool {
        if self.apps.len() >= self.limits.max_apps {
            return false;
        }
        if version >= APP_ADDRESS_AVAILABLE_VERSION {
            // The application makes it available.
            self.accounts.remove(&app_account(app));
        }
        self.has_room() && self.apps.insert(app)
    }

    fn remove_app_slot(&mut self) -> bool {
        let ok = self.apps.len() < self.limits.max_apps && self.has_room();
        if ok {
            self.limits.max_apps -= 1;
            self.limits.max_total_refs -= 1;
            self.limits.max_accounts = self.limits.max_accounts.saturating_sub(1);
        }
        ok
    }

    fn add_box(&mut self, key: (u64, Vec<u8>), stat: BoxStat, bytes_per_ref: u64) -> bool {
        self.boxes.insert(key.clone(), stat);
        let ok = self.reconcile_read_budget(bytes_per_ref, true);
        if !ok {
            self.boxes.remove(&key);
        }
        ok
    }

    /// Adds the empty references that `bytes` more of I/O budget take.
    fn add_empty_refs(&mut self, bytes: u64, bytes_per_ref: u64) -> bool {
        let Ok(refs) = usize::try_from(bytes.div_ceil(bytes_per_ref)) else {
            return false;
        };
        let boxes = self.limits.max_boxes.checked_sub(self.box_count());
        let total = self.limits.max_total_refs.checked_sub(self.ref_count());
        let ok = boxes.is_some_and(|room| refs <= room) && total.is_some_and(|room| refs <= room);
        if ok {
            self.empty_box_refs += refs;
        }
        ok
    }

    /// Notes what the named references allow to read beyond what they read.
    fn io_surplus(&mut self, amount: i64, bytes_per_ref: u64) -> bool {
        self.initial_read_surplus = amount;
        amount > 0 || self.add_empty_refs(amount.unsigned_abs(), bytes_per_ref)
    }

    /// Makes room for `used` dirty bytes, `named` of which the named
    /// references allow.
    fn reconcile_write_budget(&mut self, used: u64, named: u64, bytes_per_ref: u64) -> bool {
        let over = used.saturating_sub(named + self.box_io_budget(bytes_per_ref));
        if over > 0 && !self.add_empty_refs(over, bytes_per_ref) {
            return false;
        }
        self.max_write_budget = self.max_write_budget.max(used);
        true
    }

    fn box_io_budget(&self, bytes_per_ref: u64) -> u64 {
        self.box_count() as u64 * bytes_per_ref
    }

    fn reconcile_read_budget(&mut self, bytes_per_ref: u64, can_remove_empty_ref: bool) -> bool {
        let boxes = self.boxes.values().map(|b| b.read_size);
        let used = boxes
            .chain(self.app_read_budget.values().copied())
            .fold(0, u64::saturating_add);
        let mut budget = self
            .box_io_budget(bytes_per_ref)
            .saturating_add_signed(self.initial_read_surplus);
        if can_remove_empty_ref
            && self.empty_box_refs > 0
            && budget.saturating_sub(used) >= bytes_per_ref
            && budget.saturating_sub(self.max_write_budget) >= bytes_per_ref
        {
            // The box brings the budget that an empty reference was for.
            self.empty_box_refs -= 1;
            budget -= bytes_per_ref;
        }
        if self.box_count() > self.limits.max_boxes || self.ref_count() > self.limits.max_total_refs
        {
            return false;
        }
        used <= budget || self.add_empty_refs(used - budget, bytes_per_ref)
    }

    fn has_cross_product_room(&self) -> bool {
        self.asset_holdings.len() + self.app_locals.len() < self.limits.max_cross_product_references
    }

    fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.assets.is_empty()
            && self.apps.is_empty()
            && self.boxes.is_empty()
            && self.asset_holdings.is_empty()
            && self.app_locals.is_empty()
    }

    /// What is reported, if there is anything. A box of an application that
    /// the group creates has no name to use later: an empty reference stands
    /// for it (go's `Simplify`).
    fn report(&self) -> Option<UnnamedResourcesAccessed> {
        let of_new_apps = self.boxes.values().filter(|b| b.new_app).count();
        let named = self.boxes.iter().filter(|(_, b)| !b.new_app);
        let limits = self.limits;
        let report = UnnamedResourcesAccessed {
            accounts: self.accounts.clone(),
            assets: self.assets.clone(),
            apps: self.apps.clone(),
            boxes: named.map(|(key, _)| key.clone()).collect(),
            asset_holdings: self.asset_holdings.clone(),
            app_locals: self.app_locals.clone(),
            num_empty_box_refs: self.empty_box_refs + of_new_apps,
            max_accounts: limits.max_accounts,
            max_assets: limits.max_assets,
            max_apps: limits.max_apps,
            max_boxes: limits.max_boxes,
            max_total_refs: limits.max_total_refs,
            max_cross_product_references: limits.max_cross_product_references,
        };
        let any = !self.is_empty() || report.num_empty_box_refs != 0;
        any.then_some(report)
    }
}

fn app_account(app: u64) -> Address {
    Address(crate::avm_context::app_address(app))
}

/// Who asks for a resource: the program that began last, even after it has
/// returned to the one that called it.
#[derive(Debug, Clone, Copy, Default)]
struct Caller {
    /// The transaction of the group that runs the program, however deep.
    txn_index: usize,
    /// The version of the program.
    version: u8,
    /// Whether the program or one that called it shares its resources with the
    /// group. If not, they are those of the transaction only.
    global_sharing: bool,
}

/// go's `groupResourceTracker`, with its `resourcePolicy`.
#[derive(Debug)]
pub struct GroupResourceTracker {
    global: ResourceTracker,
    /// What each transaction uses alone.
    local: Vec<ResourceTracker>,
    /// The box references that the group has.
    starting_boxes: u64,
    caller: Caller,
}

impl GroupResourceTracker {
    pub fn new(group: &[SignedTransaction], consensus: &ConsensusParams) -> Self {
        let of_txn = |stx: &SignedTransaction| ResourceTracker::of_txn(&stx.txn, consensus);
        let local: Vec<_> = group.iter().map(of_txn).collect();
        let non_app_calls = group.iter().filter(|s| s.txn.txn_type != "appl").count();
        let boxes = |stx: &SignedTransaction| stx.txn.boxes.as_ref().map_or(0, Vec::len) as u64;
        Self {
            global: ResourceTracker::of_group(&local, non_app_calls, consensus),
            local,
            starting_boxes: group.iter().map(boxes).sum(),
            caller: Caller::default(),
        }
    }

    /// A group that names nothing and all of whose programs share resources.
    #[cfg(test)]
    pub(crate) fn with_limits(limits: Limits) -> Self {
        Self {
            global: ResourceTracker {
                limits,
                ..Default::default()
            },
            local: Vec::new(),
            starting_boxes: 0,
            caller: Caller {
                global_sharing: true,
                ..Default::default()
            },
        }
    }

    /// The transaction `index` of the group begins.
    pub(crate) fn begin_txn(&mut self, index: usize) {
        self.caller.txn_index = index;
    }

    /// A program begins, of the transaction or called by its programs.
    pub(crate) fn begin_program(&mut self, version: u8, global_sharing: bool) {
        self.caller.version = version;
        self.caller.global_sharing = global_sharing;
    }

    /// The resources of the group, and those of each transaction.
    pub fn reports(
        &self,
    ) -> (
        Option<UnnamedResourcesAccessed>,
        Vec<Option<UnnamedResourcesAccessed>>,
    ) {
        let local = self.local.iter().map(ResourceTracker::report);
        (self.global.report(), local.collect())
    }

    /// Whether what `caller` sees has a resource.
    fn sees(&self, has: impl Fn(&ResourceTracker) -> bool) -> bool {
        let caller = self.caller;
        if caller.global_sharing {
            return self.local.iter().any(&has) || has(&self.global);
        }
        has(&self.local[caller.txn_index])
    }

    pub(crate) fn available_account(&mut self, account: Address) -> bool {
        let caller = self.caller;
        if self.sees(|r| r.has_account(&account, caller.version)) {
            return true;
        }
        if caller.global_sharing {
            return self.global.add_account(account);
        }
        let local = &mut self.local[caller.txn_index];
        if !local.add_account(account) {
            return false;
        }
        if self.global.accounts.remove(&account) {
            // Listed for the transaction, it need not be for the group.
            self.global.limits.max_accounts += 1;
            self.global.limits.max_total_refs += 1;
        }
        let ok = self.global.remove_account_slot();
        if !ok {
            local.accounts.remove(&account);
        }
        ok
    }

    pub(crate) fn available_asset(&mut self, asset: u64) -> bool {
        let caller = self.caller;
        if self.sees(|r| r.assets.contains(&asset)) {
            return true;
        }
        if caller.global_sharing {
            return self.global.add_asset(asset);
        }
        let local = &mut self.local[caller.txn_index];
        if !local.add_asset(asset) {
            return false;
        }
        if self.global.assets.remove(&asset) {
            self.global.limits.max_assets += 1;
            self.global.limits.max_total_refs += 1;
        }
        let ok = self.global.remove_asset_slot();
        if !ok {
            local.assets.remove(&asset);
        }
        ok
    }

    /// `large_program_bytes` gives what reading the application's programs
    /// takes of the budget for boxes.
    pub(crate) fn available_app(
        &mut self,
        app: u64,
        large_program_bytes: impl FnOnce() -> u64,
        bytes_per_ref: u64,
    ) -> bool {
        if self.sees(|r| r.apps.contains(&app)) {
            return true;
        }
        let empty_box_refs = self.global.empty_box_refs;
        let mut charged = false;
        if let Entry::Vacant(entry) = self.global.app_read_budget.entry(app) {
            let bytes = large_program_bytes();
            if bytes > 0 {
                entry.insert(bytes);
                charged = true;
            }
        }
        let ok = (!charged || self.global.reconcile_read_budget(bytes_per_ref, false))
            && self.add_app(app);
        if !ok && charged {
            self.global.app_read_budget.remove(&app);
            self.global.empty_box_refs = empty_box_refs;
        }
        ok
    }

    fn add_app(&mut self, app: u64) -> bool {
        let caller = self.caller;
        if caller.global_sharing {
            return self.global.add_app(app, caller.version);
        }
        let local = &mut self.local[caller.txn_index];
        if !local.add_app(app, caller.version) {
            return false;
        }
        if self.global.apps.remove(&app) {
            self.global.limits.max_apps += 1;
            self.global.limits.max_total_refs += 1;
        }
        let ok = self.global.remove_app_slot();
        if !ok {
            local.apps.remove(&app);
        }
        ok
    }

    // Boxes, holdings and local states are the group's, whoever asks.

    pub(crate) fn allows_holding(&mut self, account: Address, asset: u64) -> bool {
        self.global.asset_holdings.contains(&(account, asset))
            || self.global.has_cross_product_room()
                && self.global.asset_holdings.insert((account, asset))
    }

    pub(crate) fn allows_local(&mut self, account: Address, app: u64) -> bool {
        // That of an application's own account is always available.
        app_account(app) == account
            || self.global.app_locals.contains(&(account, app))
            || self.global.has_cross_product_room() && self.global.app_locals.insert((account, app))
    }

    pub(crate) fn available_box(
        &mut self,
        app: u64,
        name: &[u8],
        new_app: bool,
        read_size: u64,
        bytes_per_ref: u64,
    ) -> bool {
        let key = (app, name.to_vec());
        let stat = BoxStat { read_size, new_app };
        self.global.boxes.contains_key(&key) || self.global.add_box(key, stat, bytes_per_ref)
    }

    /// Notes what the named references allow to read beyond what they read;
    /// if that is negative, adds empty ones for it.
    pub(crate) fn io_surplus(&mut self, amount: i64, bytes_per_ref: u64) -> bool {
        self.global.io_surplus(amount, bytes_per_ref)
    }

    /// Adds the empty references that `used` dirty bytes take.
    pub(crate) fn reconcile_write_budget(&mut self, used: u64, bytes_per_ref: u64) -> bool {
        let named = self.starting_boxes * bytes_per_ref;
        self.global
            .reconcile_write_budget(used, named, bytes_per_ref)
    }

    /// The bytes that the boxes of the group may have at most, with every
    /// reference it could still get.
    pub(crate) fn max_possible_io_budget(&self, bytes_per_ref: u64) -> u64 {
        let g = &self.global;
        let refs = g.accounts.len() + g.assets.len() + g.apps.len();
        let boxes = g
            .limits
            .max_boxes
            .min(g.limits.max_total_refs.saturating_sub(refs));
        (self.starting_boxes + boxes as u64).saturating_mul(bytes_per_ref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group of `n` calls of an application, each of which could name 4
    /// resources of any kind.
    fn group_of(n: usize) -> GroupResourceTracker {
        let consensus = ConsensusParams {
            max_tx_group_size: n,
            max_app_txn_accounts: 4,
            max_app_txn_foreign_apps: 4,
            max_app_txn_foreign_assets: 4,
            max_app_box_references: 4,
            max_app_total_txn_references: 20,
            ..Default::default()
        };
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        GroupResourceTracker::new(&vec![call; n], &consensus)
    }

    /// go's `TestAppAccounts`.
    #[test]
    fn app_makes_its_account_available() {
        let app = 12345;
        for sharing in [false, true] {
            // Before version 7 an application does not.
            for (version, both) in [(6, 2), (7, 1), (9, 1)] {
                let mut t = group_of(1);
                t.begin_program(version, sharing);
                assert!(t.available_account(app_account(app)));
                assert!(t.available_app(app, || 0, 1));
                assert!(t.available_account(app_account(app)));
                let (group, txns) = t.reports();
                let (some, none) = if sharing {
                    (group, txns[0].clone())
                } else {
                    (txns[0].clone(), group)
                };
                let some = some.unwrap();
                assert_eq!(none, None);
                assert_eq!(some.accounts.len() + some.apps.len(), both);
            }
        }
    }

    /// go's `TestGlobalVsLocalResources`: what a transaction uses without
    /// sharing is its own, and no longer the group's.
    fn moves_from_group_to_transaction(
        available: impl Fn(&mut GroupResourceTracker, u8) -> bool,
        listed: impl Fn(&UnnamedResourcesAccessed) -> Vec<u8>,
    ) {
        let mut t = group_of(3);
        let mut uses = |txn, sharing, resource, group: &[u8], own: [&[u8]; 3]| {
            t.begin_txn(txn);
            t.begin_program(8, sharing);
            assert!(available(&mut t, resource));
            let (of_group, of_txns) = t.reports();
            let listed = |r: Option<UnnamedResourcesAccessed>| r.as_ref().map_or(vec![], &listed);
            assert_eq!(listed(of_group), group);
            assert_eq!(of_txns.into_iter().map(listed).collect::<Vec<_>>(), own);
        };
        uses(0, false, 1, &[], [&[1], &[], &[]]);
        // A program that shares sees what others use alone.
        uses(1, true, 1, &[], [&[1], &[], &[]]);
        uses(1, true, 2, &[2], [&[1], &[], &[]]);
        // One that does not share sees neither.
        uses(2, false, 1, &[2], [&[1], &[], &[1]]);
        uses(2, false, 2, &[], [&[1], &[], &[1, 2]]);
    }

    #[test]
    fn accounts_move_from_group_to_transaction() {
        moves_from_group_to_transaction(
            |t, n| t.available_account(Address([n; 32])),
            |r| r.accounts.iter().map(|a| a.0[0]).collect(),
        );
    }

    #[test]
    fn assets_move_from_group_to_transaction() {
        moves_from_group_to_transaction(
            |t, n| t.available_asset(n.into()),
            |r| r.assets.iter().map(|&id| id as u8).collect(),
        );
    }

    #[test]
    fn apps_move_from_group_to_transaction() {
        moves_from_group_to_transaction(
            |t, n| t.available_app(n.into(), || 0, 1),
            |r| r.apps.iter().map(|&id| id as u8).collect(),
        );
    }
}
