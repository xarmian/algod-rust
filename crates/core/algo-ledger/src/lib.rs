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

pub mod account_manager;
pub mod acctupdates_stats;
pub mod agreement_bridge;
pub mod agreement_key_manager;
pub mod apply;
pub mod apply_stall;
pub mod apply_stateproof;
pub mod archive_replay;
pub mod avm_context;
pub mod block_entry;
pub mod block_header;
pub mod catchpoint;
pub mod catchup_service;
pub mod check_dup;
pub mod delta_cache;
pub mod erasable_db;
pub mod eval_compare;
pub mod eval_delta;
pub mod follow_timing;
pub mod genesis;
mod go_scan;
pub mod heartbeat;
pub mod heartbeat_builder;
mod history;
pub mod knock_index;
pub mod lease;
pub mod locked_base;
pub mod merkle_cache;
pub mod merkle_committer;
pub mod merkle_page;
pub mod merkle_trie;
pub mod params;
pub mod participation;
pub mod pending_overlay;
#[cfg(test)]
mod pending_overlay_differential_test;
pub mod proposal_eval;
pub mod proposal_validator;
pub(crate) mod read_cache;
pub mod read_pool;
pub(crate) mod recording_store;
pub mod rewards;
pub mod round_delta;
pub mod shadow_execute;
pub mod simulation;
pub mod sqlite;
pub mod state;
pub mod state_delta;
pub mod stateproof_message;
pub mod stateproof_worker;
pub mod store_trait;
#[cfg(test)]
mod store_wrappers_test;
pub mod sync;
pub mod sync_timer;
pub mod trie_hash;
pub mod txn_group_delta_tracer;
pub mod txtail_cache;
pub mod undo_journal;
pub mod voters;
pub mod voters_tracker;

pub use apply::{
    apply_acfg, apply_afrz, apply_axfer, apply_block, apply_block_capturing_apply_data,
    apply_block_validating, apply_block_with_comparison, apply_block_with_delta,
    apply_block_with_delta_mode, apply_block_with_mode,
    apply_generated_block_capturing_apply_data_with_delta, apply_keyreg, apply_pay,
    apply_transaction, apply_transaction_with_budget, ApplyContext, ApplyData, ApplyMode,
    BoxBudgetState, GroupCreatedResources, GroupEffects, GroupInfo, InnerApplyData, MoveContext,
};
pub use archive_replay::{replay_archived_tail, ArchiveReplay};
pub use avm_context::{type_enum, GroupTxidCache, LedgerAvmContext, LedgerHeaders};
pub use block_header::{
    compute_load, make_next_block_header, next_block_protocol, next_bonus, next_congestion_tax,
};
pub use eval_compare::{EvalDeltaMismatchDetail, EvalDeltaStats, FieldMismatch};
pub use eval_delta::{parse_eval_delta, DeltaAction, EvalDelta, ValueDelta};
pub use genesis::{
    make_genesis_block, parse_genesis_json, populate_store, read_genesis_text,
    seed_account_totals_from_genesis, GenesisAllocation, GenesisJson,
};
pub use heartbeat::{
    bits_match, find_challenge, last_seen, needs_heartbeat, Challenge, ChallengePeriod,
    HeaderProvider, StoreHeaderProvider,
};
pub use heartbeat_builder::{
    accepting_sender, build_heartbeat_transaction, sign_heartbeat_proof, HeartbeatParams,
    HB_LIFETIME,
};
pub use lease::LeaseTable;
pub use params::min_balance;
pub use read_pool::{LazyReadPool, LedgerReadPool, PoolRead, PoolReader, ResourceReads};
pub use rewards::{
    apply_rewards, compute_pending_rewards, next_rewards_state, normalized_online_balance,
    RewardsState, REWARD_UNITS,
};
pub use sqlite::{
    block_path_for_prefix, derive_ledger_prefix, ledger_exists, open_ledger_connection,
    open_ledger_connection_with_sync_mode, remove_ledger_files, tracker_path_for_prefix,
    wait_for_pending_catchpoint_export_off_lock, CrossFileState, ReadSnapshot, SqliteLedger,
    BLOCK_SUFFIX, TRACKER_SUFFIX,
};
pub use state::{schema_min_balance, LedgerState, StateSnapshot};
pub use stateproof_worker::{
    is_eligible_signing_round, meets_broadcast_policy, next_state_proof_round,
    online_provers_threshold, sign_state_proof_message, InsertSigError, SigCollector, SigFromAddr,
    StateProofSigningKey, PROVERS_CACHE_LENGTH,
};
pub use store_trait::LedgerStore;
pub use txn_group_delta_tracer::{
    GroupDeltaTracer, TracedEval, TxnGroupDelta, TxnGroupDeltaTracer,
};
pub use voters_tracker::{
    expected_voters_tracking, prune_voters_snapshots, record_voters_snapshot,
};

pub use delta_cache::{DeltaCache, DEFAULT_WINDOW_SIZE};

pub use account_manager::AccountManager;
pub use agreement_bridge::AgreementLedgerBridge;
pub use agreement_key_manager::AgreementKeyManagerBridge;
pub use apply_stall::{ApplyStall, ApplyStallTracker, StallTransition};
pub use catchup_service::{
    BlockFetcher, CatchupConfig, CatchupLedger, CatchupService, FetchError, FetchVerdict,
    FetchedBlockCert, InitialSyncHook,
};
pub use proposal_validator::{agreement_block_validator_with_cache, LedgerValidator};
pub use state_delta::{
    AccountBaseData, AccountDeltas, AccountTotals, AlgoCount, AppLocalStateDelta, AppParamsDelta,
    AppResourceRecord, AssetHoldingDelta, AssetParamsDelta, AssetResourceRecord, BalanceRecord,
    IncludedTransactions, KvValueDelta, LedgercoreAccountData, ModifiedCreatable, StateDelta,
    StateDeltaSubset, Txlease, VotingData,
};
pub use sync_timer::SyncTimer;

#[cfg(test)]
mod empty_account_tests;
