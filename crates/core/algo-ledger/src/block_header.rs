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

//! Construction of the next block's header — the Rust analogue of
//! go-algorand's `bookkeeping.MakeBlock(prev)` (`data/bookkeeping/block.go`).
//!
//! A fresh block evaluator starts from the *next* round's header skeleton:
//! `round = prev.round + 1`, `branch = prev.Hash()`, an advanced rewards state,
//! a clamped timestamp, and an advanced upgrade vote/state (see
//! [`process_upgrade_params`]). The seed, proposer, payset and txn commitments
//! are filled later (the seed and proposer by the producer/agreement, the
//! payset and commitments by the evaluator when it assembles transactions).
//!
//! Scope vs go: this ports go's default upgrade-proposal/vote decision
//! algorithm (`ProcessUpgradeParams` + `UpgradeState.applyUpgradeVote`)
//! faithfully, including `ApprovedUpgrades`/`UpgradeVoteRounds`/
//! `UpgradeThreshold`/wait-rounds bounds (`ConsensusParams`, see
//! `algo_types::consensus`). Every block proposer in go casts the *same*
//! default vote (propose when nothing is pending and a newer approved version
//! exists; otherwise approve iff the local build still approves the pending
//! target) — there is no separate "non-proposer" vote policy to model, which
//! matters here because algod-rust is always the sole proposer for its own
//! chain (issue #681).

use algo_codec::{compute_block_header_digest, compute_block_header_digest_512};
use algo_error::AlgoError;
use algo_types::consensus::consensus_params_for_version;
use algo_types::{Address, BlockHeader, ConsensusParams, Digest, Round};
use algo_validate::fee::format_micro_algos;

use crate::rewards::RewardsState;

/// The upgrade-state fields carried on a block header, resolved for the next
/// round. Mirrors go's `UpgradeState`.
#[derive(Clone, PartialEq, Eq)]
struct NextUpgradeState {
    current_protocol: String,
    next_protocol: String,
    next_protocol_approvals: u64,
    next_protocol_vote_before: Round,
    next_protocol_switch_on: Round,
}

impl NextUpgradeState {
    fn of(header: &BlockHeader) -> Self {
        Self {
            current_protocol: header.current_protocol.clone(),
            next_protocol: header.next_protocol.clone(),
            next_protocol_approvals: header.next_protocol_approvals,
            next_protocol_vote_before: header.next_protocol_vote_before,
            next_protocol_switch_on: header.next_protocol_switch_on,
        }
    }
}

/// As go prints an `UpgradeState` with `%v`.
impl std::fmt::Display for NextUpgradeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{{} {} {} {} {}}}",
            self.current_protocol,
            self.next_protocol,
            self.next_protocol_approvals,
            self.next_protocol_vote_before.0,
            self.next_protocol_switch_on.0
        )
    }
}

/// The upgrade-vote fields cast on the new block header. Mirrors go's
/// `UpgradeVote`.
struct NextUpgradeVote {
    upgrade_propose: String,
    upgrade_delay: u64,
    upgrade_approve: bool,
}

/// Port of go's `UpgradeState.applyUpgradeVote(r, vote)`
/// (`data/bookkeeping/block.go`): given the previous block's `UpgradeState`
/// and this block's `UpgradeVote`, compute the `UpgradeState` for the block at
/// round `r`. `params` are `config.Consensus[s.CurrentProtocol]` — the
/// *previous* (not yet switched) protocol's parameters, exactly as go looks
/// them up.
///
/// Returns an error exactly where go's `applyUpgradeVote` does: a new
/// proposal while one is already pending, a proposed delay outside
/// `[MinUpgradeWaitRounds, MaxUpgradeWaitRounds]`, a nonzero delay without a
/// proposal, or an approval with no pending proposal / past its deadline.
/// These are all invariants of a *self-consistent* vote — reachable only from
/// a malformed externally-produced block, never from
/// [`process_upgrade_params`]'s own vote construction.
fn apply_upgrade_vote(
    prev_state: &NextUpgradeState,
    r: u64,
    vote: &NextUpgradeVote,
    params: &ConsensusParams,
) -> Result<NextUpgradeState, AlgoError> {
    let mut next_protocol = prev_state.next_protocol.clone();
    let mut next_protocol_approvals = prev_state.next_protocol_approvals;
    let mut next_protocol_vote_before = prev_state.next_protocol_vote_before.0;
    let mut next_protocol_switch_on = prev_state.next_protocol_switch_on.0;
    let mut current_protocol = prev_state.current_protocol.clone();

    // Apply proposal of upgrade to a new protocol.
    if !vote.upgrade_propose.is_empty() {
        if !next_protocol.is_empty() {
            return Err(AlgoError::Eval {
                message: "applyUpgradeVote: new proposal during existing proposal".to_string(),
            });
        }

        // go's `len(string)` counts bytes: `upgrade_propose` is in the lossless
        // raw form (issue #2397), where one invalid byte is a 4-byte character.
        if algo_types::raw_text::raw_len(&vote.upgrade_propose) as u64
            > params.max_version_string_len
        {
            return Err(AlgoError::Eval {
                message: format!(
                    "applyUpgradeVote: proposed protocol version {} too long",
                    vote.upgrade_propose
                ),
            });
        }

        let upgrade_delay = if vote.upgrade_delay > params.max_upgrade_wait_rounds
            || vote.upgrade_delay < params.min_upgrade_wait_rounds
        {
            return Err(AlgoError::Eval {
                message: format!(
                    "applyUpgradeVote: proposed upgrade wait rounds {} out of permissible range [{}, {}]",
                    vote.upgrade_delay,
                    params.min_upgrade_wait_rounds,
                    params.max_upgrade_wait_rounds
                ),
            });
        } else if vote.upgrade_delay == 0 {
            params.default_upgrade_wait_rounds
        } else {
            vote.upgrade_delay
        };

        next_protocol = vote.upgrade_propose.clone();
        next_protocol_approvals = 0;
        next_protocol_vote_before = r + params.upgrade_vote_rounds;
        next_protocol_switch_on = r + params.upgrade_vote_rounds + upgrade_delay;
    } else if vote.upgrade_delay != 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "applyUpgradeVote: upgrade delay {} nonzero when not proposing",
                vote.upgrade_delay
            ),
        });
    }

    // Apply approval of existing protocol upgrade.
    if vote.upgrade_approve {
        if next_protocol.is_empty() {
            return Err(AlgoError::Eval {
                message: "applyUpgradeVote: approval without an active proposal".to_string(),
            });
        }
        if r >= next_protocol_vote_before {
            return Err(AlgoError::Eval {
                message: "applyUpgradeVote: approval after vote deadline".to_string(),
            });
        }
        next_protocol_approvals += 1;
    }

    // Clear out failed proposal: reached the vote deadline without threshold approvals.
    if r == next_protocol_vote_before && next_protocol_approvals < params.upgrade_threshold {
        next_protocol.clear();
        next_protocol_approvals = 0;
        next_protocol_vote_before = 0;
        next_protocol_switch_on = 0;
    }

    // Switch over to the new approved protocol.
    if r == next_protocol_switch_on {
        current_protocol = next_protocol.clone();
        next_protocol.clear();
        next_protocol_approvals = 0;
        next_protocol_vote_before = 0;
        next_protocol_switch_on = 0;
    }

    Ok(NextUpgradeState {
        current_protocol,
        next_protocol,
        next_protocol_approvals,
        next_protocol_vote_before: Round(next_protocol_vote_before),
        next_protocol_switch_on: Round(next_protocol_switch_on),
    })
}

/// The protocol the block after `prev` runs under: go `MakeBlock`'s
/// `ProcessUpgradeParams(prev).CurrentProtocol` (`data/bookkeeping/block.go`),
/// i.e. `prev`'s protocol, or its `NextProtocol` once the switch is due.
/// `eval.StartEvaluator` evaluates the block (rewards state, `MinBalance`,
/// every transaction) under this protocol's params.
pub fn next_block_protocol(prev: &BlockHeader) -> Result<String, AlgoError> {
    let prev_params =
        consensus_params_for_version(&prev.current_protocol).ok_or_else(|| AlgoError::Ledger {
            message: format!("unknown previous protocol '{}'", prev.current_protocol),
        })?;
    let (_, upgrade) = process_upgrade_params(prev, &prev_params)?;
    Ok(upgrade.current_protocol)
}

/// Port of go's `bookkeeping.ProcessUpgradeParams(prev)`
/// (`data/bookkeeping/block.go`): decide this block's default upgrade vote and
/// apply it, returning the vote cast and the resulting `UpgradeState`.
///
/// - If no upgrade is currently pending (`prev.NextProtocol == ""`), propose
///   the version named in `prevParams.ApprovedUpgrades` (this build's default
///   upgrade target for `prev.CurrentProtocol`), if any, and vote to approve
///   it (go: the `for k, v := range ... break` loop always takes the single
///   modeled entry — see [`ConsensusParams::approved_upgrade`]'s doc comment).
/// - If a proposal is pending and its vote window hasn't closed yet
///   (`round < prev.NextProtocolVoteBefore`), cast a yes/no vote depending on
///   whether *this* build's `ApprovedUpgrades` still names the pending target
///   — i.e. every proposer (including algod-rust as sole proposer of its own
///   chain) votes according to its own binary's approved-upgrades table, not
///   a separately configured "approve" flag.
/// - Either way, feed the resulting vote through [`apply_upgrade_vote`] to
///   compute the new `UpgradeState`.
fn process_upgrade_params(
    prev: &BlockHeader,
    prev_params: &ConsensusParams,
) -> Result<(NextUpgradeVote, NextUpgradeState), AlgoError> {
    let mut vote = NextUpgradeVote {
        upgrade_propose: String::new(),
        upgrade_delay: 0,
        upgrade_approve: false,
    };

    if prev.next_protocol.is_empty() {
        if let Some((target, delay)) = prev_params.approved_upgrade {
            vote.upgrade_propose = target.to_string();
            vote.upgrade_delay = delay;
            vote.upgrade_approve = true;
        }
    }

    let round = prev.round.0 + 1;
    if round < prev.next_protocol_vote_before.0 {
        vote.upgrade_approve = prev_params
            .approved_upgrade
            .is_some_and(|(target, _)| target == prev.next_protocol);
    }

    let state = apply_upgrade_vote(&NextUpgradeState::of(prev), round, &vote, prev_params)
        .map_err(|e| AlgoError::Ledger {
            message: format!(
                "process_upgrade_params: constructed invalid upgrade vote for round {round} in \
                 state (next_protocol={:?}, next_protocol_vote_before={:?}): {e}",
                prev.next_protocol, prev.next_protocol_vote_before
            ),
        })?;

    Ok((vote, state))
}

/// go's `BlockHeader.PreCheck(prev)` (`data/bookkeeping/block.go`): whether
/// `header` can follow `prev`, with go's order of the checks and its texts.
pub fn pre_check(header: &BlockHeader, prev: &BlockHeader) -> Result<(), AlgoError> {
    let wrong = |message: String| Err(AlgoError::Eval { message });
    let Some(params) = consensus_params_for_version(&header.current_protocol) else {
        return wrong(format!(
            "BlockHeader.PreCheck: protocol {} not supported",
            header.current_protocol
        ));
    };
    let round = prev.round.0.wrapping_add(1);
    if round != header.round.0 {
        return wrong(format!(
            "block round incorrect {} != {round}",
            header.round.0
        ));
    }
    let branch = compute_block_header_digest(prev);
    if header.branch != branch.0 {
        return wrong(format!(
            "block branch incorrect blk-{} != blk-{branch}",
            Digest(header.branch)
        ));
    }
    if params.enable_sha512_block_hash {
        let branch512 = compute_block_header_digest_512(prev);
        if header.prev512 != branch512 {
            return wrong(format!(
                "block branch512 incorrect {} != {}",
                hex::encode(header.prev512),
                hex::encode(branch512)
            ));
        }
    } else if header.prev512 != [0; 64] {
        return wrong(format!(
            "block branch512 not allowed: {}",
            hex::encode(header.prev512)
        ));
    }

    let Some(prev_params) = consensus_params_for_version(&prev.current_protocol) else {
        return wrong(format!(
            "applyUpgradeVote: unsupported protocol {}",
            prev.current_protocol
        ));
    };
    let vote = NextUpgradeVote {
        upgrade_propose: header.upgrade_propose.clone(),
        upgrade_delay: header.upgrade_delay,
        upgrade_approve: header.upgrade_approve,
    };
    let expected = apply_upgrade_vote(&NextUpgradeState::of(prev), round, &vote, &prev_params)?;
    let state = NextUpgradeState::of(header);
    if expected != state {
        return wrong(format!("UpgradeState mismatch: {expected} != {state}"));
    }

    // Before the first positive timestamp of a chain any one is allowed.
    if prev.timestamp > 0 {
        let latest = prev.timestamp.wrapping_add(params.max_timestamp_increment);
        if header.timestamp < prev.timestamp {
            return wrong(format!(
                "bad timestamp: current {} < previous {}",
                header.timestamp, prev.timestamp
            ));
        }
        if header.timestamp > latest {
            return wrong(format!(
                "bad timestamp: current {} > previous {}, max increment = {} ",
                header.timestamp, prev.timestamp, params.max_timestamp_increment
            ));
        }
    }

    let bonus = next_bonus(prev, &params, &prev_params);
    if header.bonus != bonus {
        return wrong(format!(
            "bad bonus: {} != {} ",
            format_micro_algos(header.bonus),
            format_micro_algos(bonus)
        ));
    }
    let tax = next_congestion_tax(prev.load, prev.congestion_tax);
    if header.congestion_tax != tax {
        return wrong(format!(
            "bad congestion tax: {} != {}",
            format_micros(header.congestion_tax),
            format_micros(tax)
        ));
    }
    if !params.load_tracking && header.load != 0 {
        return wrong(format!(
            "load should be zero when congestion measurement is disabled, got {}",
            format_micros(header.load)
        ));
    }

    if header.genesis_id.is_empty() {
        return wrong("genesis ID missing".into());
    }
    if !prev.genesis_id.is_empty() && prev.genesis_id != header.genesis_id {
        return wrong(format!(
            "genesis ID mismatch: {} != {}",
            header.genesis_id, prev.genesis_id
        ));
    }
    if params.support_genesis_hash {
        if header.genesis_hash == [0; 32] {
            return wrong("genesis hash missing".into());
        }
        if prev.genesis_hash != [0; 32] && prev.genesis_hash != header.genesis_hash {
            return wrong(format!(
                "genesis hash mismatch: {} != {}",
                Digest(header.genesis_hash),
                Digest(prev.genesis_hash)
            ));
        }
    } else if header.genesis_hash != [0; 32] {
        return wrong(format!(
            "genesis hash not allowed: {}",
            Digest(header.genesis_hash)
        ));
    }
    Ok(())
}

/// go's `basics.Micros.String`.
fn format_micros(micros: u64) -> String {
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// What go's `StartEvaluator` requires of the block after `prev` when it
/// validates: [`pre_check`], the rewards state that follows from `store`, the
/// ledger at `prev`, and the genesis hash of the ledger.
pub(crate) fn validate_start<L: crate::store_trait::LedgerStore>(
    store: &L,
    header: &BlockHeader,
) -> Result<(), AlgoError> {
    let wrong = |message: String| Err(AlgoError::Eval { message });
    let round = header.round.0;
    let Some(before) = round.checked_sub(1) else {
        return wrong("cannot start evaluator for round 0".into());
    };
    let Some(prev) = store.get_block_header(before)? else {
        return wrong(format!(
            "can't evaluate block {round} without previous header"
        ));
    };
    let Some(params) = consensus_params_for_version(&header.current_protocol) else {
        return wrong(format!(
            "protocol not supported: {}",
            header.current_protocol
        ));
    };
    let pool = match store.get_account(&prev.rewards_pool) {
        Some(pool) => crate::rewards::balance_with_rewards(&pool, prev.rewards_level)?,
        None => 0,
    };
    let units = store.account_totals().reward_units();
    pre_check(header, &prev)?;

    let rewards =
        crate::rewards::next_rewards_state(rewards_of(&prev), round, &params, pool, units);
    let addresses = (header.fee_sink, header.rewards_pool);
    let expected_addresses = (prev.fee_sink, prev.rewards_pool);
    if rewards_of(header) != rewards || addresses != expected_addresses {
        return wrong(format!(
            "bad rewards state: {} != {}",
            format_rewards(addresses, &rewards_of(header)),
            format_rewards(expected_addresses, &rewards)
        ));
    }
    if params.support_genesis_hash && header.genesis_hash != *store.genesis_hash() {
        return wrong(format!(
            "wrong genesis hash: {} != {}",
            Digest(header.genesis_hash),
            Digest(*store.genesis_hash())
        ));
    }
    Ok(())
}

fn rewards_of(header: &BlockHeader) -> RewardsState {
    RewardsState {
        rewards_level: header.rewards_level,
        rewards_rate: header.rewards_rate,
        rewards_residue: header.rewards_residue,
        rewards_recalculation_round: header.rewards_recalculation_round.0,
    }
}

/// As go prints a `RewardsState` with `%+v`.
fn format_rewards((fee_sink, pool): (Address, Address), r: &RewardsState) -> String {
    format!(
        "{{_struct:{{}} FeeSink:{fee_sink} RewardsPool:{pool} RewardsLevel:{} RewardsRate:{} RewardsResidue:{} RewardsRecalculationRound:{}}}",
        r.rewards_level, r.rewards_rate, r.rewards_residue, r.rewards_recalculation_round
    )
}

/// The fee sink's available balance in `store`: `micro_algos` minus its minimum
/// balance (floored at 0) after `pending_credit` is added, with pending
/// rewards NOT applied -- go's
/// `eval.state.lookup(FeeSink).AvailableBalance(&proto)` (`lookup` is
/// `LookupWithoutRewards`). A missing account has nothing available.
pub fn fee_sink_available<L: crate::store_trait::LedgerStore>(
    store: &L,
    sink: &Address,
    pending_credit: u64,
) -> u64 {
    store.get_account(sink).map_or(0, |acct| {
        // Credit first, then floor: a sink below its minimum is not cured
        // by the credit being added after the subtraction saturated.
        acct.micro_algos
            .saturating_add(pending_credit)
            .saturating_sub(store.min_balance_with_state(sink, &acct))
    })
}

/// The proposer payout a block should carry (go `BlockEvaluator.proposerPayout`,
/// `ledger/eval/eval.go`): `min(floor(Payouts.Percent% * feesCollected) + bonus,
/// feeSinkAvailable)`. `Ok(0)` when payouts are disabled (go leaves
/// `ProposerPayout` zero); [`PayoutOverflow`] when adding the bonus overflows
/// (go errors).
pub fn proposer_payout(
    params: &ConsensusParams,
    fees_collected: u64,
    bonus: u64,
    fee_sink_available: u64,
) -> Result<u64, PayoutOverflow> {
    if !params.payouts_enabled {
        return Ok(0);
    }
    // go's `NewPercent` panics on an improper fraction (> 100%); consensus
    // params never carry one, so clamp (identically in debug and release)
    // rather than panic.
    let percent = params.payouts_percent.min(100);
    // `NewPercent(p).DivvyAlgos(fees)`: floor(fees * p / 100), no overflow
    // for p <= 100.
    let incentive = (u128::from(fees_collected) * u128::from(percent) / 100) as u64;
    let total = incentive
        .checked_add(bonus)
        .ok_or(PayoutOverflow { incentive, bonus })?;
    Ok(total.min(fee_sink_available))
}

/// go's `payout overflowed adding bonus incentive %d %d` error from
/// `proposerPayout()`: `incentive + bonus` does not fit a uint64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayoutOverflow {
    pub incentive: u64,
    pub bonus: u64,
}

impl std::fmt::Display for PayoutOverflow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "payout overflowed adding bonus incentive {} {}",
            self.incentive, self.bonus
        )
    }
}

impl std::error::Error for PayoutOverflow {}

/// The TOP-LEVEL fees of a payset: every top-level transaction's fee, except
/// those paid BY the fee sink (no net algos reach the sink).
///
/// This is NOT the header's `FeesCollected`: go's `takeFee` also counts the
/// fee of every paid INNER transaction (`ledger/eval/applications.go`
/// `Perform`), which is only known by applying the payset. The apply
/// accumulates the real value (`ApplyContext::fees_collected`, surfaced as
/// `ProbeOutput::final_fees_collected`) and block validation / the proposer
/// use that (issue #1908). This function equals it only for a payset without
/// inner-transaction fees (e.g. payment-only test blocks). Saturating where go
/// wraps (`OAddA` ignores the overflow flag): unreachable, the fees of a
/// payset cannot sum past the max supply.
pub fn payset_fees_collected(payset: &[algo_types::SignedTransaction], fee_sink: &Address) -> u64 {
    payset
        .iter()
        .filter(|stx| stx.txn.sender != *fee_sink)
        .fold(0u64, |acc, stx| acc.saturating_add(stx.txn.fee))
}

/// Test helper: give a synthetic block a header that passes go's
/// `validateForPayouts` -- a proposer, and `fees_collected` equal to the fees
/// its payset paid (a no-op before payouts) -- so tests that sync-apply
/// hand-built blocks (issue #1803) don't each restate it. Top-level fees only
/// ([`payset_fees_collected`]): for payment-only blocks; a payset whose app
/// calls pay inner-transaction fees must set `fees_collected` itself (#1908).
#[doc(hidden)]
pub fn with_valid_payout_header(mut block: algo_types::Block) -> algo_types::Block {
    let payouts_enabled =
        algo_types::consensus::consensus_params_for_version(&block.current_protocol)
            .is_some_and(|p| p.payouts_enabled);
    if !payouts_enabled {
        return block;
    }
    if block.proposer.is_zero() {
        block.proposer = Address([0xAB; 32]);
    }
    block.fees_collected = payset_fees_collected(&block.payset, &block.fee_sink);
    block
}

/// go's `AccountData.IsZero`: a closed (all-default) account. Shared by
/// `recordProposal` and the payout validation.
pub fn is_closed_account(acct: &algo_types::AccountData) -> bool {
    acct.is_empty()
}

/// Compute the proposer bonus ("bi") for the round after `prev`.
///
/// Direct port of go-algorand `data/bookkeeping/block.go`'s `NextBonus` /
/// `computeBonus` (v4.6.0-stable, lines 579–604), driven by the `BonusPlan`
/// consensus params (`config/consensus.go`, `BonusPlan` at line 653, values set
/// for v40 at lines 1422–1424):
///
/// ```text
/// if curPlan.BaseAmount != 0 {
///     upgrading := curPlan != prevPlan || current == 1
///     if current == curPlan.BaseRound || (upgrading && current > curPlan.BaseRound) {
///         return curPlan.BaseAmount
///     }
/// }
/// if curPlan.DecayInterval != 0 && current%curPlan.DecayInterval == 0 {
///     return NewPercent(99).DivvyAlgos(prevBonus)   // floor(prev * 99 / 100)
/// }
/// return prevBonus
/// ```
///
/// `params` are the params for the round being built (post upgrade switch-over)
/// and `prev_params` those of `prev.current_protocol` — matching go's
/// `NextBonus`, which looks up `config.Consensus[prev.CurrentProtocol]`.
pub fn next_bonus(
    prev: &BlockHeader,
    params: &ConsensusParams,
    prev_params: &ConsensusParams,
) -> u64 {
    let current = prev.round.0.saturating_add(1);
    compute_bonus(
        current,
        prev.bonus,
        (
            params.bonus_base_round,
            params.bonus_base_amount,
            params.bonus_decay_interval,
        ),
        (
            prev_params.bonus_base_round,
            prev_params.bonus_base_amount,
            prev_params.bonus_decay_interval,
        ),
    )
}

/// Guts of [`next_bonus`], taking the two `BonusPlan`s as
/// `(base_round, base_amount, decay_interval)` tuples so it can be unit tested
/// directly (go's `computeBonus`).
fn compute_bonus(
    current: u64,
    prev_bonus: u64,
    cur_plan: (u64, u64, u64),
    prev_plan: (u64, u64, u64),
) -> u64 {
    let (base_round, base_amount, decay_interval) = cur_plan;

    // Set the amount if it's non-zero...
    if base_amount != 0 {
        let upgrading = cur_plan != prev_plan || current == 1;
        // The time has come if the baseRound arrives, or at upgrade time if
        // baseRound has already passed.
        if current == base_round || (upgrading && current > base_round) {
            return base_amount;
        }
    }

    if decay_interval != 0 && current.is_multiple_of(decay_interval) {
        // Decay by 1%: go's `basics.NewPercent(99).DivvyAlgos(prevBonus)`,
        // i.e. floor(prevBonus * 99 / 100) (`data/basics/fraction.go`).
        return ((prev_bonus as u128 * 99) / 100) as u64;
    }

    prev_bonus
}

/// Fixed-point scale for `basics.Micros` — 6 digits of precision, so `1e6`
/// represents "1.0" (a completely full block, or a 100% congestion tax).
const MICROS_UNIT: u128 = 1_000_000;

/// Compute the `"ld"` (Load) header field for the round that just finished
/// assembling `block_size` bytes of transactions, out of `max_size` allowed.
///
/// Direct port of go-algorand `ledger/eval/eval.go`'s `ComputeLoad`
/// (v4.7.0-beta, PR #6548): `Load` is a fixed-point fraction with 6 digits of
/// precision (1,000,000 = completely full). `max_size == 0` can't happen for a
/// real consensus version, but is handled the same way go's overflow branch
/// is: "fully loaded" rather than a divide-by-zero panic.
pub fn compute_load(block_size: u64, max_size: u64) -> u64 {
    if max_size == 0 {
        return MICROS_UNIT as u64;
    }
    let load = (MICROS_UNIT * block_size as u128) / max_size as u128;
    load.min(MICROS_UNIT) as u64
}

/// Compute the `"ct"` (CongestionTax) header field for the round after one
/// that had `prev_load` fullness and `prev_tax` congestion tax.
///
/// Direct port of go-algorand `data/bookkeeping/block.go`'s
/// `NextCongestionTax` (v4.7.0-beta, PR #6548). Called unconditionally (like
/// go's `MakeBlock`/`PreCheck`) regardless of whether `LoadTracking` is on for
/// the round being built — `prev_load` is 0 whenever tracking wasn't active
/// for the previous round, which naturally decays any inherited tax back to 0
/// (or tapers it, if a downgrade left a nonzero tax behind; see the
/// `congestion_tracking_downgrade` test in go's `block_test.go`).
///
/// A block that is exactly half full (`prev_load == 500_000`) is the
/// equilibrium point — the tax carries forward unchanged. Below that, the tax
/// decreases (by up to 10% for a fully empty block); above it, the tax
/// increases (by up to 10% for a fully-loaded block). Arithmetic saturates at
/// `u64::MAX` rather than overflowing, matching go's `Micros.Mul`/
/// `basics.AddSaturate`/`basics.SubSaturate`.
pub fn next_congestion_tax(prev_load: u64, prev_tax: u64) -> u64 {
    const PER_BLOCK_MAX_CHANGE: u128 = 100_000; // 10%
    const HALF: u128 = 500_000; // 50%

    let prev_load = prev_load as u128;
    let prev_tax = prev_tax as u128;

    if prev_load <= HALF {
        // Decrease (or hold, at exactly half load).
        let down_factor = PER_BLOCK_MAX_CHANGE * (HALF - prev_load) / HALF;
        // down_factor <= PER_BLOCK_MAX_CHANGE < MICROS_UNIT, so this never
        // underflows.
        let tax_decrease = saturating_mul_micros(prev_tax, MICROS_UNIT - down_factor);
        tax_decrease
            .saturating_sub(down_factor)
            .min(u64::MAX as u128) as u64
    } else {
        // Increase.
        let up_factor = PER_BLOCK_MAX_CHANGE * (prev_load - HALF) / HALF;
        let tax_increase = saturating_mul_micros(prev_tax, MICROS_UNIT + up_factor);
        tax_increase.saturating_add(up_factor).min(u64::MAX as u128) as u64
    }
}

/// go `basics.Micros.Mul`: `a * b / 1e6`, saturating at `u64::MAX` on
/// overflow rather than wrapping.
fn saturating_mul_micros(a: u128, b: u128) -> u128 {
    let product = a.saturating_mul(b) / MICROS_UNIT;
    product.min(u64::MAX as u128)
}

/// Read `StateProofTracking[StateProofBasic].StateProofNextRound` (the `"n"`
/// field under map key `0`) out of an encoded `"spt"` value, defaulting to 0
/// when absent — mirroring go's zero-value map lookup at
/// `ledger/eval/eval.go:770`.
/// `pub` (not `pub(crate)`) since issue #814's `bin/algod-rust`
/// `stateproof_service` needs this to resolve its own signer-loop starting
/// round (go: `Worker.nextStateProofRound`) from outside this crate.
pub fn state_proof_next_round(tracking: &Option<rmpv::Value>) -> u64 {
    let Some(rmpv::Value::Map(types)) = tracking.as_ref() else {
        return 0;
    };
    let basic = types
        .iter()
        .find(|(k, _)| k.as_u64() == Some(STATE_PROOF_BASIC))
        .map(|(_, v)| v);
    let Some(rmpv::Value::Map(fields)) = basic else {
        return 0;
    };
    fields
        .iter()
        .find(|(k, _)| k.as_str() == Some("n"))
        .and_then(|(_, v)| v.as_u64())
        .unwrap_or(0)
}

/// `tracking` with `StateProofTracking[StateProofBasic].StateProofNextRound`
/// (the `"n"` field) set to `next`, everything else -- map order, the other
/// fields, other tracking types -- untouched: how a proposer carries the value
/// its payset's state proof transactions left behind into the header (go
/// `endOfBlock` writes the cow's `StateProofNextRound`, issue #1791).
///
/// The `StateProofBasic` entry is replaced in place and a tracking map is
/// never fabricated: a header without a type-0 entry (state proofs disabled)
/// is returned unchanged, so the header hash only ever changes by the value.
/// `next == 0` removes the `"n"` key (go omits zero fields); an absent `"n"`
/// is inserted in sorted key position.
pub fn with_state_proof_next_round(
    tracking: &Option<rmpv::Value>,
    next: u64,
) -> Option<rmpv::Value> {
    let Some(rmpv::Value::Map(types)) = tracking else {
        return tracking.clone();
    };
    let mut types = types.clone();
    for (k, v) in types.iter_mut() {
        if k.as_u64() != Some(STATE_PROOF_BASIC) {
            continue;
        }
        let rmpv::Value::Map(fields) = v else {
            continue;
        };
        // go omits a zero NextRound (`codec:",omitempty"`); a non-zero value
        // replaces the existing entry in place or, if absent, goes in the
        // canonical (lexicographically sorted) key position.
        let existing = fields.iter().position(|(fk, _)| fk.as_str() == Some("n"));
        match (existing, next) {
            (Some(i), 0) => {
                fields.remove(i);
            }
            (Some(i), _) => fields[i].1 = rmpv::Value::from(next),
            (None, 0) => {}
            (None, _) => {
                let at = fields
                    .iter()
                    .position(|(fk, _)| fk.as_str().is_some_and(|k| k > "n"))
                    .unwrap_or(fields.len());
                fields.insert(at, (rmpv::Value::from("n"), rmpv::Value::from(next)));
            }
        }
    }
    Some(rmpv::Value::Map(types))
}

/// go's `StateProofNextRound` at the start of block evaluation
/// (`ledger/eval/eval.go:766-782`, `startEvaluator`): the previous header's
/// value, except when it is still zero and the block's protocol has state
/// proofs (`StateProofInterval != 0`), where it is initialized to
/// `roundUp(round + StateProofVotersLookback, StateProofInterval) +
/// StateProofInterval`. `0` when the protocol has no state proofs.
pub fn initial_state_proof_next_round(
    prev_next_round: u64,
    round: u64,
    params: &ConsensusParams,
) -> u64 {
    let interval = params.state_proof_interval;
    if interval == 0 {
        return 0;
    }
    if prev_next_round != 0 {
        return prev_next_round;
    }
    round_up_to_multiple_of(
        round.saturating_add(params.state_proof_voters_lookback),
        interval,
    )
    .saturating_add(interval)
}

/// A state proof type of `tracking` that is not the basic one, which is all
/// that a block may have.
pub(crate) fn unexpected_state_proof_type(tracking: &Option<rmpv::Value>) -> Option<u64> {
    let rmpv::Value::Map(types) = tracking.as_ref()? else {
        return None;
    };
    let mut types = types.iter().filter_map(|(k, _)| k.as_u64());
    types.find(|kind| *kind != STATE_PROOF_BASIC)
}

/// Read `StateProofTracking[StateProofBasic].VotersCommitment` (the `"v"`
/// field under map key `0`) out of an encoded `"spt"` value, defaulting to
/// empty when absent.
pub(crate) fn state_proof_voters_commitment(tracking: &Option<rmpv::Value>) -> Vec<u8> {
    let Some(rmpv::Value::Map(types)) = tracking.as_ref() else {
        return Vec::new();
    };
    let basic = types
        .iter()
        .find(|(k, _)| k.as_u64() == Some(STATE_PROOF_BASIC))
        .map(|(_, v)| v);
    let Some(rmpv::Value::Map(fields)) = basic else {
        return Vec::new();
    };
    fields
        .iter()
        .find(|(k, _)| k.as_str() == Some("v"))
        .and_then(|(_, v)| v.as_slice())
        .map(|b| b.to_vec())
        .unwrap_or_default()
}

/// Read `StateProofTracking[StateProofBasic].StateProofOnlineTotalWeight`
/// (the `"t"` field under map key `0`) out of an encoded `"spt"` value,
/// defaulting to 0 when absent.
pub(crate) fn state_proof_online_total_weight(tracking: &Option<rmpv::Value>) -> u64 {
    let Some(rmpv::Value::Map(types)) = tracking.as_ref() else {
        return 0;
    };
    let basic = types
        .iter()
        .find(|(k, _)| k.as_u64() == Some(STATE_PROOF_BASIC))
        .map(|(_, v)| v);
    let Some(rmpv::Value::Map(fields)) = basic else {
        return 0;
    };
    fields
        .iter()
        .find(|(k, _)| k.as_str() == Some("t"))
        .and_then(|(_, v)| v.as_u64())
        .unwrap_or(0)
}

/// `protocol.StateProofBasic` — the only state-proof type
/// (`protocol/stateproof.go`: `StateProofBasic StateProofType = 0`,
/// `NumStateProofTypes = 1`).
const STATE_PROOF_BASIC: u64 = 0;

/// Build the `"spt"` (state-proof tracking) map for the round after `prev`.
///
/// Ports the two halves of go's tracking maintenance:
///
/// - `ledger/eval/eval.go:770–782` (`startEvaluator`): the next-state-proof
///   round is inherited from the previous header's tracking entry; when it is
///   still zero (state proofs just enabled / fresh chain) it is *initialized* to
///   `roundUp(round + StateProofVotersLookback, StateProofInterval) + StateProofInterval`.
/// - `ledger/eval/eval.go:1391–1400` (`endOfBlock`): the produced block carries
///   a one-entry map keyed by `protocol.StateProofBasic` holding the voters
///   commitment (`"v"`), the online total weight (`"t"`) and that next round
///   (`"n"`).
///
/// On a fresh v41 localnet (interval 256, lookback 16) round 1 therefore gets
/// `{0: {"n": 512}}` — `"v"`/`"t"` are zero (and omitted by the canonical
/// encoder) because go's `stateProofVotersAndTotal`
/// (`ledger/eval/eval.go:1333–1349`) returns zeroes for every round that is not
/// a multiple of `StateProofInterval`.
///
/// `voters_tracking` is `(voters_commitment, online_total_weight)` -- the
/// result of go's `stateProofVotersAndTotal` for *this* block, i.e. already
/// resolved by the caller from the voters-snapshot cache (issue #780's
/// `crate::voters_tracker`) at `next_round - StateProofVotersLookback`, or
/// `(vec![], 0)` when `next_round` isn't a `StateProofInterval` multiple or no
/// snapshot exists yet -- mirroring go silently leaving them zero in both
/// cases (`ledger/eval/eval.go`'s `stateProofVotersAndTotal` returns zeroes
/// whenever `voters == nil`, not just off-multiple rounds).
fn next_state_proof_tracking(
    prev: &BlockHeader,
    next_round: u64,
    params: &ConsensusParams,
    voters_tracking: (&[u8], u64),
) -> Option<rmpv::Value> {
    // go: `if eval.proto.StateProofInterval > 0` (eval.go:1390).
    let interval = params.state_proof_interval;
    if interval == 0 {
        return None;
    }

    // eval.go:766-782: inherited, or initialized when still zero.
    let next = initial_state_proof_next_round(
        state_proof_next_round(&prev.state_proof_tracking),
        next_round,
        params,
    );

    // One entry, keyed by StateProofBasic. Zero-valued fields ("v" voters
    // commitment, "t" online total weight) are omitted, matching go's
    // `codec:",omitempty"` on StateProofTrackingData.
    let (voters_commitment, online_total_weight) = voters_tracking;
    let mut fields = Vec::new();
    if next != 0 {
        fields.push((rmpv::Value::from("n"), rmpv::Value::from(next)));
    }
    if !voters_commitment.is_empty() {
        fields.push((
            rmpv::Value::from("v"),
            rmpv::Value::Binary(voters_commitment.to_vec()),
        ));
    }
    if online_total_weight != 0 {
        fields.push((
            rmpv::Value::from("t"),
            rmpv::Value::from(online_total_weight),
        ));
    }
    Some(rmpv::Value::Map(vec![(
        rmpv::Value::from(STATE_PROOF_BASIC),
        rmpv::Value::Map(fields),
    )]))
}

/// go `basics.Round.RoundUpToMultipleOf` (`data/basics/units.go:161`):
/// `(round + n - 1) / n * n`.
fn round_up_to_multiple_of(round: u64, n: u64) -> u64 {
    round.saturating_add(n - 1) / n * n
}

/// Clamp `timestamp` to go's `MakeBlock` rule: never earlier than the previous
/// block, never more than `MaxTimestampIncrement` ahead of it. A non-positive
/// previous timestamp (genesis) imposes no clamp.
fn clamp_timestamp(timestamp: i64, prev_timestamp: i64, params: &ConsensusParams) -> i64 {
    if prev_timestamp <= 0 {
        return timestamp;
    }
    if timestamp < prev_timestamp {
        prev_timestamp
    } else if timestamp > prev_timestamp + params.max_timestamp_increment {
        prev_timestamp + params.max_timestamp_increment
    } else {
        timestamp
    }
}

/// Build the next block's header skeleton from the previous header, mirroring
/// go-algorand's `bookkeeping.MakeBlock(prev)` combined with the evaluator's
/// rewards advance.
///
/// - `round = prev.round + 1`; `branch = prev.Hash()` ([`compute_block_header_digest`]);
///   `prev512 = prev.Hash512()` when `enable_sha512_block_hash` (v41+).
/// - `timestamp` is the proposer's wall-clock time, clamped per [`clamp_timestamp`].
/// - `rewards` is the advanced [`RewardsState`] the caller computed via
///   `next_rewards_state` from ledger reads (mirroring go's evaluator).
/// - genesis id/hash, fee sink and rewards pool are carried from `prev`.
/// - `bonus` is recomputed by [`next_bonus`] (go's `NextBonus`) and
///   `state_proof_tracking` by `next_state_proof_tracking` (go's `endOfBlock`
///   StateProofTracking map) — see those for the ported formulas and the one
///   known gap (voters commitment / total weight).
/// - `txn_counter` carries `prev`'s value; the evaluator adds the assembled
///   transaction count when it fills the payset.
/// - seed, proposer, payset, and txn commitments are left zero/empty for later
///   stages to fill.
///
/// The protocol governing the new block (and hence the params used for the
/// timestamp clamp and the 512-hash gate) is the resolved protocol *after* any
/// switch-over — matching go, which looks up params for `upgradeState.CurrentProtocol`.
///
/// `voters_tracking` is `(voters_commitment, online_total_weight)` for *this*
/// block's `"spt"` map — see [`next_state_proof_tracking`]'s doc comment for
/// how the caller should resolve it (issue #780: `crate::voters_tracker`'s
/// snapshot cache). Pass `(Vec::new(), 0)` when the caller has no snapshot
/// available (e.g. state proofs disabled, or a fresh chain that hasn't formed
/// one yet) — this reproduces go's own zero-fill in exactly the same cases.
///
/// Returns an error if `prev`'s protocol or the resolved next protocol is
/// unknown, or if the upgrade vote/state constructed by
/// [`process_upgrade_params`] is not internally self-consistent (see
/// [`apply_upgrade_vote`] — unreachable from this function's own vote
/// construction, but guards a malformed `prev` header).
pub fn make_next_block_header(
    prev: &BlockHeader,
    timestamp: i64,
    rewards: RewardsState,
    voters_tracking: (Vec<u8>, u64),
) -> Result<BlockHeader, AlgoError> {
    let next_round = prev.round.0 + 1;

    // Params of the protocol `prev` ran under — needed both to decide the
    // upgrade vote (go's `ProcessUpgradeParams` looks up
    // `config.Consensus[prev.CurrentProtocol]` first, erroring if unknown)
    // and, further down, by `NextBonus` to detect a plan change (upgrade)
    // between the two rounds.
    let prev_params =
        consensus_params_for_version(&prev.current_protocol).ok_or_else(|| AlgoError::Ledger {
            message: format!(
                "make_next_block_header: unknown previous protocol '{}'",
                prev.current_protocol
            ),
        })?;

    let (vote, upgrade) = process_upgrade_params(prev, &prev_params)?;

    // Params for the protocol the new block runs under (post switch-over),
    // matching go's `config.Consensus[upgradeState.CurrentProtocol]`.
    let params = consensus_params_for_version(&upgrade.current_protocol).ok_or_else(|| {
        AlgoError::Ledger {
            message: format!(
                "make_next_block_header: unknown protocol '{}'",
                upgrade.current_protocol
            ),
        }
    })?;

    let bonus = next_bonus(prev, &params, &prev_params);
    let state_proof_tracking = next_state_proof_tracking(
        prev,
        next_round,
        &params,
        (&voters_tracking.0, voters_tracking.1),
    );

    let branch = compute_block_header_digest(prev).0;
    let prev512 = if params.enable_sha512_block_hash {
        compute_block_header_digest_512(prev)
    } else {
        [0u8; 64]
    };

    Ok(BlockHeader {
        round: Round(next_round),
        branch,
        prev512,
        // Filled later by the producer/agreement (seed) and finish step (proposer).
        seed: [0u8; 32],
        proposer: Address::ZERO,
        timestamp: clamp_timestamp(timestamp, prev.timestamp, &params),
        // Special addresses and genesis identity carry over unchanged.
        genesis_id: prev.genesis_id.clone(),
        genesis_hash: prev.genesis_hash,
        fee_sink: prev.fee_sink,
        rewards_pool: prev.rewards_pool,
        // Advanced rewards state (computed by the caller from ledger reads).
        rewards_level: rewards.rewards_level,
        rewards_rate: rewards.rewards_rate,
        rewards_residue: rewards.rewards_residue,
        rewards_recalculation_round: Round(rewards.rewards_recalculation_round),
        // Resolved upgrade state and the vote cast for it (go `ProcessUpgradeParams`).
        current_protocol: upgrade.current_protocol,
        next_protocol: upgrade.next_protocol,
        next_protocol_approvals: upgrade.next_protocol_approvals,
        next_protocol_vote_before: upgrade.next_protocol_vote_before,
        next_protocol_switch_on: upgrade.next_protocol_switch_on,
        upgrade_propose: vote.upgrade_propose,
        upgrade_delay: vote.upgrade_delay,
        upgrade_approve: vote.upgrade_approve,
        // Proposer bonus per the BonusPlan (go `NextBonus`).
        bonus,
        // The evaluator adds the assembled transaction count.
        txn_counter: prev.txn_counter,
        // State-proof tracking (go `endOfBlock`'s StateProofTracking map).
        state_proof_tracking,
        // Filled by the evaluator when it assembles the payset.
        txn_commitment: [0u8; 32],
        txn256: [0u8; 32],
        txn512: [0u8; 64],
        fees_collected: 0,
        proposer_payout: 0,
        expired_participation_accounts: None,
        absent_participation_accounts: None,
        // Congestion tax for the round after `prev`, per go's `NextCongestionTax`
        // — computed unconditionally (see that function's doc comment).
        congestion_tax: next_congestion_tax(prev.load, prev.congestion_tax),
        // Load is 0 in the skeleton (go's `MakeBlock` leaves it unset too): it
        // depends on the size of *this* round's own payset, which isn't known
        // until the caller has finished assembling it. The producer sets it
        // from [`compute_load`] once the final transaction-byte total and
        // `load_tracking`/`max_txn_bytes_per_block` params are known (go's
        // `endOfBlock`).
        load: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::consensus::CONSENSUS_V40;
    use algo_types::{CONSENSUS_V41, CONSENSUS_V42, CONSENSUS_V43};

    fn v41_params() -> ConsensusParams {
        consensus_params_for_version(CONSENSUS_V41).expect("v41 params")
    }

    fn prev_header() -> BlockHeader {
        BlockHeader {
            round: Round(5),
            seed: [7u8; 32],
            timestamp: 1000,
            genesis_id: "net-x".to_string(),
            genesis_hash: [9u8; 32],
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            rewards_level: 11,
            current_protocol: CONSENSUS_V41.to_string(),
            txn_counter: 42,
            bonus: 1234,
            txn_commitment: [3u8; 32],
            ..BlockHeader::default()
        }
    }

    fn rewards() -> RewardsState {
        RewardsState {
            rewards_level: 100,
            rewards_rate: 200,
            rewards_residue: 7,
            rewards_recalculation_round: 500,
        }
    }

    #[test]
    fn advances_round_branch_and_carries_fields() {
        let prev = prev_header();
        let hdr = make_next_block_header(&prev, 1500, rewards(), Default::default())
            .expect("make header");

        assert_eq!(hdr.round, Round(6), "round = prev + 1");
        assert_eq!(
            hdr.branch,
            compute_block_header_digest(&prev).0,
            "branch = prev.Hash()",
        );
        // Rewards injected from the advanced state.
        assert_eq!(hdr.rewards_level, 100);
        assert_eq!(hdr.rewards_rate, 200);
        assert_eq!(hdr.rewards_residue, 7);
        assert_eq!(hdr.rewards_recalculation_round, Round(500));
        // Carried over.
        assert_eq!(hdr.genesis_id, "net-x");
        assert_eq!(hdr.genesis_hash, [9u8; 32]);
        assert_eq!(hdr.fee_sink, Address([1u8; 32]));
        assert_eq!(hdr.rewards_pool, Address([2u8; 32]));
        assert_eq!(hdr.bonus, 1234, "bonus carried forward");
        assert_eq!(hdr.txn_counter, 42, "txn_counter carried (evaluator adds)");
        assert_eq!(hdr.current_protocol, CONSENSUS_V41);
        // Left for later stages.
        assert_eq!(hdr.seed, [0u8; 32], "seed unset");
        assert_eq!(hdr.proposer, Address::ZERO, "proposer unset");
        assert_eq!(hdr.txn_commitment, [0u8; 32], "commitment unset");
        assert_eq!(hdr.fees_collected, 0);
    }

    #[test]
    fn sets_prev512_under_sha512_block_hash() {
        // v41 enables the SHA-512 block hash → prev512 = prev.Hash512().
        assert!(v41_params().enable_sha512_block_hash);
        let prev = prev_header();
        let hdr = make_next_block_header(&prev, 1500, rewards(), Default::default())
            .expect("make header");
        assert_eq!(hdr.prev512, compute_block_header_digest_512(&prev));
        assert_ne!(hdr.prev512, [0u8; 64], "prev512 must be set under v41");
    }

    #[test]
    fn clamps_timestamp() {
        let params = v41_params();
        let inc = params.max_timestamp_increment;
        let prev = prev_header(); // prev.timestamp = 1000

        // Too early → clamped up to prev.
        let early = make_next_block_header(&prev, 500, rewards(), Default::default()).unwrap();
        assert_eq!(early.timestamp, 1000);
        // Too late → clamped to prev + max increment.
        let late =
            make_next_block_header(&prev, 1000 + inc + 10_000, rewards(), Default::default())
                .unwrap();
        assert_eq!(late.timestamp, 1000 + inc);
        // Within range → unchanged.
        let ok =
            make_next_block_header(&prev, 1000 + inc - 1, rewards(), Default::default()).unwrap();
        assert_eq!(ok.timestamp, 1000 + inc - 1);
    }

    #[test]
    fn genesis_timestamp_imposes_no_clamp() {
        let prev = BlockHeader {
            timestamp: 0,
            ..prev_header()
        };
        let hdr = make_next_block_header(&prev, 42, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.timestamp, 42, "no clamp when prev timestamp <= 0");
    }

    #[test]
    fn no_pending_upgrade_and_no_approved_target_carries_empty_state() {
        // v43 is the current build's own latest known version (its own
        // `approved_upgrade` is None — nothing newer is known yet), so no
        // default proposal is cast.
        let prev = BlockHeader {
            current_protocol: CONSENSUS_V43.to_string(),
            ..prev_header()
        };
        let hdr = make_next_block_header(&prev, 1500, rewards(), Default::default()).unwrap();
        assert!(hdr.next_protocol.is_empty());
        assert_eq!(hdr.next_protocol_approvals, 0);
        assert_eq!(hdr.next_protocol_vote_before, Round(0));
        assert_eq!(hdr.next_protocol_switch_on, Round(0));
        assert!(hdr.upgrade_propose.is_empty());
        assert!(!hdr.upgrade_approve);
    }

    #[test]
    fn v42_proposes_v43_by_default() {
        // go (v5.0.4-stable): `v42.ApprovedUpgrades[protocol.ConsensusV43] = 208000`.
        let prev = BlockHeader {
            current_protocol: CONSENSUS_V42.to_string(),
            ..prev_header()
        };
        let hdr = make_next_block_header(&prev, 1500, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.upgrade_propose, CONSENSUS_V43);
        assert_eq!(hdr.next_protocol, CONSENSUS_V43);
        assert!(hdr.upgrade_approve);
    }

    // ── Default upgrade proposal/vote (issue #681) ───────────────
    // go: `data/bookkeeping/block.go`'s `ProcessUpgradeParams` +
    // `UpgradeState.applyUpgradeVote`. `prev_header()` runs v41, whose
    // `approved_upgrade` names v42 with a 208000-round delay
    // (`config/consensus.go`: `v41.ApprovedUpgrades[protocol.ConsensusV42] =
    // 208000`) — the exact V41→V42 upgrade this issue was filed over.

    #[test]
    fn proposes_default_upgrade_when_newer_approved_version_exists() {
        // prev.round = 5 → this block is round 6, with no upgrade pending yet.
        let hdr =
            make_next_block_header(&prev_header(), 1500, rewards(), Default::default()).unwrap();

        assert_eq!(hdr.upgrade_propose, CONSENSUS_V42, "casts the default vote");
        assert_eq!(hdr.upgrade_delay, 208_000, "raw ApprovedUpgrades delay");
        assert!(
            hdr.upgrade_approve,
            "proposer also votes yes on its own proposal"
        );

        assert_eq!(hdr.current_protocol, CONSENSUS_V41, "not switched over yet");
        assert_eq!(hdr.next_protocol, CONSENSUS_V42);
        assert_eq!(
            hdr.next_protocol_approvals, 1,
            "proposer's own yes vote counts"
        );
        assert_eq!(
            hdr.next_protocol_vote_before,
            Round(6 + 10_000),
            "round + UpgradeVoteRounds"
        );
        assert_eq!(
            hdr.next_protocol_switch_on,
            Round(6 + 10_000 + 208_000),
            "round + UpgradeVoteRounds + UpgradeDelay"
        );
    }

    #[test]
    fn accumulates_approvals_across_consecutive_rounds() {
        // Single proposer (algod-rust's own dev-mode chain) votes yes every
        // round the proposal is still open, since its own ApprovedUpgrades
        // table still names the pending target every round.
        let mut hdr =
            make_next_block_header(&prev_header(), 1500, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.next_protocol_approvals, 1);

        for expected_approvals in 2..=5u64 {
            hdr = make_next_block_header(&hdr, hdr.timestamp + 1, rewards(), Default::default())
                .unwrap();
            assert_eq!(hdr.next_protocol_approvals, expected_approvals);
            assert!(hdr.upgrade_approve, "still voting yes");
            assert!(
                hdr.upgrade_propose.is_empty(),
                "no re-proposal while one is pending"
            );
            assert_eq!(hdr.next_protocol, CONSENSUS_V42, "proposal still pending");
        }
    }

    #[test]
    fn switches_protocol_at_switch_on_round() {
        // Pending proposal (v40 -> v41) reaching its switch-on round at round 6
        // (= next round). The new block runs the switched-to protocol and
        // clears the pending state.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: CONSENSUS_V40.to_string(),
            next_protocol: CONSENSUS_V41.to_string(),
            next_protocol_approvals: 9_500,
            next_protocol_vote_before: Round(4),
            next_protocol_switch_on: Round(6),
            ..BlockHeader::default()
        };
        let hdr =
            make_next_block_header(&prev, 0, rewards(), Default::default()).expect("switch ok");
        assert_eq!(
            hdr.current_protocol, CONSENSUS_V41,
            "switched to next protocol"
        );
        assert!(hdr.next_protocol.is_empty(), "pending proposal cleared");
        assert_eq!(hdr.next_protocol_switch_on, Round(0));
    }

    /// Mirrors go's `TestUpgradeVariableDelay` (`data/bookkeeping/block_test.go`):
    /// `apply_upgrade_vote` must reject a proposed `UpgradeDelay` outside
    /// `[MinUpgradeWaitRounds, MaxUpgradeWaitRounds]` (including 0, when the
    /// minimum is nonzero) and accept every delay within the inclusive
    /// bounds. This exercises `apply_upgrade_vote`'s bounds-check branch
    /// directly, which no other test in this file reaches (the switch-on/
    /// activation tests only ever construct a vote with an in-range delay).
    #[test]
    fn apply_upgrade_vote_rejects_delay_outside_min_max_bounds() {
        let params = ConsensusParams {
            min_upgrade_wait_rounds: 3,
            max_upgrade_wait_rounds: 7,
            ..v41_params()
        };
        let prev_state = NextUpgradeState {
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_vote_before: Round(0),
            next_protocol_switch_on: Round(0),
        };
        let vote_with_delay = |delay: u64| NextUpgradeVote {
            upgrade_propose: "proto1".to_string(),
            upgrade_delay: delay,
            upgrade_approve: false,
        };

        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(2), &params).is_err(),
            "delay less than MinUpgradeWaitRounds must be rejected"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(8), &params).is_err(),
            "delay more than MaxUpgradeWaitRounds must be rejected"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(5), &params).is_ok(),
            "in-bounds delay must be accepted"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(3), &params).is_ok(),
            "minimal in-bounds delay must be accepted"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(7), &params).is_ok(),
            "maximal in-bounds delay must be accepted"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_delay(0), &params).is_err(),
            "zero delay below a nonzero minimum must be rejected"
        );
    }

    /// Port of go's `MaxVersionStringLen` check in `applyUpgradeVote`
    /// (`data/bookkeeping/block.go`): a proposed `UpgradePropose` string
    /// longer than the active version's `max_version_string_len` must be
    /// rejected, while a proposal exactly at the limit is accepted. Issue
    /// #1278.
    #[test]
    fn apply_upgrade_vote_rejects_oversized_upgrade_propose() {
        let params = ConsensusParams {
            max_version_string_len: 8,
            ..v41_params()
        };
        let prev_state = NextUpgradeState {
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_vote_before: Round(0),
            next_protocol_switch_on: Round(0),
        };
        // v41 requires a nonzero delay within [MinUpgradeWaitRounds,
        // MaxUpgradeWaitRounds]; 10_000 is v41's own MinUpgradeWaitRounds, so
        // the delay bounds check passes and only the length check under test
        // can reject or accept.
        let vote_with_propose = |propose: &str| NextUpgradeVote {
            upgrade_propose: propose.to_string(),
            upgrade_delay: 10_000,
            upgrade_approve: false,
        };

        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_propose("123456789"), &params).is_err(),
            "a proposal longer than max_version_string_len must be rejected"
        );
        assert!(
            apply_upgrade_vote(&prev_state, 10, &vote_with_propose("12345678"), &params).is_ok(),
            "a proposal exactly at max_version_string_len must be accepted"
        );
    }

    /// Issue #2397: go's `len(UpgradePropose)` counts bytes, and go accepts a
    /// non-UTF-8 proposal: 8 invalid bytes fit `max_version_string_len = 8`
    /// (they are 32 bytes in the lossless raw `String` form), 9 do not.
    #[test]
    fn apply_upgrade_vote_counts_raw_bytes_of_non_utf8_propose() {
        let params = ConsensusParams {
            max_version_string_len: 8,
            ..v41_params()
        };
        let prev_state = NextUpgradeState {
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_vote_before: Round(0),
            next_protocol_switch_on: Round(0),
        };
        let vote = |bytes: &[u8]| NextUpgradeVote {
            upgrade_propose: algo_types::raw_text::encode(bytes).into_owned(),
            upgrade_delay: 10_000,
            upgrade_approve: false,
        };
        let ok = apply_upgrade_vote(&prev_state, 10, &vote(&[0xff; 8]), &params)
            .expect("8 raw bytes are within the limit");
        assert_eq!(
            algo_types::raw_text::decode(&ok.next_protocol).as_ref(),
            &[0xff; 8]
        );
        assert!(apply_upgrade_vote(&prev_state, 10, &vote(&[0xff; 9]), &params).is_err());
    }

    #[test]
    fn carries_pending_proposal_before_decision() {
        // Pending proposal, but this round is neither the vote deadline nor the
        // switch-on round → carry it forward unchanged.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: CONSENSUS_V41.to_string(),
            next_protocol_approvals: 2,
            next_protocol_vote_before: Round(100),
            next_protocol_switch_on: Round(200),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&prev, 0, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.next_protocol, CONSENSUS_V41);
        assert_eq!(hdr.next_protocol_approvals, 2);
        assert_eq!(hdr.next_protocol_vote_before, Round(100));
        assert_eq!(hdr.next_protocol_switch_on, Round(200));
    }

    #[test]
    fn vote_deadline_below_threshold_clears_failed_proposal() {
        // Pending proposal reaching its vote deadline (round 6) with only 100
        // accumulated approvals — well under v41's UpgradeThreshold (9000) —
        // fails: go's `applyUpgradeVote` "clear out failed proposal" branch.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: CONSENSUS_V42.to_string(),
            next_protocol_approvals: 100,
            next_protocol_vote_before: Round(6),
            next_protocol_switch_on: Round(214_000),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&prev, 0, rewards(), Default::default())
            .expect("resolves, doesn't error");
        assert!(hdr.next_protocol.is_empty(), "failed proposal cleared");
        assert_eq!(hdr.next_protocol_approvals, 0);
        assert_eq!(hdr.next_protocol_vote_before, Round(0));
        assert_eq!(hdr.next_protocol_switch_on, Round(0));
        assert_eq!(
            hdr.current_protocol, CONSENSUS_V41,
            "stays on the current protocol; the upgrade never happened"
        );
    }

    #[test]
    fn vote_deadline_at_threshold_survives_and_awaits_switch_on() {
        // Same deadline round, but with enough accumulated approvals to clear
        // v41's UpgradeThreshold (9000): the proposal survives past its vote
        // deadline and keeps waiting for NextProtocolSwitchOn.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: CONSENSUS_V42.to_string(),
            next_protocol_approvals: 9_000,
            next_protocol_vote_before: Round(6),
            next_protocol_switch_on: Round(214_000),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&prev, 0, rewards(), Default::default())
            .expect("resolves, doesn't error");
        assert_eq!(hdr.next_protocol, CONSENSUS_V42, "proposal survives");
        assert_eq!(hdr.next_protocol_switch_on, Round(214_000));
        assert_eq!(hdr.current_protocol, CONSENSUS_V41, "not switched yet");
    }

    #[test]
    fn rejects_unknown_current_protocol_gracefully() {
        // Regression test for issue #676: a well-formed but unrecognized
        // future consensus-version string reaching `current_protocol` (e.g.
        // an upstream named version not yet modeled in
        // `consensus_params_for_version`) must produce a proper `AlgoError`
        // at the block-header-upgrade path, never a panic.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: "future-vNEXT-unrecognized".to_string(),
            ..BlockHeader::default()
        };
        assert!(
            make_next_block_header(&prev, 0, rewards(), Default::default()).is_err(),
            "unknown protocol must error, not panic"
        );
    }

    // ── Bonus payout ("bi") ─────────────────────────────────────
    // go: data/bookkeeping/block.go `computeBonus`; plan values from
    // config/consensus.go v40 (BaseAmount 10_000_000, DecayInterval 1_000_000).

    const V40_PLAN: (u64, u64, u64) = (0, 10_000_000, 1_000_000);

    #[test]
    fn bonus_starts_at_base_amount_on_first_round() {
        // current == 1 counts as "upgrading", so the base amount applies even
        // though the plan did not change.
        assert_eq!(compute_bonus(1, 0, V40_PLAN, V40_PLAN), 10_000_000);
    }

    /// go's `TestBonusUpgrades`: (current round, previous bonus, plan, previous
    /// plan, bonus). A plan is (base round, base amount, decay interval).
    #[test]
    fn bonus_follows_plans_as_in_go() {
        let none = (0, 0, 0);
        let plan = (0, 0, 100);
        let d90 = (0, 0, 90);
        let d90_amount = (0, 200, 90);
        let d90_round = (150, 200, 90);
        for (current, prev, cur_plan, prev_plan, want) in [
            // Nothing happens with empty plans.
            (1, 0, none, none, 0),
            (1, 100, none, none, 100),
            // The plan does not change: a decay on the intervals.
            (1, 100, plan, plan, 100),
            (99, 100, plan, plan, 100),
            (100, 100, plan, plan, 99),
            (101, 100, plan, plan, 100),
            (10_000, 100, plan, plan, 99),
            // The plan changes: the new decay is in effect.
            (100, 100, d90, plan, 100),
            (180, 100, d90, plan, 99),
            // The plan changes and has an amount: it is installed.
            (100, 100, d90_amount, plan, 200),
            (180, 100, d90_amount, plan, 200),
            (180, 200, d90_amount, d90_amount, 198),
            (180, 100, d90_amount, d90_amount, 99),
            // The amount is installed at the base round, or at a later upgrade.
            (90, 100, d90_round, plan, 99),
            (149, 100, d90_round, plan, 100),
            (150, 100, d90_round, plan, 200),
            (151, 100, d90_round, plan, 200),
            // The same without an upgrade.
            (90, 100, d90_round, d90_round, 99),
            (149, 100, d90_round, d90_round, 100),
            (150, 100, d90_round, d90_round, 200),
            (151, 100, d90_round, d90_round, 100),
        ] {
            assert_eq!(
                compute_bonus(current, prev, cur_plan, prev_plan),
                want,
                "round {current}, bonus {prev}, plan {cur_plan:?} after {prev_plan:?}"
            );
        }
    }

    /// go's `TestFirstYearsBonus`: what the current plan pays in three years.
    #[test]
    fn bonus_of_the_first_years_is_as_in_go() {
        let params = algo_types::consensus_params_for_version("future").unwrap();
        let plan = (
            params.bonus_base_round,
            params.bonus_base_amount,
            params.bonus_decay_interval,
        );
        let year_rounds = (365.0 * 24.0 * 60.0 * 60.0 / 2.9) as u64;
        let (mut bonus, mut paid) = (0, 0);
        let mut round = 0;
        for (algos, left) in [
            (103_500_000u64, 0.90),
            (196_300_000, 0.81),
            (279_500_000, 0.72),
        ] {
            for _ in 0..year_rounds {
                round += 1;
                bonus = compute_bonus(round, bonus, plan, plan);
                paid += bonus;
            }
            let paid = paid / 1_000_000;
            assert!(paid.abs_diff(algos) <= 100_000, "{paid} after {round}");
            let part = bonus as f64 / plan.1 as f64;
            assert!((part - left).abs() <= 0.01, "{part} after {round}");
        }
    }

    #[test]
    fn first_produced_block_gets_ten_algo_bonus() {
        // Fresh localnet: genesis (round 0, bonus 0) → round 1 carries 10 Algos,
        // matching go's live value on a v41 dev-mode chain (issue #462).
        let genesis = BlockHeader {
            round: Round(0),
            current_protocol: CONSENSUS_V41.to_string(),
            bonus: 0,
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&genesis, 1, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.bonus, 10_000_000);
        // And the next round carries it forward unchanged.
        let hdr2 = make_next_block_header(&hdr, 2, rewards(), Default::default()).unwrap();
        assert_eq!(hdr2.bonus, 10_000_000);
    }

    // ── State proof tracking ("spt") ────────────────────────────

    fn spt_next_round(hdr: &BlockHeader) -> u64 {
        state_proof_next_round(&hdr.state_proof_tracking)
    }

    // ── Voters commitment / online total weight wiring (issue #780) ─────
    // Before #780, "v"/"t" were always left zero (see the pre-#780 "Known
    // gap" doc comment this issue closed). These pin the real behavior:
    // `make_next_block_header` embeds whatever `voters_tracking` the caller
    // resolved from the voters-snapshot cache (`crate::voters_tracker`),
    // exactly as go's `stateProofVotersAndTotal` result flows into
    // `endOfBlock`'s `StateProofTracking` map.

    #[test]
    fn embeds_voters_commitment_and_weight_when_caller_supplies_them() {
        let prev = BlockHeader {
            round: Round(255),
            current_protocol: CONSENSUS_V41.to_string(),
            state_proof_tracking: Some(rmpv::Value::Map(vec![(
                rmpv::Value::from(0u64),
                rmpv::Value::Map(vec![(rmpv::Value::from("n"), rmpv::Value::from(256u64))]),
            )])),
            ..BlockHeader::default()
        };
        // Round 256 (the next round) is a StateProofInterval (256) multiple
        // -- the caller has resolved a real snapshot for it.
        let root = vec![0xABu8; 64];
        let hdr = make_next_block_header(&prev, 0, rewards(), (root.clone(), 42_000_000)).unwrap();

        assert_eq!(
            crate::block_header::state_proof_voters_commitment(&hdr.state_proof_tracking),
            root,
            "\"v\" must carry the caller-supplied voters commitment"
        );
        assert_eq!(
            crate::block_header::state_proof_online_total_weight(&hdr.state_proof_tracking),
            42_000_000,
            "\"t\" must carry the caller-supplied online total weight"
        );
    }

    #[test]
    fn omits_voters_fields_when_caller_supplies_none() {
        // The default (empty-vec, 0) tuple -- what the caller passes when
        // `next_round` isn't a StateProofInterval multiple, or no snapshot
        // exists yet (`voters_tracker::expected_voters_tracking`'s
        // documented zero-fill) -- must leave "v"/"t" omitted, matching
        // go's `codec:",omitempty"` on zero-valued StateProofTrackingData
        // fields.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: CONSENSUS_V41.to_string(),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&prev, 0, rewards(), Default::default()).unwrap();
        assert!(state_proof_voters_commitment(&hdr.state_proof_tracking).is_empty());
        assert_eq!(
            state_proof_online_total_weight(&hdr.state_proof_tracking),
            0
        );
    }

    #[test]
    fn rounds_up_to_multiple() {
        assert_eq!(round_up_to_multiple_of(17, 256), 256);
        assert_eq!(round_up_to_multiple_of(256, 256), 256);
        assert_eq!(round_up_to_multiple_of(257, 256), 512);
        assert_eq!(round_up_to_multiple_of(0, 256), 0);
    }

    #[test]
    fn initializes_state_proof_tracking_on_first_block() {
        // v41: interval 256, lookback 16 → votersRound = roundUp(1+16, 256) =
        // 256, first state proof at 256+256 = 512. go's live localnet value is
        // `{0: {"n": 512}}` (issue #462).
        let genesis = BlockHeader {
            round: Round(0),
            current_protocol: CONSENSUS_V41.to_string(),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&genesis, 1, rewards(), Default::default()).unwrap();
        assert_eq!(
            hdr.state_proof_tracking,
            Some(rmpv::Value::Map(vec![(
                rmpv::Value::from(0u64),
                rmpv::Value::Map(vec![(rmpv::Value::from("n"), rmpv::Value::from(512u64))]),
            )])),
            "one StateProofBasic entry carrying only the next round",
        );
        assert_eq!(spt_next_round(&hdr), 512);
    }

    #[test]
    fn proposer_payout_matches_go_formula() {
        let p = ConsensusParams {
            payouts_enabled: true,
            payouts_percent: 50,
            ..Default::default()
        };
        // floor(50% of 1001) = 500, plus bonus.
        assert_eq!(proposer_payout(&p, 1001, 5, u64::MAX), Ok(505));
        // Capped by the sink's available balance.
        assert_eq!(proposer_payout(&p, 1001, 5, 100), Ok(100));
        // Bonus overflow is an error in go.
        assert_eq!(
            proposer_payout(&p, 100, u64::MAX, u64::MAX),
            Err(PayoutOverflow {
                incentive: 50,
                bonus: u64::MAX
            })
        );
        // Large fees do not overflow the percentage.
        assert_eq!(
            proposer_payout(&p, u64::MAX, 0, u64::MAX),
            Ok((u128::from(u64::MAX) * 50 / 100) as u64)
        );
        // 100%: all fees (plus bonus), still capped.
        let all = ConsensusParams {
            payouts_percent: 100,
            ..p.clone()
        };
        assert_eq!(proposer_payout(&all, u64::MAX, 0, u64::MAX), Ok(u64::MAX));
        assert_eq!(
            proposer_payout(&all, 1_000_000_000_000, 7, u64::MAX),
            Ok(1_000_000_000_007)
        );
        let off = ConsensusParams {
            payouts_enabled: false,
            ..p.clone()
        };
        assert_eq!(proposer_payout(&off, 1000, 5, 100), Ok(0));
    }

    #[test]
    fn carries_state_proof_next_round_forward() {
        let genesis = BlockHeader {
            round: Round(0),
            current_protocol: CONSENSUS_V41.to_string(),
            ..BlockHeader::default()
        };
        let mut hdr = make_next_block_header(&genesis, 1, rewards(), Default::default()).unwrap();
        for _ in 0..5 {
            hdr = make_next_block_header(&hdr, 1, rewards(), Default::default()).unwrap();
            assert_eq!(
                spt_next_round(&hdr),
                512,
                "next state proof round stays put until a state proof lands",
            );
        }
    }

    #[test]
    fn omits_state_proof_tracking_before_v34() {
        // v33 has StateProofInterval == 0 → go never builds the map.
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: algo_types::consensus::CONSENSUS_V33.to_string(),
            ..BlockHeader::default()
        };
        let hdr = make_next_block_header(&prev, 0, rewards(), Default::default()).unwrap();
        assert_eq!(hdr.state_proof_tracking, None);
    }

    #[test]
    fn reads_missing_or_malformed_tracking_as_zero() {
        assert_eq!(state_proof_next_round(&None), 0);
        assert_eq!(state_proof_next_round(&Some(rmpv::Value::Nil)), 0);
        assert_eq!(
            state_proof_next_round(&Some(rmpv::Value::Map(vec![]))),
            0,
            "no StateProofBasic entry",
        );
        assert_eq!(
            state_proof_next_round(&Some(rmpv::Value::Map(vec![(
                rmpv::Value::from(0u64),
                rmpv::Value::Map(vec![]),
            )]))),
            0,
            "entry present but \"n\" omitted (zero value)",
        );
    }

    #[test]
    fn rejects_unknown_protocol() {
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: "no-such-protocol".to_string(),
            ..BlockHeader::default()
        };
        assert!(make_next_block_header(&prev, 0, rewards(), Default::default()).is_err());
    }

    // ── Load tracking ("ld"/"ct") ───────────────────────────────
    // go: data/bookkeeping/block.go `NextCongestionTax`, `TestNextCongestionTax`
    // (data/bookkeeping/block_test.go, v4.7.0-beta / PR #6548). Every row here
    // is a value pulled directly from that Go table so the port is checked
    // against the real oracle, not just "looks reasonable" arithmetic.

    #[test]
    fn next_congestion_tax_matches_go_oracle_table() {
        let cases: &[(u64, u64, u64)] = &[
            // An empty block wants to decrease final price by 10%. So unless
            // the previous tax rate was > 10%, it zeros it out.
            (0, 0, 0),
            (0, 1, 0),
            (0, 1_000, 0),
            (0, 99_999, 0),
            (0, 100_000, 0),
            (0, 200_000, 80_000), // 1.2*0.9 = 1.08 -> 8% tax
            // A quarter full block wants to decrease final price by 5%.
            (250_000, 50_000, 0),   // 1.05*0.95 = 0.9975 -> 0% tax
            (250_000, 51_000, 0),   // 1.051*0.95 = 0.99845 -> 0% tax
            (250_000, 52_000, 0),   // 1.052*0.95 = 0.9994 -> 0% tax
            (250_000, 53_000, 350), // 1.053*0.95 = 1.00035 -> 350 micros tax
            (250_000, 1_000_000_000, 949_950_000), // 1001*0.95 = 950.95
            // A half full block wants to keep the final price the same.
            (500_000, 0, 0),
            (500_000, 1, 1),
            (500_000, u64::MAX, u64::MAX),
            // A 3/4 full block increases final price by 5%.
            (750_000, 0, 50_000),
            (750_000, 1, 50_001),
            (750_000, u64::MAX - 10, u64::MAX), // Saturate
            (750_000, u64::MAX, u64::MAX),      // Saturate
            (1_000_000, 0, 100_000),
            (1_000_000, 2_000_000, 2_300_000),
            (1_000_000, u64::MAX - 10, u64::MAX), // Saturate
            (1_000_000, u64::MAX, u64::MAX),      // Saturate
        ];
        for &(load, prev_tax, expected) in cases {
            assert_eq!(
                next_congestion_tax(load, prev_tax),
                expected,
                "load={load} prev_tax={prev_tax}",
            );
        }
    }

    // go: data/bookkeeping/block_test.go `TestBlockHeaderCongestionValidation`
    // subtest "congestion_fees_enabled" — 75% load causing a 5% price bump on
    // top of a 200% tax rate.
    #[test]
    fn next_congestion_tax_75_percent_load_on_200_percent_tax() {
        assert_eq!(next_congestion_tax(750_000, 2 * 1_000_000), 2_150_000);
    }

    // go: `TestBlockHeaderCongestionCreation` subtest "congestion_fees_enabled".
    #[test]
    fn next_congestion_tax_from_60_percent_load() {
        assert_eq!(next_congestion_tax(600_000, 100_000), 122_000);
    }

    // go: `TestBlockHeaderCongestionCreation` subtest "congestion_fees_disabled"
    // — a nonzero inherited tax tapers down even with prev_load == 0 (e.g.
    // after downgrading away from LoadTracking).
    #[test]
    fn next_congestion_tax_tapers_with_zero_load() {
        assert_eq!(next_congestion_tax(0, 2_000_000), 1_700_000);
    }

    #[test]
    fn make_next_block_header_sets_congestion_tax_and_defers_load() {
        let prev = BlockHeader {
            round: Round(10),
            current_protocol: CONSENSUS_V41.to_string(),
            load: 600_000,
            congestion_tax: 100_000,
            ..prev_header()
        };
        let hdr = make_next_block_header(&prev, 1500, rewards(), Default::default()).unwrap();
        assert_eq!(
            hdr.congestion_tax,
            next_congestion_tax(prev.load, prev.congestion_tax),
            "congestion_tax computed from prev round's Load/CongestionTax",
        );
        assert_eq!(
            hdr.load, 0,
            "Load is 0 in the skeleton; the producer fills it once the \
             payset is assembled",
        );
    }

    // go: ledger/eval/eval.go `ComputeLoad`.
    #[test]
    fn compute_load_scales_block_size_to_micros() {
        assert_eq!(compute_load(0, 1_000_000), 0, "empty block");
        assert_eq!(compute_load(1_000_000, 1_000_000), 1_000_000, "full block");
        assert_eq!(compute_load(500_000, 1_000_000), 500_000, "half full");
        assert_eq!(compute_load(250_000, 1_000_000), 250_000, "quarter full");
    }

    #[test]
    fn compute_load_clamps_at_full_and_handles_zero_max() {
        // go's Muldiv-overflow branch: "can't happen, but we'll say fully
        // loaded" rather than dividing by zero.
        assert_eq!(compute_load(1, 0), 1_000_000);
        // Load can never exceed 1,000,000 even if block_size > max_size.
        assert_eq!(compute_load(2_000_000, 1_000_000), 1_000_000);
    }

    // ── Issue #1791: in-place NextRound replacement, enabling-block seed ──

    fn tracking_map(fields: Vec<(&str, rmpv::Value)>) -> Option<rmpv::Value> {
        Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(0u64),
            rmpv::Value::Map(
                fields
                    .into_iter()
                    .map(|(k, v)| (rmpv::Value::from(k), v))
                    .collect(),
            ),
        )]))
    }

    #[test]
    fn with_state_proof_next_round_changes_only_the_value_in_the_encoding() {
        let before = tracking_map(vec![
            ("v", rmpv::Value::Binary(vec![7u8; 64])),
            ("n", rmpv::Value::from(1024u64)),
            ("t", rmpv::Value::from(99u64)),
        ]);
        let expected = tracking_map(vec![
            ("v", rmpv::Value::Binary(vec![7u8; 64])),
            ("n", rmpv::Value::from(1280u64)),
            ("t", rmpv::Value::from(99u64)),
        ]);
        let replaced = with_state_proof_next_round(&before, 1280);
        assert_eq!(replaced, expected, "order and other fields are kept");

        let header = |t| BlockHeader {
            round: Round(7),
            current_protocol: CONSENSUS_V41.to_string(),
            state_proof_tracking: t,
            ..BlockHeader::default()
        };
        let a = algo_codec::canonical_encode_block_header(&header(replaced));
        let b = algo_codec::canonical_encode_block_header(&header(expected));
        assert_eq!(
            a, b,
            "encoded header bytes (hence the hash) differ only by the value"
        );
        let c = algo_codec::canonical_encode_block_header(&header(before));
        assert_ne!(a, c);
    }

    #[test]
    fn with_state_proof_next_round_never_fabricates_a_tracking_map() {
        assert_eq!(with_state_proof_next_round(&None, 1280), None);
        let other_type = Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(1u64),
            rmpv::Value::Map(vec![]),
        )]));
        assert_eq!(with_state_proof_next_round(&other_type, 1280), other_type);
    }

    #[test]
    fn initial_state_proof_next_round_matches_go_start_evaluator() {
        // go eval.go:766-782: roundUp(round + lookback, interval) + interval.
        let p = v41_params();
        assert_eq!(
            (p.state_proof_interval, p.state_proof_voters_lookback),
            (256, 16)
        );
        assert_eq!(initial_state_proof_next_round(0, 1, &p), 512);
        assert_eq!(initial_state_proof_next_round(0, 240, &p), 512);
        assert_eq!(initial_state_proof_next_round(0, 241, &p), 768);
        assert_eq!(initial_state_proof_next_round(0, 256, &p), 768);
        assert_eq!(initial_state_proof_next_round(1024, 1172, &p), 1024);
        let mut off = v41_params();
        off.state_proof_interval = 0;
        assert_eq!(initial_state_proof_next_round(0, 5, &off), 0);
    }

    #[test]
    fn with_state_proof_next_round_zero_omits_the_key() {
        let before = tracking_map(vec![
            ("n", rmpv::Value::from(1024u64)),
            ("t", rmpv::Value::from(99u64)),
        ]);
        let expected = tracking_map(vec![("t", rmpv::Value::from(99u64))]);
        assert_eq!(with_state_proof_next_round(&before, 0), expected);
        // Already absent: unchanged.
        assert_eq!(with_state_proof_next_round(&expected, 0), expected);
    }

    #[test]
    fn with_state_proof_next_round_inserts_an_absent_key_in_canonical_order() {
        // Sorted keys: n < t < v.
        let before = tracking_map(vec![
            ("t", rmpv::Value::from(99u64)),
            ("v", rmpv::Value::Binary(vec![1u8; 64])),
        ]);
        let expected = tracking_map(vec![
            ("n", rmpv::Value::from(1280u64)),
            ("t", rmpv::Value::from(99u64)),
            ("v", rmpv::Value::Binary(vec![1u8; 64])),
        ]);
        assert_eq!(with_state_proof_next_round(&before, 1280), expected);

        let only_v = tracking_map(vec![("v", rmpv::Value::Binary(vec![1u8; 64]))]);
        let got = with_state_proof_next_round(&only_v, 5);
        assert_eq!(
            got,
            tracking_map(vec![
                ("n", rmpv::Value::from(5u64)),
                ("v", rmpv::Value::Binary(vec![1u8; 64])),
            ])
        );
        let only_t = tracking_map(vec![("t", rmpv::Value::from(1u64))]);
        assert_eq!(
            with_state_proof_next_round(&only_t, 5),
            tracking_map(vec![
                ("n", rmpv::Value::from(5u64)),
                ("t", rmpv::Value::from(1u64)),
            ])
        );
    }

    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct Pair {
        name: String,
        prev: String,
        block: String,
        error: String,
    }

    /// Every pair of `gz` (JSON lines), judged as go did.
    fn check_pairs(gz: &[u8]) -> usize {
        use base64::prelude::*;
        use std::io::{BufRead, BufReader};
        let header = |s: &str| {
            let block = algo_codec::decode_block(&BASE64_STANDARD.decode(s).unwrap()).unwrap();
            crate::round_delta::header(&block)
        };
        let mut n = 0;
        for line in BufReader::new(flate2::read::GzDecoder::new(gz)).lines() {
            let pair: Pair = serde_json::from_str(&line.unwrap()).unwrap();
            let (prev, next) = (header(&pair.prev), header(&pair.block));
            let ours = pre_check(&next, &prev)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert_eq!(ours, pair.error, "{} round {}", pair.name, next.round.0);
            n += 1;
        }
        n
    }

    /// go's `BlockHeader.PreCheck` of header pairs with congestion, bonus
    /// decays, votes and changes of protocol
    /// (`tools/ledger-validate-oracle precheck`).
    #[test]
    fn pre_check_matches_go() {
        let rows = include_bytes!("../tests/fixtures/header_precheck_go.jsonl.gz");
        assert_eq!(check_pairs(rows), 3947);
    }

    /// Mainnet follows its own rules: the headers around every change of
    /// protocol since v7 (first vote, vote deadline, switch) and around the
    /// decays of the bonus.
    #[test]
    fn pre_check_accepts_mainnet_headers() {
        let rows = include_bytes!("../tests/fixtures/header_pairs_mainnet.jsonl.gz");
        assert_eq!(check_pairs(rows), 176);
    }
}
