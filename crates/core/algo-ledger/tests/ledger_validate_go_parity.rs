// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! go's `Ledger.Validate` of whole chains (`tools/ledger-validate-oracle`),
//! against the validator agreement uses and the apply of certified blocks.

use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use algo_agreement::{
    AgreementError, BlockValidator, PoolUnfinishedBlock, Seed, UnfinishedBlock, ValidatedBlock,
};
use algo_ledger::genesis::{
    make_genesis_block, parse_genesis_json, populate_store, seed_account_totals_from_genesis,
};
use algo_ledger::locked_base::LockedBase;
use algo_ledger::proposal_eval::{evaluate_proposal_check, evaluate_proposal_check_cancellable};
use algo_ledger::proposal_validator::LedgerValidator;
use algo_ledger::shadow_execute::ProposalCheck;
use algo_ledger::sqlite::SqliteLedger;
use algo_ledger::LedgerStore;
use algo_types::consensus::consensus_params_for_version;
use algo_types::{Address, Block, Round};
use base64::prelude::*;
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    genesis: String,
    /// What differs from the good block; empty for a block of the chain.
    name: String,
    block: String,
    /// go's rejection.
    error: String,
}

type Validator = LedgerValidator<algo_agreement::BlockValidatorBridge>;

fn start(genesis: &str) -> (Arc<Mutex<SqliteLedger>>, Validator) {
    let genesis = parse_genesis_json(genesis).unwrap();
    let mut l = SqliteLedger::open_in_memory().unwrap();
    l.begin_block().unwrap();
    populate_store(&mut l, &genesis).unwrap();
    seed_account_totals_from_genesis(&mut l, &genesis).unwrap();
    let block = make_genesis_block(&genesis).unwrap();
    let header = algo_codec::canonical_encode_block_header_from_block(&block);
    let data = algo_codec::canonical_encode_block(&block);
    l.put_block(0, &block.current_protocol, &header, &data)
        .unwrap();
    l.set_txn_counter(block.txn_counter);
    l.commit_block().unwrap();
    let ledger = Arc::new(Mutex::new(l));
    let validator = algo_ledger::agreement_block_validator_with_cache(
        block.genesis_id.clone(),
        block.genesis_hash,
        Some(block.timestamp),
        ledger.clone(),
        Arc::new(algo_validate::VerifiedTransactionCache::new(1000)),
    );
    (ledger, validator)
}

fn rows() -> impl Iterator<Item = Row> {
    let file = include_bytes!("fixtures/ledger_validate_go.jsonl.gz");
    BufReader::new(flate2::read::GzDecoder::new(&file[..]))
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
}

fn decode(row: &Row) -> Block {
    algo_codec::decode_block(&BASE64_STANDARD.decode(&row.block).unwrap()).unwrap()
}

fn add(ledger: &Mutex<SqliteLedger>, block: &Block) {
    let mut l = ledger.lock().unwrap();
    l.begin_block().unwrap();
    l.apply_block_caching_delta(block).unwrap();
    l.commit_block().unwrap();
}

/// The first chain, and its first two blocks.
fn two_blocks() -> (Arc<Mutex<SqliteLedger>>, Validator, [Block; 2]) {
    let mut rows = rows();
    let (ledger, validator) = start(&rows.next().unwrap().genesis);
    let mut good = rows.filter(|r| r.name.is_empty()).map(|r| decode(&r));
    let blocks = [good.next().unwrap(), good.next().unwrap()];
    (ledger, validator, blocks)
}

fn text(result: Result<Box<dyn ValidatedBlock>, AgreementError>) -> String {
    result.err().map(|e| e.to_string()).unwrap_or_default()
}

/// Rejected as in go, for the same or for an earlier reason, in other words.
/// (What needs no ledger is judged before the evaluation, so those rows are
/// not here: signatures, commitments, load, genesis id, group fees.)
const OTHER_WORDS: [&str; 9] = [
    "1 left out",
    "2 left out",
    "part of a group",
    "no asset",
    "no application",
    "program fails",
    "state proof",
    "wrong authorizer",
    "below the minimum balance",
];

/// Every block of the chains is accepted and every altered one rejected, in
/// go's words, and the good ones are applied.
#[test]
fn proposals_are_judged_as_in_go() {
    let mut chain = None;
    let mut wrong = Vec::new();
    let mut read_headers = [0; 2];
    for row in rows() {
        if !row.genesis.is_empty() {
            chain = Some(start(&row.genesis));
            continue;
        }
        let (ledger, validator) = chain.as_ref().unwrap();
        let bytes = BASE64_STANDARD.decode(&row.block).unwrap();
        let at = format!("round {}", ledger.lock().unwrap().current_round().0 + 1);
        let block = match algo_codec::decode_block(&bytes) {
            Ok(block) => block,
            Err(e) => {
                assert!(!row.error.is_empty(), "{at} {:?}: {e}", row.name);
                continue;
            }
        };
        let ours = match validator.validate(&block) {
            Ok(_) => String::new(),
            Err(e) => e.to_string(),
        };
        let evaluated = {
            let base = LockedBase::new(ledger, Round(block.round.0.wrapping_sub(1)));
            match evaluate_proposal_check(&base, &block) {
                ProposalCheck::Valid => String::new(),
                ProposalCheck::Violation(message) => message,
                ProposalCheck::NoVerdict(reason) => format!("no verdict: {reason}"),
            }
        };
        if row.name.starts_with("logic signature") {
            // The pool and gossip verify the same transaction alike.
            let context = algo_validate::VerificationContext {
                spec_addrs: algo_validate::SpecialAddresses {
                    fee_sink: block.fee_sink,
                    rewards_pool: block.rewards_pool,
                },
                consensus_version: block.current_protocol.clone(),
            };
            let mut stx = block.payset[0].clone();
            (stx.txn.genesis_id, stx.txn.genesis_hash) =
                (block.genesis_id.clone(), block.genesis_hash);
            let group = algo_validate::verify_transaction_group_cached(
                &[stx],
                &context,
                &consensus_params_for_version(&block.current_protocol).unwrap(),
                &algo_validate::VerifiedTransactionCache::new(1),
                Some(&algo_ledger::LedgerHeaders(ledger.clone())),
            );
            assert_eq!(group.is_ok(), row.error.is_empty(), "{at} {}", row.name);
            read_headers[usize::from(group.is_ok())] += 1;
        }
        if ours.is_empty() != row.error.is_empty() {
            wrong.push(format!(
                "{at} {:?}: ours {ours:?}, go {:.150?}",
                row.name, row.error
            ));
        } else if !evaluated.is_empty()
            && evaluated != row.error
            && !OTHER_WORDS.contains(&row.name.as_str())
        {
            wrong.push(format!(
                "TEXT {at} {:?}:
   ours {evaluated:.300?}
   go   {:.300?}",
                row.name, row.error
            ));
        }
        if row.name.is_empty() {
            add(ledger, &block);
            validator.set_prev_timestamp(block.timestamp);
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    assert!(read_headers.iter().all(|n| *n > 0), "{read_headers:?}");
}

/// A ledger that is busy, or behind the block, is waited for: go's
/// `Ledger.Validate` waits for the ledger too, and never accepts a block that
/// it did not evaluate.
#[test]
fn a_busy_or_lagging_ledger_is_waited_for() {
    let (ledger, validator, [one, two]) = two_blocks();
    std::thread::scope(|s| {
        let busy = ledger.lock().unwrap();
        let first = s.spawn(|| text(validator.validate(&one)));
        let second = s.spawn(|| text(validator.validate(&two)));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!first.is_finished() && !second.is_finished());
        drop(busy);
        assert_eq!(first.join().unwrap(), "");
        assert!(!second.is_finished(), "the ledger is at round 0");
        add(&ledger, &one);
        assert_eq!(second.join().unwrap(), "");
    });
}

/// go's `Ledger.Validate(ctx, ...)` returns `ctx.Err()` once the context is
/// cancelled (issue #2806).
#[test]
fn a_cancelled_validation_stops_waiting() {
    let (ledger, validator, [one, two]) = two_blocks();
    let cancelled = Arc::new(AtomicBool::new(false));
    std::thread::scope(|s| {
        let busy = ledger.lock().unwrap();
        let first = s.spawn(|| text(validator.validate_cancellable(&one, &cancelled)));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!first.is_finished());
        cancelled.store(true, Ordering::Release);
        assert_eq!(first.join().unwrap(), "context canceled");
        drop(busy);
    });
    let result = validator.validate_cancellable(&two, &cancelled);
    assert_eq!(text(result), "context canceled");
}

#[test]
fn a_committed_round_and_a_poisoned_ledger_are_rejections() {
    let (ledger, validator, [one, _]) = two_blocks();
    add(&ledger, &one);
    assert!(text(validator.validate(&one)).ends_with(
        "block evaluation for round 1 requires sequential evaluation while the latest round is 1"
    ));
    let held = ledger.clone();
    let poison = std::thread::spawn(move || {
        let _held = held.lock().unwrap();
        panic!("poison the ledger");
    });
    assert!(poison.join().is_err());
    assert!(text(validator.validate(&one)).ends_with("ledger lock poisoned"));
}

/// An evaluation that lost its base to a commit, or that was cancelled, says
/// nothing about the block.
#[test]
fn an_interrupted_evaluation_has_no_verdict() {
    let (ledger, _, [one, _]) = two_blocks();
    let base = LockedBase::new(&ledger, Round(0));
    let check = evaluate_proposal_check_cancellable(&base, &one, &Arc::new(true.into()), None);
    assert!(matches!(check, ProposalCheck::NoVerdict(_)), "{check:?}");

    let base = LockedBase::new(&ledger, Round(0));
    let advanced = ledger.clone();
    base.before_acquisition(3, move || {
        advanced.lock().unwrap().set_current_round(Round(1));
    });
    let check = evaluate_proposal_check(&base, &one);
    assert!(matches!(check, ProposalCheck::NoVerdict(_)), "{check:?}");
}

/// A block that agreement finishes (go `UnfinishedBlock.FinishBlock`) is valid
/// on every protocol; before payouts it has no proposer.
#[test]
fn finished_blocks_are_valid() {
    let mut validator = None;
    let (mut with, mut without) = (0, 0);
    for row in rows() {
        if !row.genesis.is_empty() {
            validator = Some(start(&row.genesis).1);
        } else if let Some(validator) = validator.take() {
            let good = decode(&row);
            let mut template = good.clone();
            template.proposer = Address::ZERO;
            template.proposer_payout = 0;
            let payouts = good.proposer != Address::ZERO;
            let proposer = if payouts {
                good.proposer
            } else {
                Address([9; 32])
            };
            let finished =
                PoolUnfinishedBlock::new(template).finish_block(Seed(good.seed), proposer, true);
            assert_eq!(finished.proposer, good.proposer);
            assert_eq!(
                text(validator.validate(&finished)),
                "",
                "{}",
                good.current_protocol
            );
            *(if payouts { &mut with } else { &mut without }) += 1;
        }
    }
    assert!(with > 0 && without > 0, "{with} {without}");
}
