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

//! Quitting the crypto verifier and the agreement service while work is
//! pending: ports of go-algorand v5.1.2-stable's `agreement/shutdown_test.go`
//! and of the related tests in `cryptoVerifier_test.go` and `demux_test.go`
//! (issue #2806).
//!
//! Go holds the vote verifications in a stepped execution pool. The Rust
//! verifier has its own threads, so here the ledger lookup that every vote
//! verification starts with waits on a gate.

#![deny(unsafe_code)]

#[allow(dead_code, unused_imports)]
mod simulate;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use algo_agreement::codec;
use algo_agreement::crypto_verifier::AsyncCryptoVerifier;
use algo_agreement::events::InternalMessage;
use algo_agreement::pseudonode::{AsyncPseudonode, Pseudonode};
use algo_agreement::stubs::{StubBlockFactory, StubBlockValidator, StubEventsProcessingMonitor};
use algo_agreement::test_support::valid_proposal;
use algo_agreement::traits::{
    AgreementError, AgreementNetwork, BlockValidator, CryptoBundleRequest, CryptoProposalRequest,
    CryptoVerifier, CryptoVoteRequest, Message, MessageHandle, Tag, ValidatedBlock,
    AGREEMENT_VOTE_TAG, PROPOSAL_PAYLOAD_TAG, VOTE_BUNDLE_TAG,
};
use algo_agreement::{
    Clock, Parameters, Period, RawVote, Service, UnauthenticatedBundle, UnauthenticatedVote,
    VoteAuthenticator, BOTTOM, NEXT, SOFT,
};
use algo_agreement::{LedgerError, LedgerReader, OnlineAccountData};
use algo_types::{Address, Block, ConsensusParams, Digest, Round};
use crossbeam_channel::{Receiver, Sender};

use crate::simulate::setup_agreement::FixedRandomSource;
use crate::simulate::test_account::generate_n_accounts;
use crate::simulate::test_factory::{signing_keys_from_accounts, TestKeyManager};
use crate::simulate::test_ledger::TestLedger;
use crate::simulate::testing_clock::TestingClock;

/// The verifier's vote threads and the room before and after them.
const VOTE_WORKERS: usize = 16;
const VOTES_IN: usize = 16;
const VOTES_OUT: usize = 48;
const BUNDLE_WORKERS: usize = 2;

const TIMEOUT: Duration = Duration::from_secs(20);

/// A ledger whose lookups of the `held` accounts (all of them if `None`) wait
/// until the gate opens, i.e. its sender is dropped.
#[derive(Clone)]
struct GatedLedger {
    inner: TestLedger,
    held: Option<Arc<HashSet<Address>>>,
    gate: Receiver<()>,
    lookups: Arc<AtomicUsize>,
}

impl GatedLedger {
    fn new(inner: &TestLedger, held: Option<HashSet<Address>>) -> (Self, Sender<()>) {
        let (open, gate) = crossbeam_channel::bounded(0);
        let ledger = Self {
            inner: inner.clone(),
            held: held.map(Arc::new),
            gate,
            lookups: Arc::default(),
        };
        (ledger, open)
    }

    /// How many lookups of held accounts have started.
    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl LedgerReader for GatedLedger {
    fn seed(&self, round: Round) -> Result<algo_agreement::Seed, LedgerError> {
        self.inner.seed(round)
    }
    fn lookup_agreement(
        &self,
        round: Round,
        addr: &Address,
    ) -> Result<OnlineAccountData, LedgerError> {
        if self.held.as_ref().is_none_or(|h| h.contains(addr)) {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let _ = self.gate.recv();
        }
        self.inner.lookup_agreement(round, addr)
    }
    fn circulation(&self, rnd: Round, vote_rnd: Round) -> Result<u64, LedgerError> {
        self.inner.circulation(rnd, vote_rnd)
    }
    fn lookup_digest(&self, round: Round) -> Result<Digest, LedgerError> {
        self.inner.lookup_digest(round)
    }
    fn consensus_params(&self, round: Round) -> Result<ConsensusParams, LedgerError> {
        self.inner.consensus_params(round)
    }
    fn next_round(&self) -> Round {
        self.inner.next_round()
    }
    fn consensus_version(&self, round: Round) -> Result<String, LedgerError> {
        self.inner.consensus_version(round)
    }
    fn wait_for_round(&self, round: Round) -> Result<(), LedgerError> {
        self.inner.wait_for_round(round)
    }
    fn round_notify(&self, round: Round) -> Receiver<Round> {
        self.inner.round_notify(round)
    }
}

/// A ledger, and a bundle of real next-votes for bottom in its next round that
/// reaches the quorum.
fn ledger_and_bundle() -> (TestLedger, UnauthenticatedBundle) {
    let params =
        algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41).unwrap();
    let accounts = generate_n_accounts(6, Round(0), Round(1000), 10_000, 0x497);
    let ledger = TestLedger::new(
        &accounts,
        1_000_000_000_000,
        params,
        algo_types::CONSENSUS_V41.to_string(),
    );
    let key_manager = TestKeyManager::new(&accounts);
    let (signing_keys, _) = signing_keys_from_accounts(accounts);
    let mut pseudo = AsyncPseudonode::new(StubBlockFactory::default(), key_manager, ledger.clone());
    for (addr, keys) in signing_keys {
        pseudo.register_signing_keys(addr, keys);
    }
    let votes: Vec<_> = pseudo
        .make_votes(Round(1), Period(0), NEXT, BOTTOM, None)
        .expect("next votes")
        .into_iter()
        .map(|ev| {
            let uv = ev.input.unauthenticated_vote;
            VoteAuthenticator {
                sender: uv.raw_vote.sender,
                cred: uv.cred,
                sig: uv.sig,
            }
        })
        .collect();
    assert!(votes.len() >= 4, "too few voters selected");
    let bundle = UnauthenticatedBundle {
        round: Round(1),
        period: Period(0),
        step: NEXT,
        proposal: BOTTOM,
        votes,
        equivocation_votes: Vec::new(),
    };
    (ledger, bundle)
}

fn bundle_request(bundle: &UnauthenticatedBundle, task_index: u64) -> CryptoBundleRequest {
    CryptoBundleRequest {
        message: InternalMessage {
            tag: VOTE_BUNDLE_TAG.to_string(),
            unauthenticated_bundle: bundle.clone(),
            ..InternalMessage::default()
        },
        task_index,
        round: bundle.round,
    }
}

/// A vote by an account without keys.
fn keyless_vote(n: u64) -> UnauthenticatedVote {
    let mut sender = [0xEE; 32];
    sender[..8].copy_from_slice(&n.to_le_bytes());
    UnauthenticatedVote {
        raw_vote: RawVote {
            sender: Address(sender),
            round: Round(1),
            period: Period(0),
            step: SOFT,
            proposal: BOTTOM,
        },
        ..UnauthenticatedVote::default()
    }
}

fn vote_request(n: u64) -> CryptoVoteRequest {
    CryptoVoteRequest {
        message: InternalMessage {
            tag: AGREEMENT_VOTE_TAG.to_string(),
            unauthenticated_vote: keyless_vote(n),
            ..InternalMessage::default()
        },
        task_index: n,
        round: Round(1),
        period: Period(0),
    }
}

fn proposal_request(ledger: &TestLedger, proposer: Address) -> CryptoProposalRequest {
    CryptoProposalRequest {
        message: InternalMessage {
            tag: PROPOSAL_PAYLOAD_TAG.to_string(),
            unauthenticated_proposal: valid_proposal(ledger, Round(1), proposer),
            ..InternalMessage::default()
        },
        task_index: 0,
        round: Round(1),
        period: Period(0),
        pinned: false,
    }
}

fn wait_until(what: &str, happened: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !happened() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `f` on its own thread; the receiver gets a value when it returns.
fn in_background(f: impl FnOnce() + Send + 'static) -> Receiver<()> {
    let (done, finished) = crossbeam_channel::bounded(1);
    thread::spawn(move || {
        f();
        let _ = done.send(());
    });
    finished
}

fn quit_in_background<L, BV>(v: &Arc<AsyncCryptoVerifier<L, BV>>) -> Receiver<()>
where
    L: LedgerReader + Send + Sync + 'static,
    BV: BlockValidator + Send + Sync + 'static,
{
    let v = Arc::clone(v);
    in_background(move || v.quit())
}

/// A validation that ends only when it is cancelled.
struct UntilCancelled(Sender<()>);

impl BlockValidator for UntilCancelled {
    fn validate(&self, _: &Block) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        unreachable!("the verifier validates through validate_cancellable")
    }
    fn validate_cancellable(
        &self,
        _: &Block,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        let _ = self.0.send(());
        while !cancelled.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        Err(AgreementError::Other("context canceled".into()))
    }
}

/// go `TestCryptoVerifierQuitCancelsPayloadValidation`.
#[test]
fn quit_cancels_a_running_payload_validation() {
    let (ledger, bundle) = ledger_and_bundle();
    let request = proposal_request(&ledger, bundle.votes[0].sender);
    let (entered_tx, entered) = crossbeam_channel::bounded(1);
    // through an `Arc`, as the node shares its validator
    let validator = Arc::new(Arc::new(UntilCancelled(entered_tx)));
    let v = Arc::new(AsyncCryptoVerifier::new_with_validator(
        Arc::new(ledger),
        validator,
    ));
    v.verify_proposal(request);
    entered
        .recv_timeout(TIMEOUT)
        .expect("validation did not start");

    quit_in_background(&v)
        .recv_timeout(TIMEOUT)
        .expect("quit waited for the payload validation");
}

/// go `TestCryptoVerifierQuitStopsBundleEnqueue` and
/// `TestCryptoVerifierQuitWhileFeedingBundle`: the bundles stop at their next
/// vote, and the votes still queued are not verified.
#[test]
fn quit_stops_bundles_and_queued_votes() {
    let (inner, bundle) = ledger_and_bundle();
    let (ledger, open) = GatedLedger::new(&inner, None);
    let v = Arc::new(AsyncCryptoVerifier::new(Arc::new(ledger.clone())));

    // Every worker waits in its first lookup, and more votes are queued.
    for i in 0..BUNDLE_WORKERS as u64 {
        v.verify_bundle(bundle_request(&bundle, i));
    }
    for i in 0..(VOTE_WORKERS + VOTES_IN) as u64 {
        v.verify_vote(vote_request(i));
    }
    let held = BUNDLE_WORKERS + VOTE_WORKERS;
    wait_until("every worker to start", || ledger.lookups() == held);

    let done = quit_in_background(&v);
    wait_until("quit to start", || v.is_quitting());
    drop(open);
    done.recv_timeout(TIMEOUT).expect("quit did not return");
    assert_eq!(ledger.lookups(), held, "votes were verified after quit");
}

/// go `TestCryptoVerifierBundleDoesNotStarveVotes`: votes are verified while
/// every bundle worker is busy and another bundle is queued.
#[test]
fn bundles_do_not_starve_votes() {
    let (inner, bundle) = ledger_and_bundle();
    let voters = bundle.votes.iter().map(|va| va.sender).collect();
    let (ledger, open) = GatedLedger::new(&inner, Some(voters));
    let v = AsyncCryptoVerifier::new(Arc::new(ledger.clone()));

    let bundles = BUNDLE_WORKERS as u64 + 1;
    for i in 0..bundles {
        v.verify_bundle(bundle_request(&bundle, i));
    }
    wait_until("the bundles to start", || {
        ledger.lookups() == BUNDLE_WORKERS && v.channel_full(VOTE_BUNDLE_TAG)
    });

    let votes = (VOTE_WORKERS + VOTES_IN) as u64;
    for i in 0..votes {
        v.verify_vote(vote_request(i));
    }
    let mut verified = HashSet::new();
    for _ in 0..votes {
        let res = v
            .verified_votes()
            .recv_timeout(TIMEOUT)
            .expect("votes starved by bundles");
        assert!(res.err.is_some() && !res.cancelled);
        assert!(verified.insert(res.task_index), "duplicate response");
    }
    assert!(v.verified(VOTE_BUNDLE_TAG).is_empty());

    // The bundles are still verified once their lookups go through.
    drop(open);
    for _ in 0..bundles {
        let res = v
            .verified(VOTE_BUNDLE_TAG)
            .recv_timeout(TIMEOUT)
            .expect("bundle result");
        assert!(res.err.is_none() && !res.cancelled, "{:?}", res.err);
    }
}

/// go `TestAsyncVoteVerifierAbandon` and
/// `TestVerifiersQuitWithUndeliveredVoteResults`. Go's vote verifier serves the
/// crypto verifier and the pseudonode, and delivers all results in turn. Here
/// each kind of result has its own threads and channel, and the pseudonode
/// verifies its votes itself, so a result nobody reads must hold back neither
/// the other results nor quit.
#[test]
fn unread_vote_results_hold_back_neither_other_results_nor_quit() {
    let (ledger, bundle) = ledger_and_bundle();
    let proposal = proposal_request(&ledger, bundle.votes[0].sender);
    let v = Arc::new(AsyncCryptoVerifier::new(Arc::new(ledger)));
    // The output is full and every vote worker is blocked on it.
    for i in 0..(VOTES_OUT + VOTE_WORKERS + VOTES_IN) as u64 {
        v.verify_vote(vote_request(i));
    }
    wait_until("the vote workers to block", || {
        v.verified_votes().len() == VOTES_OUT && v.in_flight_verifications() == VOTE_WORKERS
    });

    v.verify_bundle(bundle_request(&bundle, 0));
    let res = v.verified(VOTE_BUNDLE_TAG).recv_timeout(TIMEOUT);
    assert!(res.expect("bundle result").err.is_none());
    v.verify_proposal(proposal);
    let res = v.verified(PROPOSAL_PAYLOAD_TAG).recv_timeout(TIMEOUT);
    assert!(res.expect("payload result").err.is_none());

    quit_in_background(&v)
        .recv_timeout(TIMEOUT)
        .expect("the verifier did not quit");
}

/// A network that delivers the votes it is given, and tells when it is gone.
struct VoteNetwork {
    votes: Receiver<Message>,
    _dropped: Sender<()>,
}

impl AgreementNetwork for VoteNetwork {
    fn messages(&self, tag: &Tag) -> Receiver<Message> {
        if tag.0 == AGREEMENT_VOTE_TAG {
            self.votes.clone()
        } else {
            crossbeam_channel::never()
        }
    }
    fn broadcast(&self, _: &Tag, _: &[u8]) -> Result<(), AgreementError> {
        Ok(())
    }
    fn relay(&self, _: &MessageHandle, _: &Tag, _: &[u8]) -> Result<(), AgreementError> {
        Ok(())
    }
    fn disconnect(&self, _: &MessageHandle) {}
    fn start(&self) {}
}

/// go `TestServiceShutdownWithUndeliveredVoteResults` and
/// `TestDemuxQuitWaitsForTokenizers`: `shutdown` returns although more votes
/// are pending than the verifier can hold, and when it does, nothing in the
/// service uses the network any more. (Go decodes messages on goroutines of
/// their own, which `demux.quit` waits for. Here the demux thread decodes them,
/// and `shutdown` joins it.)
#[test]
fn service_shutdown_with_undelivered_vote_results() {
    let (inner, _) = ledger_and_bundle();
    let (ledger, open) = GatedLedger::new(&inner, None);
    let crypto = Arc::new(AsyncCryptoVerifier::new(Arc::new(ledger.clone())));
    let (votes_tx, votes) = crossbeam_channel::unbounded();
    let (_dropped, network_gone) = crossbeam_channel::bounded(0);
    for n in 0..200 {
        votes_tx
            .send(Message {
                handle: None,
                data: codec::encode_vote(&keyless_vote(n)),
            })
            .unwrap();
    }
    let clock = TestingClock::new();
    let service = Service::new(Parameters {
        network: VoteNetwork { votes, _dropped },
        ledger: inner,
        key_manager: TestKeyManager::new(&[]),
        block_factory: StubBlockFactory::default(),
        block_validator: StubBlockValidator::accepting(),
        random_source: FixedRandomSource,
        monitor: StubEventsProcessingMonitor::new(),
        crypto: Arc::clone(&crypto),
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        crash_db: None,
        signing_keys: HashMap::new(),
    })
    .start();
    // The queue behind the workers need not be full: the demux stops reading
    // when it finds it full, and the workers may still take votes from it
    // after that. With no result to wake it, the demux then stays stopped.
    wait_until("every worker to hold a vote", || {
        ledger.lookups() == VOTE_WORKERS
    });
    assert!(!votes_tx.is_empty(), "all votes were read");
    assert_eq!(
        network_gone.try_recv(),
        Err(crossbeam_channel::TryRecvError::Empty)
    );

    clock.shutdown();
    let done = in_background(move || service.shutdown());
    wait_until("the verifier to quit", || crypto.is_quitting());
    drop(open);
    done.recv_timeout(TIMEOUT)
        .expect("Service.shutdown did not return");
    assert_eq!(
        network_gone.try_recv(),
        Err(crossbeam_channel::TryRecvError::Disconnected),
        "the network is still in use after shutdown"
    );
}
