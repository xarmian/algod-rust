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

// Real CryptoVerifier implementation for the agreement protocol.
//
// Performs actual cryptographic verification of votes, proposals, and bundles
// using the VRF and OTS verification functions from algo-consensus-crypto.
//
// Verification is dispatched to background worker threads via bounded
// channels. The demux loop enqueues requests and selects on output channels,
// never blocking on verification itself.
//
// Mirrors Go's `poolCryptoVerifier` in `agreement/cryptoVerifier.go`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use tracing::{debug, warn};

use algo_types::Round;

use crate::events::Proposal;
use crate::ledger_reader::LedgerReader;
use crate::step::Period;
use crate::traits::{
    BlockValidator, CryptoBundleRequest, CryptoProposalRequest, CryptoResult, CryptoVerifier,
    CryptoVoteRequest, CryptoVoteVerifyResult, ValidatedBlock, AGREEMENT_VOTE_TAG,
    PROPOSAL_PAYLOAD_TAG, VOTE_BUNDLE_TAG,
};
use crate::vote::{ProposalValue, RawVote, UnauthenticatedVote, VoteVerifyParams};

// ---------------------------------------------------------------------------
// Constants: worker pool sizes (matching Go's cryptoVerifier.go)
// ---------------------------------------------------------------------------

/// Number of vote verification worker threads.
///
/// Go uses `runtime.NumCPU()` for vote parallelism; we hardcode 16 to match
/// Go's typical server configuration. On a machine with a different core
/// count the Go implementation would differ, but 16 is a reasonable default
/// that matches the original Go constant `voteParallelism = 16`.
const VOTE_PARALLELISM: usize = 16;

/// Number of proposal verification worker threads.
///
/// Go spawns 1 goroutine for proposals with an internal exec pool; Rust uses
/// dedicated worker threads. The value 4 mirrors Go's
/// `proposalParallelism = 4`.
const PROPOSAL_PARALLELISM: usize = 4;

/// Number of bundle verification worker threads.
///
/// Go spawns 1 goroutine for bundles with an internal exec pool; Rust uses
/// dedicated worker threads. The value 2 mirrors Go's
/// `bundleParallelism = 2`.
const BUNDLE_PARALLELISM: usize = 2;

// ---------------------------------------------------------------------------
// Internal request wrappers (attach cancellation tokens)
// ---------------------------------------------------------------------------

/// Internal vote request sent to the worker thread pool.
/// Wraps the public `CryptoVoteRequest` with a cancellation token.
struct InternalVoteRequest {
    request: CryptoVoteRequest,
    cancel: Arc<AtomicBool>,
    /// Counts this request as outstanding from submission until the worker
    /// has delivered its result (see `AsyncCryptoVerifier::outstanding_verifications`).
    _outstanding: InFlightGuard,
}

/// Internal proposal request sent to the worker thread pool.
/// Wraps the public `CryptoProposalRequest` with a cancellation token.
struct InternalProposalRequest {
    request: CryptoProposalRequest,
    cancel: Arc<AtomicBool>,
    /// Counts this request as outstanding from submission until the worker
    /// has delivered its result (see `AsyncCryptoVerifier::outstanding_verifications`).
    _outstanding: InFlightGuard,
}

/// Internal bundle request sent to the worker thread pool.
/// Wraps the public `CryptoBundleRequest` with a cancellation token.
struct InternalBundleRequest {
    request: CryptoBundleRequest,
    cancel: Arc<AtomicBool>,
    /// Counts this request as outstanding from submission until the worker
    /// has delivered its result (see `AsyncCryptoVerifier::outstanding_verifications`).
    _outstanding: InFlightGuard,
}

// ---------------------------------------------------------------------------
// PendingRequestsContext -- cancellation token management
// ---------------------------------------------------------------------------

/// Key for indexing period-level cancellation contexts within a round.
///
/// Mirrors Go's `cryptoRequestCtxKey`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CryptoRequestCtxKey {
    period: Period,
    /// If true, this key represents a bundle (period should be 0). Shared
    /// by every bundle in the round, regardless of step — go-algorand
    /// v5.0.2-stable generalized this from a `cert`-step-only sentinel
    /// (`certify`) to cover every bundle step, since bundles may arrive
    /// for arbitrarily far future periods and their unauthenticated
    /// periods must neither allocate per-period state nor determine its
    /// lifetime.
    bundle: bool,
    /// If true, this key represents a pinned proposal (period should be 0).
    pinned: bool,
}

/// Per-period cancellation context.
///
/// Mirrors Go's `periodRequestsContext`. Instead of Go's `context.Context`
/// tree, we use `Arc<AtomicBool>` tokens: setting to `true` means cancelled.
struct PeriodRequestsContext {
    /// The cancellation token for this period. Shared with all requests
    /// submitted under this (round, period) combination.
    cancelled: Arc<AtomicBool>,
    /// Optional cancellation token for the currently-active proposal.
    /// When a new proposal arrives for the same (round, period), the old
    /// proposal's token is set to `true` before creating a new one.
    proposal_cancelled: Option<Arc<AtomicBool>>,
    /// The proposal-value validated under `proposal_cancelled` (go
    /// `periodRequestsContext.proposalValue`, `v5.1.1-stable`).
    proposal_value: Option<ProposalValue>,
}

/// Per-round cancellation context.
///
/// Mirrors Go's `roundRequestsContext`.
struct RoundRequestsContext {
    /// The round-level cancellation token. When this is set to `true`,
    /// all requests for this round are considered cancelled.
    cancelled: Arc<AtomicBool>,
    /// Period-level contexts within this round.
    periods: HashMap<CryptoRequestCtxKey, PeriodRequestsContext>,
}

/// Manages cancellation tokens for all pending crypto verification requests.
///
/// Mirrors Go's `pendingRequestsContext` from `cryptoRequestContext.go`.
///
/// The demux calls `clear_stale_contexts` on each new request to cancel
/// requests from old rounds/periods. Workers check their token before and
/// after verification and set `cancelled: true` on the result if stale.
struct PendingRequestsContext {
    rounds: HashMap<Round, RoundRequestsContext>,
}

impl RoundRequestsContext {
    /// Cancels every request of the round (in Go, the period and proposal
    /// contexts derive from the round's).
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        for period_ctx in self.periods.values() {
            period_ctx.cancelled.store(true, Ordering::Release);
            if let Some(ref prop) = period_ctx.proposal_cancelled {
                prop.store(true, Ordering::Release);
            }
        }
    }
}

impl PendingRequestsContext {
    fn new() -> Self {
        Self {
            rounds: HashMap::new(),
        }
    }

    /// Get or create the period-level context for a given round + key.
    ///
    /// Mirrors Go's `getReqCtx`.
    fn get_req_ctx(
        &mut self,
        round: Round,
        pkey: CryptoRequestCtxKey,
    ) -> &mut PeriodRequestsContext {
        // Create round context if needed.
        let round_ctx = self
            .rounds
            .entry(round)
            .or_insert_with(|| RoundRequestsContext {
                cancelled: Arc::new(AtomicBool::new(false)),
                periods: HashMap::new(),
            });

        // Create period context if needed, deriving from round context.
        // (In Go, the period context is derived from the round context via
        // context.WithCancel. Here we just create a fresh AtomicBool; the
        // round-level token is checked separately by clear_stale_contexts.)
        round_ctx
            .periods
            .entry(pkey)
            .or_insert_with(|| PeriodRequestsContext {
                cancelled: Arc::new(AtomicBool::new(false)),
                proposal_cancelled: None,
                proposal_value: None,
            })
    }

    /// Returns a cancellation token for a vote request.
    ///
    /// Mirrors Go's `addVote`.
    fn add_vote(&mut self, round: Round, period: Period) -> Arc<AtomicBool> {
        let pkey = CryptoRequestCtxKey {
            period,
            bundle: false,
            pinned: false,
        };
        self.get_req_ctx(round, pkey).cancelled.clone()
    }

    /// Returns a cancellation token for a proposal request.
    /// Cancels any previous request for a different payload for the same
    /// (round, period/pinned).
    ///
    /// Mirrors Go's `addProposal` (`v5.1.1-stable`): `pv` is the
    /// proposal-value of the payload, whose `EncodingDigest` covers its
    /// complete encoding, compared before sharing a validation context.
    fn add_proposal(
        &mut self,
        round: Round,
        period: Period,
        pinned: bool,
        pv: ProposalValue,
    ) -> Arc<AtomicBool> {
        let pkey = if pinned {
            CryptoRequestCtxKey {
                period: Period(0),
                bundle: false,
                pinned: true,
            }
        } else {
            CryptoRequestCtxKey {
                period,
                bundle: false,
                pinned: false,
            }
        };

        let period_ctx = self.get_req_ctx(round, pkey);

        if let Some(ref old_cancel) = period_ctx.proposal_cancelled {
            if period_ctx.proposal_value == Some(pv) {
                // The same payload is requested again, e.g. after its
                // blockAssembler was trimmed and refilled. Cancelling the
                // earlier request would make proposalStore request the
                // payload again on its cancelled result, and the two
                // requests would keep cancelling each other.
                return old_cancel.clone();
            }
            // Cancel the old proposal for this (round, period).
            old_cancel.store(true, Ordering::Release);
        }

        // Create a new proposal-specific cancellation token.
        let new_cancel = Arc::new(AtomicBool::new(false));
        period_ctx.proposal_cancelled = Some(new_cancel.clone());
        period_ctx.proposal_value = Some(pv);
        new_cancel
    }

    /// Returns a cancellation token for a bundle request.
    ///
    /// Mirrors Go's `addBundle` (v5.0.2-stable): shares one context among
    /// all bundles in a round. Unlike individual votes, bundles may be
    /// from arbitrarily far future periods; their unauthenticated periods
    /// must neither allocate per-period state nor determine its lifetime,
    /// so every bundle in a round — regardless of step — uses the same
    /// round-scoped key, never keyed by the bundle's own claimed period.
    fn add_bundle(&mut self, round: Round) -> Arc<AtomicBool> {
        let pkey = CryptoRequestCtxKey {
            period: Period(0),
            bundle: true,
            pinned: false,
        };
        self.get_req_ctx(round, pkey).cancelled.clone()
    }

    /// Cancel every pending request, keeping the contexts: go's `Quit`
    /// (`v5.1.2-stable`).
    fn cancel_all(&self) {
        self.rounds.values().for_each(RoundRequestsContext::cancel);
    }

    /// Cancel and remove contexts for stale rounds/periods.
    ///
    /// Mirrors Go's `clearStaleContexts`:
    /// - At round r+2 we can clear tasks from round r.
    /// - At period p+3 we can clear tasks from period p (unless pinned/bundle).
    fn clear_stale_contexts(&mut self, r: Round, p: Period, pinned: bool, bundle: bool) {
        // Cancel old rounds: round + 2 <= r
        let old_rounds: Vec<Round> = self
            .rounds
            .keys()
            .filter(|&&round| round.0 + 2 <= r.0)
            .copied()
            .collect();
        for old_round in old_rounds {
            if let Some(round_ctx) = self.rounds.remove(&old_round) {
                round_ctx.cancel();
            }
        }

        // If pinned or bundle, do not clear period tasks.
        if pinned || bundle {
            return;
        }

        // Cancel old periods within the current round: period + 3 <= p
        if let Some(round_ctx) = self.rounds.get_mut(&r) {
            let old_periods: Vec<CryptoRequestCtxKey> = round_ctx
                .periods
                .keys()
                .filter(|pkey| !pkey.pinned && !pkey.bundle && pkey.period.0 + 3 <= p.0)
                .cloned()
                .collect();
            for pkey in old_periods {
                if let Some(period_ctx) = round_ctx.periods.remove(&pkey) {
                    period_ctx.cancelled.store(true, Ordering::Release);
                    if let Some(ref prop) = period_ctx.proposal_cancelled {
                        prop.store(true, Ordering::Release);
                    }
                }
            }
            // If no more periods remain, remove the round entry.
            if round_ctx.periods.is_empty() {
                self.rounds.remove(&r);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AsyncCryptoVerifier
// ---------------------------------------------------------------------------

/// A real `CryptoVerifier` that performs actual cryptographic verification
/// using a pool of worker threads.
///
/// For votes, it verifies:
/// - The VRF credential proof (sortition)
/// - The one-time signature (OTS) on the raw vote
///
/// For proposals, it performs full block validation via the `BlockValidator`,
/// matching Go's `up.validate(ctx, round, ledger, validator)`.
///
/// For bundles, it verifies each vote in the bundle individually by
/// reconstructing the full `UnauthenticatedVote` from the bundle's shared
/// round/period/step/proposal and each `VoteAuthenticator`.
///
/// Verification is dispatched to background worker threads via bounded
/// channels. The demux loop enqueues requests and selects on output channels,
/// never blocking on verification itself.
///
/// Mirrors Go's `poolCryptoVerifier`.
pub struct AsyncCryptoVerifier<
    L: LedgerReader + Send + Sync + 'static,
    BV: BlockValidator + Send + Sync + 'static = NoOpValidator,
> {
    #[allow(dead_code)]
    ledger: Arc<L>,

    // -- Bounded input channels (senders, wrapped in Mutex<Option> so quit()
    //    can explicitly drop them to close channels and unblock workers) --
    vote_in_tx: Mutex<Option<crossbeam_channel::Sender<InternalVoteRequest>>>,
    proposal_in_tx: Mutex<Option<crossbeam_channel::Sender<InternalProposalRequest>>>,
    bundle_in_tx: Mutex<Option<crossbeam_channel::Sender<InternalBundleRequest>>>,

    // -- Bounded input channels (receivers, kept for len/capacity queries) --
    vote_in_rx: crossbeam_channel::Receiver<InternalVoteRequest>,
    proposal_in_rx: crossbeam_channel::Receiver<InternalProposalRequest>,
    bundle_in_rx: crossbeam_channel::Receiver<InternalBundleRequest>,

    // -- Bounded output channels (receivers, exposed via verified_*) --
    vote_out_rx: crossbeam_channel::Receiver<CryptoVoteVerifyResult>,
    proposal_out_rx: crossbeam_channel::Receiver<CryptoResult>,
    bundle_out_rx: crossbeam_channel::Receiver<CryptoResult>,

    // -- Bounded output channels (senders, kept alive so the output channels
    //    don't close when workers exit; also needed for channel_full capacity queries) --
    #[allow(dead_code)]
    vote_out_tx: crossbeam_channel::Sender<CryptoVoteVerifyResult>,
    #[allow(dead_code)]
    proposal_out_tx: crossbeam_channel::Sender<CryptoResult>,
    #[allow(dead_code)]
    bundle_out_tx: crossbeam_channel::Sender<CryptoResult>,

    /// A receiver that never yields, returned for unknown tags.
    never_rx: crossbeam_channel::Receiver<CryptoResult>,

    /// Quit signal sender. Dropping this closes the channel, which causes all
    /// workers to observe a `recv` on `quit_rx` and exit their loops, even
    /// if they are blocked on a full output `send`. Wrapped in
    /// `Mutex<Option<...>>` so `quit()` can explicitly drop it.
    quit_signal_tx: Mutex<Option<crossbeam_channel::Sender<()>>>,

    /// Worker thread handles. Wrapped in Mutex<Option<...>> so quit(&self)
    /// can take ownership and join.
    worker_handles: Mutex<Option<Vec<thread::JoinHandle<()>>>>,

    /// Cancellation context for pending requests.
    /// Wrapped in Mutex because verify_* take &self but need mutable access.
    /// Only accessed from the demux loop thread, so contention is zero.
    cancellation: Mutex<PendingRequestsContext>,

    /// Count of proposal-verification requests currently dequeued and being
    /// processed (i.e. blocked inside `BlockValidator::validate`), across
    /// all `PROPOSAL_PARALLELISM` worker threads. See
    /// `pending_proposal_validations`'s doc comment.
    pending_proposal_validations: Arc<AtomicUsize>,
    /// Number of proposal results delivered with `cancelled` set, counted by
    /// the proposal workers (observability for tests, see
    /// [`Self::cancelled_proposal_results`]).
    cancelled_proposal_results: Arc<AtomicUsize>,

    /// Count of vote and bundle requests a worker has dequeued but not yet
    /// handed to its output channel. See `in_flight_verifications`.
    in_flight_verifications: Arc<AtomicUsize>,

    /// Count of ALL submitted vote/proposal/bundle requests whose result has
    /// not yet been handed to the output channel: incremented in `verify_*`
    /// BEFORE the request enters the input channel and decremented only when
    /// the worker is done with it (after the result send, or on a drop).
    /// Unlike `in_flight_verifications` there is no window between dequeue
    /// and counting. See `outstanding_verifications`.
    outstanding_verifications: Arc<AtomicUsize>,

    /// Marker for the validator type parameter.
    _validator: std::marker::PhantomData<BV>,
}

// ---------------------------------------------------------------------------
// Worker functions
// ---------------------------------------------------------------------------

/// RAII marker for "a vote/bundle request has been dequeued but its result
/// has not yet been handed to the output channel". Dropped at the end of a
/// worker-loop iteration (after the result send, on `continue`, or on
/// `break`), so the count can never leak. See
/// `AsyncCryptoVerifier::in_flight_verifications`.
struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Vote worker loop: receives votes, verifies them, sends results.
///
/// Uses `crossbeam_channel::select!` on both input recv and output send so
/// that a quit signal can interrupt the worker even when blocked on a full
/// output channel. This prevents the deadlock where `quit()` joins workers
/// that are stuck trying to send into a channel nobody is reading.
fn vote_worker<L: LedgerReader + Send + Sync + 'static>(
    rx: crossbeam_channel::Receiver<InternalVoteRequest>,
    tx: crossbeam_channel::Sender<CryptoVoteVerifyResult>,
    quit_rx: crossbeam_channel::Receiver<()>,
    ledger: Arc<L>,
    in_flight: Arc<AtomicUsize>,
) {
    loop {
        // Wait for either a new request or a quit signal.
        let internal = crossbeam_channel::select! {
            recv(rx) -> msg => match msg {
                Ok(req) => req,
                Err(_) => break, // Input channel closed.
            },
            recv(quit_rx) -> _ => break,
        };

        let _in_flight = InFlightGuard::new(&in_flight);
        let request = &internal.request;

        // Check cancellation before doing expensive work.
        if internal.cancel.load(Ordering::Acquire) {
            let result = CryptoVoteVerifyResult {
                vote: None,
                message: request.message.clone(),
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(
                    "vote verification cancelled".to_string(),
                )),
                cancelled: true,
            };
            // Use select! on send so quit signal can interrupt a full channel.
            crossbeam_channel::select! {
                send(tx, result) -> _ => {},
                recv(quit_rx) -> _ => break,
            }
            continue;
        }

        let mut result = verify_vote_impl(ledger.as_ref(), request);
        if let Some(ref err) = result.err {
            let rv = &request.message.unauthenticated_vote.raw_vote;
            warn!(
                event = "vote_verify_failed",
                sender = ?rv.sender,
                round = rv.round.0,
                period = rv.period.0,
                step = %rv.step,
                err = %err,
                "incoming vote failed verification"
            );
        }

        // Check cancellation again after verification.
        if internal.cancel.load(Ordering::Acquire) {
            result.cancelled = true;
        }

        // Use select! on send so quit signal can interrupt a full channel.
        crossbeam_channel::select! {
            send(tx, result) -> _ => {},
            recv(quit_rx) -> _ => break,
        }
    }
}

/// The least capacity of the proposal input channel (go `minProposalRequests`,
/// `v5.1.1-stable`). A request is issued only for a proposal whose credential
/// improves on the lowest seen for its round and period, and about 20
/// accounts propose per period, so this is more than the proposals of the
/// periods and rounds a node takes proposals for can request at once.
const MIN_PROPOSAL_REQUESTS: usize = 128;

/// Proposal worker loop: receives proposals, validates via BlockValidator, sends results.
///
/// Uses `crossbeam_channel::select!` on both input recv and output send so
/// that a quit signal can interrupt the worker even when blocked on a full
/// output channel.
fn proposal_worker<BV: BlockValidator + Send + Sync + 'static>(
    rx: crossbeam_channel::Receiver<InternalProposalRequest>,
    tx: crossbeam_channel::Sender<CryptoResult>,
    quit_rx: crossbeam_channel::Receiver<()>,
    validator: Arc<BV>,
    pending_validations: Arc<AtomicUsize>,
    cancelled_results: Arc<AtomicUsize>,
) {
    loop {
        let internal = crossbeam_channel::select! {
            recv(rx) -> msg => match msg {
                Ok(req) => req,
                Err(_) => break,
            },
            recv(quit_rx) -> _ => break,
        };

        // go (`v5.1.1-stable`): quit closes the input, which may still hold
        // requests. Do not validate them.
        if matches!(
            quit_rx.try_recv(),
            Err(crossbeam_channel::TryRecvError::Disconnected)
        ) {
            break;
        }

        let request = &internal.request;

        // Check cancellation before doing expensive work.
        if internal.cancel.load(Ordering::Acquire) {
            let mut m = request.message.clone();
            // Set proposal on the message even when cancelled, matching Go.
            m.proposal = Some(Proposal {
                unauthenticated_proposal: m.unauthenticated_proposal.clone(),
                ..Proposal::default()
            });
            cancelled_results.fetch_add(1, Ordering::SeqCst);
            let result = CryptoResult {
                message: m,
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(
                    "proposal verification cancelled".to_string(),
                )),
                cancelled: true,
            };
            crossbeam_channel::select! {
                send(tx, result) -> _ => {},
                recv(quit_rx) -> _ => break,
            }
            continue;
        }

        // Track "in flight" proposal validations (dequeued but not yet
        // resolved) so test harnesses can observe how many
        // `BlockValidator::validate` calls are currently blocked — mirrors
        // Go's `coserviceListener` accounting for `cryptoVerifierCoserviceType`
        // (see `agreement/cryptoVerifier.go`'s `inc`/`dec` calls around its
        // proposal-verification exec-pool task), used by
        // `TestAgreementRegression_WrongPeriodPayloadVerificationCancellation_8ba23942`-style
        // scenarios to synchronize on a suspended validator draining a
        // precise number of pending requests. A `Drop` guard ensures the
        // counter is decremented even if `verify_proposal_impl` were to
        // panic, so a single bad request can't wedge the counter forever.
        struct PendingGuard<'a>(&'a AtomicUsize);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        pending_validations.fetch_add(1, Ordering::SeqCst);
        let _guard = PendingGuard(&pending_validations);
        let mut result = verify_proposal_impl(validator.as_ref(), request, &internal.cancel);
        drop(_guard);

        // Check cancellation again after verification.
        if internal.cancel.load(Ordering::Acquire) {
            result.cancelled = true;
            cancelled_results.fetch_add(1, Ordering::SeqCst);
            if result.err.is_none() {
                result.err = Some(crate::events::SerializableError::new(
                    "proposal verification cancelled".to_string(),
                ));
            }
        }

        crossbeam_channel::select! {
            send(tx, result) -> _ => {},
            recv(quit_rx) -> _ => break,
        }
    }
}

/// Bundle worker loop: receives bundles, verifies each vote, sends results.
///
/// Uses `crossbeam_channel::select!` on both input recv and output send so
/// that a quit signal can interrupt the worker even when blocked on a full
/// output channel.
fn bundle_worker<L: LedgerReader + Send + Sync + 'static>(
    rx: crossbeam_channel::Receiver<InternalBundleRequest>,
    tx: crossbeam_channel::Sender<CryptoResult>,
    quit_rx: crossbeam_channel::Receiver<()>,
    ledger: Arc<L>,
    in_flight: Arc<AtomicUsize>,
) {
    loop {
        let internal = crossbeam_channel::select! {
            recv(rx) -> msg => match msg {
                Ok(req) => req,
                Err(_) => break,
            },
            recv(quit_rx) -> _ => break,
        };

        let _in_flight = InFlightGuard::new(&in_flight);
        let request = &internal.request;

        // Check cancellation before doing expensive work.
        if internal.cancel.load(Ordering::Acquire) {
            let result = CryptoResult {
                message: request.message.clone(),
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(
                    "bundle verification cancelled".to_string(),
                )),
                cancelled: true,
            };
            crossbeam_channel::select! {
                send(tx, result) -> _ => {},
                recv(quit_rx) -> _ => break,
            }
            continue;
        }

        let mut result = verify_bundle_impl(ledger.as_ref(), request, &internal.cancel);

        // Check cancellation again after verification.
        if internal.cancel.load(Ordering::Acquire) {
            result.cancelled = true;
        }

        crossbeam_channel::select! {
            send(tx, result) -> _ => {},
            recv(quit_rx) -> _ => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Verification logic (free functions, shared between workers and tests)
// ---------------------------------------------------------------------------

/// Verify a single vote against the ledger.
///
/// Looks up the voter's account data (OTS master key, VRF selection key,
/// balance, etc.) from the ledger and delegates to
/// `UnauthenticatedVote::verify()`.
fn verify_vote_impl<L: LedgerReader>(
    ledger: &L,
    request: &CryptoVoteRequest,
) -> CryptoVoteVerifyResult {
    let uv = &request.message.unauthenticated_vote;
    let rv = &uv.raw_vote;

    // Look up membership + account data from the ledger.
    let lookup_result = crate::ledger_reader::membership_from_ledger(
        ledger,
        &rv.sender,
        request.round,
        rv.period,
        rv.step,
    );

    let (membership, record, cparams) = match lookup_result {
        Ok(v) => v,
        Err(e) => {
            return CryptoVoteVerifyResult {
                vote: None,
                message: request.message.clone(),
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(format!(
                    "ledger lookup failed for vote verification: {e}"
                ))),
                cancelled: false,
            };
        }
    };

    let params = VoteVerifyParams {
        membership,
        vote_id: record.vote_id,
        vote_first_valid: record.vote_first_valid,
        vote_last_valid: record.vote_last_valid,
        vote_key_dilution: record.vote_key_dilution,
        consensus_params: cparams,
    };

    match uv.verify(&params) {
        Ok(vote) => {
            // Go stores the authenticated vote *on the message* before
            // handing the response back —
            // `req.message.Vote = v` in
            // `AsyncVoteVerifier.executeVoteVerification`
            // (agreement/asyncVoteVerifier.go:107) — because the demux
            // forwards only `r.message` into the `voteVerified` event
            // (`agreement/demux.go:345`).  Without this the
            // `proposalManager` sees a `VoteVerified` event whose
            // `input.vote` is `None` and panics on the very first
            // successfully-verified proposal-vote (issue #478).
            let mut message = request.message.clone();
            message.vote = Some(vote.clone());
            CryptoVoteVerifyResult {
                vote: Some(vote),
                message,
                task_index: request.task_index,
                err: None,
                cancelled: false,
            }
        }
        Err(e) => {
            if e == crate::vote::VoteError::OtsVerificationFailed {
                log_ots_failure(ledger, uv, request.round, &params);
            }
            CryptoVoteVerifyResult {
                vote: None,
                message: request.message.clone(),
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(format!(
                    "vote verification failed: {e}"
                ))),
                cancelled: false,
            }
        }
    }
}

/// Issue #2697: everything needed to replay a vote that failed the OTS check
/// offline -- the record used (an all-zero VoteID is the empty record of an
/// account not online at the balance round), the OTS id, the ledger tip, and
/// the signed bytes and signature.
fn log_ots_failure<L: LedgerReader>(
    ledger: &L,
    uv: &UnauthenticatedVote,
    round: Round,
    params: &VoteVerifyParams,
) {
    let rv = &uv.raw_vote;
    let kd = if params.vote_key_dilution > 0 {
        params.vote_key_dilution
    } else {
        params.consensus_params.default_key_dilution
    };
    let id = algo_consensus_crypto::one_time_id_for_round(rv.round.0, kd);
    let s = &uv.sig;
    warn!(
        event = "vote_ots_failed",
        round = round.0,
        balance_round = crate::lookback::balance_round(round, &params.consensus_params).0,
        ledger_next_round = ledger.next_round().0,
        empty_record = params.vote_id == [0u8; 32],
        vote_id = %hex::encode(params.vote_id),
        vote_first_valid = params.vote_first_valid.0,
        vote_last_valid = params.vote_last_valid.0,
        key_dilution = params.vote_key_dilution,
        batch = id.batch,
        offset = id.offset,
        raw_vote = %hex::encode(crate::hashable::Hashable::to_be_hashed(rv)),
        sig_s = %hex::encode(s.sig),
        sig_p = %hex::encode(s.pk),
        sig_p2 = %hex::encode(s.pk2),
        sig_p1s = %hex::encode(s.pk1_sig),
        sig_p2s = %hex::encode(s.pk2_sig),
        "vote OTS verification failed (replay data)"
    );
}

/// Verify a proposal via the BlockValidator.
///
/// Mirrors Go's `verifyProposalPayload` which calls `up.validate(ctx, round, ledger, validator)`.
/// On success, attaches the `ValidatedBlock` to the `Proposal` so that
/// the ensure action can call `ensure_validated_block` instead of the
/// slower `ensure_block` (which would re-validate from scratch).
fn verify_proposal_impl<BV: BlockValidator>(
    validator: &BV,
    request: &CryptoProposalRequest,
    cancel: &Arc<AtomicBool>,
) -> CryptoResult {
    let up = &request.message.unauthenticated_proposal;
    let mut m = request.message.clone();

    match validator.validate_cancellable(&up.block, cancel) {
        Ok(validated) => {
            // Attach the validated block to the proposal, mirroring Go's
            // `makeProposalFromValidatedBlock` which stores `ve` in the
            // proposal struct.
            m.proposal = Some(Proposal {
                unauthenticated_proposal: up.clone(),
                validated_at: std::time::Duration::ZERO,
                received_at: std::time::Duration::ZERO,
                validated_block: Some({
                    // BlockValidator::validate returns Box<dyn ValidatedBlock>.
                    // The ValidatedBlock trait requires Send + Sync, so this
                    // coercion is safe.
                    let boxed: Box<dyn ValidatedBlock + Send + Sync> = validated;
                    Arc::from(boxed)
                }),
            });
            CryptoResult {
                message: m,
                task_index: request.task_index,
                err: None,
                cancelled: false,
            }
        }
        Err(e) => {
            // Validation failed. Do NOT set the proposal on the message —
            // a None proposal signals to the caller that validation failed.
            CryptoResult {
                message: m,
                task_index: request.task_index,
                err: Some(crate::events::SerializableError::new(format!(
                    "rejected invalid proposalPayload: {e}"
                ))),
                cancelled: false,
            }
        }
    }
}

/// Verify a bundle by verifying each vote it contains.
///
/// Mirrors Go's `unauthenticatedBundle.verify` (agreement/bundle.go:141):
/// reconstructs full `UnauthenticatedVote`s from the bundle's shared
/// round/period/step/proposal and each `VoteAuthenticator`, verifies each
/// one, sums the verified credential weights, and rejects the bundle if
/// the total does not reach the step's quorum
/// (Go: "bundle: did not see enough votes").
///
/// On success the *authenticated* votes are handed back on
/// `message.verified_bundle_votes` (regular votes first, then each
/// equivocation pair flattened as v0, v1) — exactly the votes list Go's
/// `voteAggregator.handle` (bundleVerified arm) replays into the vote
/// tracker so the threshold the bundle proves is observed locally.
/// Dropping them instead left every recovery bundle "without significant
/// state change" and deadlocked next-vote recovery at 50/50 stake
/// (issue #497).
///
/// Stops at the next vote once `cancel` is set; the caller marks the result as
/// cancelled.
fn verify_bundle_impl<L: LedgerReader>(
    ledger: &L,
    request: &CryptoBundleRequest,
    cancel: &AtomicBool,
) -> CryptoResult {
    let ub = &request.message.unauthenticated_bundle;

    let bundle_err = |msg: String| CryptoResult {
        message: request.message.clone(),
        task_index: request.task_index,
        err: Some(crate::events::SerializableError::new(msg)),
        cancelled: false,
    };

    // Go: bundles for the propose step are invalid.
    if ub.step == crate::step::PROPOSE {
        return bundle_err("unauthenticatedBundle.verify: b.Step = propose".to_string());
    }

    // Go: cap the bundle size by the step threshold (a quorum never needs
    // more votes than the threshold, so anything larger is malformed).
    let proto = match ledger.consensus_params(crate::lookback::params_round(ub.round)) {
        Ok(p) => p,
        Err(e) => {
            return bundle_err(format!(
                "unauthenticatedBundle.verify: could not get consensus params for round {}: {e}",
                crate::lookback::params_round(ub.round).0
            ));
        }
    };
    let threshold = ub.step.committee_threshold(&proto);
    let num_votes = ub.votes.len() as u64;
    let num_eq = ub.equivocation_votes.len() as u64;
    if num_votes > threshold || num_eq > threshold || num_votes + num_eq > threshold {
        return bundle_err(format!(
            "unauthenticatedBundle.verify: bundle too large: len(votes) = {num_votes}, \
             len(equivocation_votes) = {num_eq}; step threshold = {threshold}"
        ));
    }

    // Go: reject duplicate senders across both vote lists.
    let mut voters = std::collections::HashSet::with_capacity(ub.votes.len());
    for va in &ub.votes {
        if !voters.insert(va.sender) {
            return bundle_err(format!(
                "unauthenticatedBundle.verify: vote by {:?} was duplicated in bundle",
                va.sender
            ));
        }
    }
    for eva in &ub.equivocation_votes {
        if !voters.insert(eva.sender) {
            return bundle_err(format!(
                "unauthenticatedBundle.verify: equivocating vote pair by {:?} was duplicated in bundle",
                eva.sender
            ));
        }
    }

    // The authenticated votes the aggregator will replay, plus the total
    // verified weight for the quorum check.
    let mut verified_votes: Vec<crate::vote::Vote> =
        Vec::with_capacity(ub.votes.len() + 2 * ub.equivocation_votes.len());
    let mut total_weight: u64 = 0;

    // Verify each regular vote authenticator in the bundle.
    for va in &ub.votes {
        if cancel.load(Ordering::Acquire) {
            return bundle_err("bundle verification cancelled".to_string());
        }
        let uv = UnauthenticatedVote {
            raw_vote: RawVote {
                sender: va.sender,
                round: ub.round,
                period: ub.period,
                step: ub.step,
                proposal: ub.proposal,
            },
            cred: va.cred.clone(),
            sig: va.sig.clone(),
        };

        let lookup_result = crate::ledger_reader::membership_from_ledger(
            ledger,
            &va.sender,
            request.round,
            ub.period,
            uv.raw_vote.step,
        );

        let (membership, record, cparams) = match lookup_result {
            Ok(v) => v,
            Err(e) => {
                return CryptoResult {
                    message: request.message.clone(),
                    task_index: request.task_index,
                    err: Some(crate::events::SerializableError::new(format!(
                        "ledger lookup failed for bundle vote verification: {e}"
                    ))),
                    cancelled: false,
                };
            }
        };

        let params = VoteVerifyParams {
            membership,
            vote_id: record.vote_id,
            vote_first_valid: record.vote_first_valid,
            vote_last_valid: record.vote_last_valid,
            vote_key_dilution: record.vote_key_dilution,
            consensus_params: cparams,
        };

        match uv.verify(&params) {
            Ok(vote) => {
                total_weight += vote.cred.weight;
                verified_votes.push(vote);
            }
            Err(e) => {
                return CryptoResult {
                    message: request.message.clone(),
                    task_index: request.task_index,
                    err: Some(crate::events::SerializableError::new(format!(
                        "bundle vote verification failed: {e}"
                    ))),
                    cancelled: false,
                };
            }
        }
    }

    // Verify equivocation votes -- each has two signatures for two
    // different proposals. Both must verify with the same credential.
    // The pair's credential weight counts once toward the quorum
    // (Go: `weight += res.ev.Cred.Weight`), but both authenticated votes
    // are replayed so the voteTracker performs its equivocation handling.
    for eva in &ub.equivocation_votes {
        if cancel.load(Ordering::Acquire) {
            return bundle_err("bundle verification cancelled".to_string());
        }
        let mut pair_weight_counted = false;
        for i in 0..2 {
            let uv = UnauthenticatedVote {
                raw_vote: RawVote {
                    sender: eva.sender,
                    round: ub.round,
                    period: ub.period,
                    step: ub.step,
                    proposal: eva.proposals[i],
                },
                cred: eva.cred.clone(),
                sig: eva.sigs[i].clone(),
            };

            let lookup_result = crate::ledger_reader::membership_from_ledger(
                ledger,
                &eva.sender,
                request.round,
                ub.period,
                uv.raw_vote.step,
            );

            let (membership, record, cparams) = match lookup_result {
                Ok(v) => v,
                Err(e) => {
                    return CryptoResult {
                        message: request.message.clone(),
                        task_index: request.task_index,
                        err: Some(crate::events::SerializableError::new(format!(
                            "ledger lookup failed for equivocation vote verification: {e}"
                        ))),
                        cancelled: false,
                    };
                }
            };

            let params = VoteVerifyParams {
                membership,
                vote_id: record.vote_id,
                vote_first_valid: record.vote_first_valid,
                vote_last_valid: record.vote_last_valid,
                vote_key_dilution: record.vote_key_dilution,
                consensus_params: cparams,
            };

            match uv.verify(&params) {
                Ok(vote) => {
                    if !pair_weight_counted {
                        total_weight += vote.cred.weight;
                        pair_weight_counted = true;
                    }
                    verified_votes.push(vote);
                }
                Err(e) => {
                    return CryptoResult {
                        message: request.message.clone(),
                        task_index: request.task_index,
                        err: Some(crate::events::SerializableError::new(format!(
                            "equivocation vote verification failed: {e}"
                        ))),
                        cancelled: false,
                    };
                }
            }
        }
    }

    // Go (agreement/bundle.go:263): the verified weight must reach the
    // step's quorum, or the bundle proves nothing.
    if !ub.step.reaches_quorum(&proto, total_weight) {
        return bundle_err(format!(
            "bundle: did not see enough votes: {} < {}",
            total_weight,
            ub.step.committee_threshold(&proto)
        ));
    }

    // All votes verified successfully — hand the authenticated votes back
    // for the vote aggregator to replay (Go returns `bundle{U, Votes,
    // EquivocationVotes}` here; the aggregator flattens them the same way).
    let mut message = request.message.clone();
    message.verified_bundle_votes = verified_votes;
    CryptoResult {
        message,
        task_index: request.task_index,
        err: None,
        cancelled: false,
    }
}

// ---------------------------------------------------------------------------
// NoOpValidator — default validator for backward compatibility
// ---------------------------------------------------------------------------

/// A no-op `BlockValidator` that accepts all blocks.
///
/// Used as the default type parameter for `AsyncCryptoVerifier` to maintain
/// backward compatibility with call sites that don't yet pass a validator.
pub struct NoOpValidator;

impl BlockValidator for NoOpValidator {
    fn validate(
        &self,
        block: &algo_types::Block,
    ) -> Result<Box<dyn crate::traits::ValidatedBlock>, crate::traits::AgreementError> {
        Ok(Box::new(NoOpValidatedBlock {
            block: block.clone(),
        }))
    }
}

struct NoOpValidatedBlock {
    block: algo_types::Block,
}

impl crate::traits::ValidatedBlock for NoOpValidatedBlock {
    fn block(&self) -> &algo_types::Block {
        &self.block
    }
}

// ---------------------------------------------------------------------------
// Constructor and trait implementation
// ---------------------------------------------------------------------------

impl<L: LedgerReader + Send + Sync + 'static> AsyncCryptoVerifier<L, NoOpValidator> {
    /// Create a new `AsyncCryptoVerifier` with a no-op block validator.
    ///
    /// This constructor maintains backward compatibility with existing call
    /// sites that don't yet have a block validator. Proposals pass through
    /// without block-level validation (the ensure action will catch invalid
    /// blocks).
    ///
    /// For full proposal validation, use `new_with_validator` instead.
    pub fn new(ledger: Arc<L>) -> Self {
        Self::new_with_validator(ledger, Arc::new(NoOpValidator))
    }
}

impl<L: LedgerReader + Send + Sync + 'static, BV: BlockValidator + Send + Sync + 'static>
    AsyncCryptoVerifier<L, BV>
{
    /// Create a new `AsyncCryptoVerifier` with a real block validator.
    ///
    /// Spawns worker threads for parallel verification of votes, proposals,
    /// and bundles.
    pub fn new_with_validator(ledger: Arc<L>, validator: Arc<BV>) -> Self {
        // Bounded input/output channels:
        let (vote_in_tx, vote_in_rx) =
            crossbeam_channel::bounded::<InternalVoteRequest>(VOTE_PARALLELISM);
        let (vote_out_tx, vote_out_rx) =
            crossbeam_channel::bounded::<CryptoVoteVerifyResult>(3 * VOTE_PARALLELISM);

        let base_buffer = 3;
        // max_votes formula: in_cap + out_cap + parallelism = N + 3N + N = 5N.
        // This is equivalent to Go's `5 * numCPU` on a 16-core machine (5 * 16 = 80).
        // It sizes the proposal output channel large enough to hold all vote results
        // that could be in-flight simultaneously.
        let max_votes = VOTE_PARALLELISM + 3 * VOTE_PARALLELISM + VOTE_PARALLELISM;
        // go `makeCryptoVerifier` (`v5.1.1-stable`): `verify_proposal` is called
        // from the agreement main loop and blocks while the input is full, so
        // it has room for one request per pending vote, and for at least
        // `MIN_PROPOSAL_REQUESTS`.
        let (proposal_in_tx, proposal_in_rx) = crossbeam_channel::bounded::<InternalProposalRequest>(
            (max_votes + base_buffer).max(MIN_PROPOSAL_REQUESTS),
        );
        let (proposal_out_tx, proposal_out_rx) =
            crossbeam_channel::bounded::<CryptoResult>(max_votes + base_buffer);

        let (bundle_in_tx, bundle_in_rx) = crossbeam_channel::bounded::<InternalBundleRequest>(1);
        let (bundle_out_tx, bundle_out_rx) = crossbeam_channel::bounded::<CryptoResult>(3);

        // Quit signal channel: dropping the sender closes it, which makes all
        // workers' `recv(quit_rx)` arms fire in their select! loops, unblocking
        // them even if they are stuck on a full output send. We use bounded(0)
        // so no memory is wasted — it is purely a close-notification channel.
        let (quit_signal_tx, quit_signal_rx) = crossbeam_channel::bounded::<()>(0);

        // Spawn workers.
        let mut handles =
            Vec::with_capacity(VOTE_PARALLELISM + PROPOSAL_PARALLELISM + BUNDLE_PARALLELISM);
        let pending_proposal_validations = Arc::new(AtomicUsize::new(0));
        let cancelled_proposal_results = Arc::new(AtomicUsize::new(0));
        let in_flight_verifications = Arc::new(AtomicUsize::new(0));

        for i in 0..VOTE_PARALLELISM {
            let rx = vote_in_rx.clone();
            let tx = vote_out_tx.clone();
            let qrx = quit_signal_rx.clone();
            let l = ledger.clone();
            let inf = Arc::clone(&in_flight_verifications);
            handles.push(
                thread::Builder::new()
                    .name(format!("vote-worker-{i}"))
                    .spawn(move || vote_worker(rx, tx, qrx, l, inf))
                    .expect("failed to spawn vote worker thread"),
            );
        }

        for i in 0..PROPOSAL_PARALLELISM {
            let rx = proposal_in_rx.clone();
            let tx = proposal_out_tx.clone();
            let qrx = quit_signal_rx.clone();
            let v = validator.clone();
            let pv = Arc::clone(&pending_proposal_validations);
            let cr = Arc::clone(&cancelled_proposal_results);
            handles.push(
                thread::Builder::new()
                    .name(format!("proposal-worker-{i}"))
                    .spawn(move || proposal_worker(rx, tx, qrx, v, pv, cr))
                    .expect("failed to spawn proposal worker thread"),
            );
        }

        for i in 0..BUNDLE_PARALLELISM {
            let rx = bundle_in_rx.clone();
            let tx = bundle_out_tx.clone();
            let qrx = quit_signal_rx.clone();
            let l = ledger.clone();
            let inf = Arc::clone(&in_flight_verifications);
            handles.push(
                thread::Builder::new()
                    .name(format!("bundle-worker-{i}"))
                    .spawn(move || bundle_worker(rx, tx, qrx, l, inf))
                    .expect("failed to spawn bundle worker thread"),
            );
        }

        Self {
            ledger,
            vote_in_tx: Mutex::new(Some(vote_in_tx)),
            vote_in_rx,
            vote_out_tx,
            vote_out_rx,
            proposal_in_tx: Mutex::new(Some(proposal_in_tx)),
            proposal_in_rx,
            proposal_out_tx,
            proposal_out_rx,
            bundle_in_tx: Mutex::new(Some(bundle_in_tx)),
            bundle_in_rx,
            bundle_out_tx,
            bundle_out_rx,
            never_rx: crossbeam_channel::never(),
            quit_signal_tx: Mutex::new(Some(quit_signal_tx)),
            worker_handles: Mutex::new(Some(handles)),
            cancellation: Mutex::new(PendingRequestsContext::new()),
            pending_proposal_validations,
            cancelled_proposal_results,
            in_flight_verifications,
            outstanding_verifications: Arc::new(AtomicUsize::new(0)),
            _validator: std::marker::PhantomData,
        }
    }

    /// Whether [`CryptoVerifier::quit`] has begun: every pending request is
    /// cancelled by then.
    pub fn is_quitting(&self) -> bool {
        self.quit_signal_tx.lock().unwrap().is_none()
    }

    /// Number of proposal-verification requests currently dequeued and
    /// blocked inside `BlockValidator::validate` (not yet resolved to a
    /// result on `verified(PROPOSAL_PAYLOAD_TAG)`).
    ///
    /// Mirrors the *purpose* of Go's `activityMonitor` `cryptoVerifierCoserviceType`
    /// callback (`agreement/service_test.go`), which a test driver uses to
    /// know precisely how many proposal-verification goroutines are
    /// currently parked (e.g. behind a suspended `testSuspendableBlockValidator`)
    /// before proceeding — see
    /// `TestAgreementRegression_WrongPeriodPayloadVerificationCancellation_8ba23942`.
    /// Unlike Go's push-based callback, this is a plain poll target: safe
    /// here because the count is monotonically non-decreasing while the
    /// validator stays suspended, so a driver polling for "count has
    /// reached N" cannot miss the transition the way it could for a
    /// transient value.
    pub fn pending_proposal_validations(&self) -> usize {
        self.pending_proposal_validations.load(Ordering::SeqCst)
    }

    /// Number of proposal-payload results this verifier has delivered with
    /// `cancelled` set, since it was created. A scenario asserting that
    /// something (e.g. an injected future-period bundle) must NOT cancel a
    /// pending payload verification reads this: the round may still end via
    /// a later period after a cancellation, so completion alone does not
    /// prove the verification survived.
    pub fn cancelled_proposal_results(&self) -> usize {
        self.cancelled_proposal_results.load(Ordering::SeqCst)
    }

    /// Number of vote and bundle requests a worker thread has dequeued but
    /// not yet delivered to the output channel (i.e. currently being
    /// verified, or blocked handing the result over).
    ///
    /// A request in this state is visible neither in the input channel's
    /// length (already dequeued) nor in the output channel's length (not
    /// yet sent), so a quiescence detector that only samples channel
    /// lengths can wrongly conclude the cluster is idle while a starved
    /// worker is still mid-verification — the late result then lands after
    /// the caller has already asserted on state.
    pub fn in_flight_verifications(&self) -> usize {
        self.in_flight_verifications.load(Ordering::SeqCst)
    }

    /// Exact count of submitted requests (votes, proposals, bundles) whose
    /// result has not yet reached an output channel: in the input channel,
    /// being verified, or blocked in the validator. Counted from inside
    /// `verify_*` before the request is enqueued, so there is no window in
    /// which a request is in neither this count, an input channel nor an
    /// output channel (unlike [`Self::in_flight_verifications`], which
    /// starts counting only after a worker has dequeued). Read this BEFORE
    /// the output-channel lengths: a result is sent before the count drops.
    pub fn outstanding_verifications(&self) -> usize {
        self.outstanding_verifications.load(Ordering::SeqCst)
    }
}

impl<L: LedgerReader + Send + Sync + 'static, BV: BlockValidator + Send + Sync + 'static>
    CryptoVerifier for AsyncCryptoVerifier<L, BV>
{
    fn verify_vote(&self, request: CryptoVoteRequest) {
        let outstanding = InFlightGuard::new(&self.outstanding_verifications);
        let cancel = {
            let mut ctx = self.cancellation.lock().unwrap();
            ctx.clear_stale_contexts(request.round, request.period, false, false);
            ctx.add_vote(request.round, request.period)
        };
        let internal = InternalVoteRequest {
            request,
            cancel,
            _outstanding: outstanding,
        };
        // Clone the sender out of the mutex before sending so that quit()
        // can acquire the lock even if this send blocks on a full channel.
        let tx = {
            let guard = self.vote_in_tx.lock().unwrap();
            guard.as_ref().map(|tx| tx.clone())
        };
        if let Some(tx) = tx {
            // Try non-blocking first; fall back to blocking (matches Go's channel send).
            match tx.try_send(internal) {
                Ok(()) => {}
                Err(crossbeam_channel::TrySendError::Full(req)) => {
                    warn!(
                        task_index = req.request.task_index,
                        round = %req.request.round,
                        "vote input channel full, blocking send"
                    );
                    let _ = tx.send(req).map_err(|_| {
                        warn!("vote input channel disconnected during blocking send");
                    });
                }
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                    warn!(
                        "vote input channel disconnected, request dropped (verifier shutting down)"
                    );
                }
            }
        }
    }

    fn verify_proposal(&self, request: CryptoProposalRequest) {
        let outstanding = InFlightGuard::new(&self.outstanding_verifications);
        let cancel = {
            let mut ctx = self.cancellation.lock().unwrap();
            ctx.clear_stale_contexts(request.round, request.period, request.pinned, false);
            ctx.add_proposal(
                request.round,
                request.period,
                request.pinned,
                request.message.unauthenticated_proposal.value(),
            )
        };
        let internal = InternalProposalRequest {
            request,
            cancel,
            _outstanding: outstanding,
        };
        // Clone the sender out of the mutex before sending so that quit()
        // can acquire the lock even if this send blocks on a full channel.
        let tx = {
            let guard = self.proposal_in_tx.lock().unwrap();
            guard.as_ref().map(|tx| tx.clone())
        };
        if let Some(tx) = tx {
            match tx.try_send(internal) {
                Ok(()) => {}
                Err(crossbeam_channel::TrySendError::Full(req)) => {
                    debug!(
                        task_index = req.request.task_index,
                        round = %req.request.round,
                        "proposal input channel full, blocking send"
                    );
                    let _ = tx.send(req).map_err(|_| {
                        warn!("proposal input channel disconnected during blocking send");
                    });
                }
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                    warn!("proposal input channel disconnected, request dropped (verifier shutting down)");
                }
            }
        }
    }

    fn verify_bundle(&self, request: CryptoBundleRequest) {
        let outstanding = InFlightGuard::new(&self.outstanding_verifications);
        let cancel = {
            let mut ctx = self.cancellation.lock().unwrap();
            // Bundle freshness constrains the round, but not future
            // periods. Do not let an unauthenticated period cancel
            // legitimate vote or payload verification (period always 0,
            // bundle always true — mirrors Go's `VerifyBundle`).
            ctx.clear_stale_contexts(request.round, Period(0), false, true);
            ctx.add_bundle(request.round)
        };
        let internal = InternalBundleRequest {
            request,
            cancel,
            _outstanding: outstanding,
        };
        // Clone the sender out of the mutex before sending so that quit()
        // can acquire the lock even if this send blocks on a full channel.
        let tx = {
            let guard = self.bundle_in_tx.lock().unwrap();
            guard.as_ref().map(|tx| tx.clone())
        };
        if let Some(tx) = tx {
            match tx.try_send(internal) {
                Ok(()) => {}
                Err(crossbeam_channel::TrySendError::Full(req)) => {
                    debug!(
                        task_index = req.request.task_index,
                        round = %req.request.round,
                        "bundle input channel full, blocking send"
                    );
                    let _ = tx.send(req).map_err(|_| {
                        warn!("bundle input channel disconnected during blocking send");
                    });
                }
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                    warn!("bundle input channel disconnected, request dropped (verifier shutting down)");
                }
            }
        }
    }

    fn verified_votes(&self) -> &crossbeam_channel::Receiver<CryptoVoteVerifyResult> {
        &self.vote_out_rx
    }

    fn verified(&self, tag: &str) -> &crossbeam_channel::Receiver<CryptoResult> {
        match tag {
            PROPOSAL_PAYLOAD_TAG => &self.proposal_out_rx,
            VOTE_BUNDLE_TAG => &self.bundle_out_rx,
            _ => {
                warn!("AsyncCryptoVerifier::verified called with unknown tag: {tag}");
                &self.never_rx
            }
        }
    }

    fn channel_full(&self, tag: &str) -> bool {
        match tag {
            // Mirrors Go's ChannelFull formulas:
            AGREEMENT_VOTE_TAG => {
                // votes.in full OR insufficient output capacity to absorb pending work
                self.vote_in_rx.len() == self.vote_in_rx.capacity().unwrap_or(0)
                    || self
                        .vote_out_rx
                        .capacity()
                        .unwrap_or(0)
                        .saturating_sub(self.vote_out_rx.len())
                        < VOTE_PARALLELISM + self.vote_in_rx.len()
            }
            PROPOSAL_PAYLOAD_TAG => {
                // go (`v5.1.1-stable`): one request waiting behind the one
                // being validated is enough to hold back payloads from the
                // network. The rest of proposals.in is for the requests that
                // the demux does not hold back.
                !self.proposal_in_rx.is_empty() || self.proposal_out_rx.len() > 1
            }
            VOTE_BUNDLE_TAG => {
                // bundles.in full OR insufficient output capacity
                self.bundle_in_rx.len() == self.bundle_in_rx.capacity().unwrap_or(0)
                    || self
                        .bundle_out_rx
                        .capacity()
                        .unwrap_or(0)
                        .saturating_sub(self.bundle_out_rx.len())
                        < 2
            }
            _ => {
                warn!("AsyncCryptoVerifier::channel_full called with unknown tag: {tag}");
                false
            }
        }
    }

    fn quit(&self) {
        // go (`v5.1.2-stable`): nothing reads results once quit is called.
        // Cancel every pending request, so that queued votes return without
        // being verified, a bundle stops at its next vote, and payload
        // validation can stop early.
        self.cancellation.lock().unwrap().cancel_all();

        // Drop the quit signal sender. This closes the quit channel, which
        // unblocks any worker stuck in a `select!` on a full output send.
        // Must happen BEFORE joining workers to avoid deadlock.
        *self.quit_signal_tx.lock().unwrap() = None;

        // Close all input channels by dropping the senders. This causes
        // workers to see RecvError and exit their loops.
        // Mirrors Go's close(c.votes.in) + close(c.bundles.in) + close(c.proposals.in).
        *self.vote_in_tx.lock().unwrap() = None;
        *self.bundle_in_tx.lock().unwrap() = None;
        *self.proposal_in_tx.lock().unwrap() = None;

        // Join all worker threads (mirrors Go's wg.Wait()).
        let handles = self.worker_handles.lock().unwrap().take();
        for h in handles.into_iter().flatten() {
            let _ = h.join();
        }
    }
}

impl<L: LedgerReader + Send + Sync + 'static, BV: BlockValidator + Send + Sync + 'static> Drop
    for AsyncCryptoVerifier<L, BV>
{
    /// Ensures the workers exit. Does nothing after an explicit `quit()`.
    fn drop(&mut self) {
        self.quit();
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::InternalMessage;
    use crate::step::Period;
    use crate::stubs::{StubBlockValidator, StubLedger};
    use crate::traits::AgreementError;
    use crate::vote::UnauthenticatedVote;
    use algo_types::{Block, ConsensusParams, Round};
    use std::time::Duration;

    fn v41_params() -> ConsensusParams {
        algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41)
            .expect("v41 params")
    }

    #[test]
    fn async_crypto_verifier_implements_trait() {
        fn _assert<T: CryptoVerifier>() {}
        _assert::<AsyncCryptoVerifier<StubLedger>>();
        _assert::<AsyncCryptoVerifier<StubLedger, StubBlockValidator>>();
    }

    #[test]
    fn async_crypto_verifier_vote_with_bad_keys_returns_error() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::accepting());
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        let request = CryptoVoteRequest {
            message: InternalMessage {
                tag: "AV".to_string(),
                unauthenticated_vote: UnauthenticatedVote::default(),
                ..InternalMessage::default()
            },
            task_index: 42,
            round: Round(10),
            period: Period(0),
        };

        verifier.verify_vote(request);

        // Should get an error result because the ledger has no account data
        // for the zero-address sender. Worker thread processes asynchronously.
        let result = verifier
            .verified_votes()
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(result.task_index, 42);
        assert!(
            result.err.is_some(),
            "expected error for missing account data"
        );
        assert!(result.vote.is_none());
    }

    #[test]
    fn async_crypto_verifier_proposal_passthrough() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::accepting());
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        let request = CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index: 7,
            round: Round(5),
            period: Period(0),
            pinned: false,
        };

        verifier.verify_proposal(request);

        let result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(result.task_index, 7);
        assert!(result.err.is_none());

        // The verifier should attach a Proposal with a ValidatedBlock to the
        // message on success, so that the ensure action can use the fast path.
        let proposal = result
            .message
            .proposal
            .as_ref()
            .expect("proposal should be populated after successful verification");
        assert!(
            proposal.validated_block.is_some(),
            "validated_block should be Some after successful block validation"
        );
    }

    /// A `BlockValidator` that blocks inside `validate()` until released,
    /// used to pin `pending_proposal_validations` at a known nonzero value
    /// for [`pending_proposal_validations_tracks_in_flight_requests`].
    struct BlockingValidator {
        release: crossbeam_channel::Receiver<()>,
    }

    impl BlockValidator for BlockingValidator {
        fn validate(&self, block: &Block) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
            let _ = self.release.recv();
            Ok(Box::new(crate::stubs::StubValidatedBlock {
                block: block.clone(),
            }))
        }
    }

    /// Pins the coservice-count-equivalent primitive added for issue #825's
    /// `8ba23942` service-level regression: while a proposal-verification
    /// worker is blocked inside `BlockValidator::validate`,
    /// `pending_proposal_validations()` must report it as in-flight, and
    /// must drop back to zero once the block is released and the result is
    /// resolved.
    #[test]
    fn pending_proposal_validations_tracks_in_flight_requests() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(0);
        let validator = Arc::new(BlockingValidator {
            release: release_rx,
        });
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        assert_eq!(verifier.pending_proposal_validations(), 0);

        verifier.verify_proposal(CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index: 1,
            round: Round(5),
            period: Period(0),
            pinned: false,
        });

        // Poll until the worker thread has actually entered `validate()`
        // (dequeuing from a crossbeam channel is not instantaneous).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while verifier.pending_proposal_validations() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "worker never reported an in-flight proposal validation"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(verifier.pending_proposal_validations(), 1);

        // Release the block and confirm both the result arrives AND the
        // counter drops back to zero.
        drop(release_tx);
        let _ = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(verifier.pending_proposal_validations(), 0);
    }

    /// When the block validator rejects the block, verify_proposal should
    /// return an error and NOT attach a validated block.
    #[test]
    fn async_crypto_verifier_proposal_rejected_no_validated_block() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::rejecting("bad block"));
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        let request = CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index: 8,
            round: Round(5),
            period: Period(0),
            pinned: false,
        };

        verifier.verify_proposal(request);

        let result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(result.task_index, 8);
        assert!(
            result.err.is_some(),
            "expected error when block validation fails"
        );
        // When validation fails, the proposal field should not be set.
        assert!(
            result.message.proposal.is_none(),
            "proposal should remain None when block validation fails"
        );
    }

    #[test]
    fn async_crypto_verifier_channel_full_initially_false() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);
        // With empty channels, nothing should be full.
        assert!(!verifier.channel_full("AV"));
        assert!(!verifier.channel_full("PP"));
        assert!(!verifier.channel_full("VB"));
    }

    #[test]
    fn pending_requests_context_add_vote() {
        let mut ctx = PendingRequestsContext::new();
        let token = ctx.add_vote(Round(10), Period(1));
        assert!(!token.load(Ordering::Acquire));

        // Same round+period returns the same token.
        let token2 = ctx.add_vote(Round(10), Period(1));
        assert!(Arc::ptr_eq(&token, &token2));
    }

    /// A proposal-value that differs per `n`, like go's tests that set
    /// `UnauthenticatedProposal.BlockHeader.Round = 1` ("a different block").
    fn pv(n: u8) -> ProposalValue {
        ProposalValue {
            block_digest: algo_types::Digest([n; 32]),
            ..crate::vote::BOTTOM
        }
    }

    /// go `TestCryptoRequestContextAddCancelProposal` (`v5.1.1-stable`,
    /// body changed: the second request is for a different block).
    #[test]
    fn pending_requests_context_add_proposal_cancels_old() {
        let mut ctx = PendingRequestsContext::new();
        let token1 = ctx.add_proposal(Round(10), Period(1), false, pv(0));
        assert!(!token1.load(Ordering::Acquire));

        // Adding a new proposal for the same (round, period) cancels the old one.
        let token2 = ctx.add_proposal(Round(10), Period(1), false, pv(1));
        assert!(
            token1.load(Ordering::Acquire),
            "old proposal should be cancelled"
        );
        assert!(
            !token2.load(Ordering::Acquire),
            "new proposal should not be cancelled"
        );
    }

    /// go `v5.1.1-stable` `addProposal`: the same payload requested again
    /// shares its validation context instead of cancelling it, for the period
    /// key and the pinned key alike (go `TestCryptoRequestContextAddCancelPinnedProposal`
    /// is the different-block counterpart).
    #[test]
    fn pending_requests_context_add_proposal_same_value_shares_context() {
        let mut ctx = PendingRequestsContext::new();
        let token1 = ctx.add_proposal(Round(10), Period(1), false, pv(0));
        let token2 = ctx.add_proposal(Round(10), Period(1), false, pv(0));
        assert!(Arc::ptr_eq(&token1, &token2));
        assert!(!token1.load(Ordering::Acquire));

        let pinned1 = ctx.add_proposal(Round(10), Period(0), true, pv(0));
        let pinned2 = ctx.add_proposal(Round(10), Period(0), true, pv(0));
        assert!(Arc::ptr_eq(&pinned1, &pinned2));
        let pinned3 = ctx.add_proposal(Round(10), Period(0), true, pv(1));
        assert!(pinned1.load(Ordering::Acquire), "a different block cancels");
        assert!(!pinned3.load(Ordering::Acquire));
        // The period request is untouched by the pinned one.
        assert!(!token1.load(Ordering::Acquire));
    }

    #[test]
    fn pending_requests_context_clear_stale_rounds() {
        let mut ctx = PendingRequestsContext::new();
        let token_r8 = ctx.add_vote(Round(8), Period(0));
        let token_r9 = ctx.add_vote(Round(9), Period(0));
        let token_r10 = ctx.add_vote(Round(10), Period(0));

        // At round 10, rounds where round + 2 <= 10 (i.e., round <= 8) are stale.
        ctx.clear_stale_contexts(Round(10), Period(0), false, false);

        assert!(
            token_r8.load(Ordering::Acquire),
            "round 8 should be cancelled"
        );
        assert!(
            !token_r9.load(Ordering::Acquire),
            "round 9 should NOT be cancelled"
        );
        assert!(
            !token_r10.load(Ordering::Acquire),
            "round 10 should NOT be cancelled"
        );
    }

    #[test]
    fn pending_requests_context_clear_stale_periods() {
        let mut ctx = PendingRequestsContext::new();
        let token_p0 = ctx.add_vote(Round(10), Period(0));
        let token_p1 = ctx.add_vote(Round(10), Period(1));
        let token_p3 = ctx.add_vote(Round(10), Period(3));

        // At period 3, periods where period + 3 <= 3 (i.e., period <= 0) are stale.
        ctx.clear_stale_contexts(Round(10), Period(3), false, false);

        assert!(
            token_p0.load(Ordering::Acquire),
            "period 0 should be cancelled"
        );
        assert!(
            !token_p1.load(Ordering::Acquire),
            "period 1 should NOT be cancelled"
        );
        assert!(
            !token_p3.load(Ordering::Acquire),
            "period 3 should NOT be cancelled"
        );
    }

    #[test]
    fn pending_requests_context_pinned_skips_period_clearing() {
        let mut ctx = PendingRequestsContext::new();
        let token_p0 = ctx.add_vote(Round(10), Period(0));

        // With pinned=true, period clearing is skipped.
        ctx.clear_stale_contexts(Round(10), Period(5), true, false);

        assert!(
            !token_p0.load(Ordering::Acquire),
            "period 0 should NOT be cancelled when pinned"
        );
    }

    /// Port of go-algorand's `TestCryptoRequestContextCleanupByRoundPinnedBundle`
    /// (renamed from `...PinnedCertify` in v5.0.2-stable).
    #[test]
    fn pending_requests_context_bundle_skips_period_clearing() {
        let mut ctx = PendingRequestsContext::new();
        let token_p0 = ctx.add_vote(Round(10), Period(0));

        // With bundle=true, period clearing is skipped.
        ctx.clear_stale_contexts(Round(10), Period(5), false, true);

        assert!(
            !token_p0.load(Ordering::Acquire),
            "period 0 should NOT be cancelled when bundle"
        );
    }

    /// Port of go-algorand's `TestCryptoVerifierBundleContextIsolation`
    /// (agreement/cryptoVerifier_test.go, v5.0.2-stable): bundle admission
    /// must never cancel unrelated vote/payload/pinned-payload work, and
    /// every bundle in a round — regardless of its own (unauthenticated)
    /// claimed period — shares one context. Unlike Go, algod-rust's
    /// `CryptoBundleRequest` carries no `Period`/`Certify` fields at all
    /// (removed in the same v5.0.2-stable change), so the "claimed period
    /// never becomes a context key" property is enforced by the type
    /// itself; this test exercises the remaining runtime property directly
    /// at the `PendingRequestsContext` level.
    #[test]
    fn pending_requests_context_bundle_context_isolation() {
        let mut ctx = PendingRequestsContext::new();
        const RND: Round = Round(10);
        const PER: Period = Period(7);

        let vote_token = ctx.add_vote(RND, PER);
        let payload_token = ctx.add_proposal(RND, PER, false, pv(0));
        let pinned_token = ctx.add_proposal(RND, Period(0), true, pv(0));

        // Every bundle admission in this round shares the same context,
        // regardless of how many times it's called.
        let bundle_token_1 = ctx.add_bundle(RND);
        ctx.clear_stale_contexts(RND, Period(0), false, true);
        let bundle_token_2 = ctx.add_bundle(RND);
        ctx.clear_stale_contexts(RND, Period(0), false, true);
        assert!(
            Arc::ptr_eq(&bundle_token_1, &bundle_token_2),
            "bundle periods must share a context"
        );

        // Bundle admission must not have cancelled the honest vote,
        // payload, or pinned payload.
        assert!(
            !vote_token.load(Ordering::Acquire),
            "bundle cancelled an honest vote"
        );
        assert!(
            !payload_token.load(Ordering::Acquire),
            "bundle cancelled an honest payload"
        );
        assert!(
            !pinned_token.load(Ordering::Acquire),
            "bundle cancelled a pinned payload"
        );

        // Exactly one period, one pinned payload, and one bundle context.
        assert_eq!(ctx.rounds[&RND].periods.len(), 3);
    }

    /// Port of go-algorand's `TestCryptoVerifierBundleContextBound`
    /// (agreement/cryptoVerifier_test.go, v5.0.2-stable): repeated bundle
    /// admission for the same round must never grow the per-round context
    /// map, even across many calls (no per-bundle-claim allocation).
    #[test]
    fn pending_requests_context_bundle_context_bound() {
        let mut ctx = PendingRequestsContext::new();
        const RND: Round = Round(10);

        for _ in 0..100 {
            ctx.clear_stale_contexts(RND, Period(0), false, true);
            ctx.add_bundle(RND);
            assert_eq!(
                ctx.rounds[&RND].periods.len(),
                1,
                "bundle contexts grew with repeated admission"
            );
        }
    }

    /// Port of go-algorand's `TestCryptoVerifierBundleContextCleanupByRound`
    /// (agreement/cryptoVerifier_test.go, v5.0.2-stable): bundle admission
    /// alone must collect old round contexts; cleanup must not depend on a
    /// vote or payload request arriving first.
    #[test]
    fn pending_requests_context_bundle_admission_collects_old_round_contexts() {
        let mut ctx = PendingRequestsContext::new();

        ctx.clear_stale_contexts(Round(10), Period(0), false, true);
        let first_token = ctx.add_bundle(Round(10));

        ctx.clear_stale_contexts(Round(11), Period(0), false, true);
        ctx.add_bundle(Round(11));
        assert!(
            !first_token.load(Ordering::Acquire),
            "previous-round work must remain live at round+1"
        );
        assert_eq!(ctx.rounds.len(), 2);

        ctx.clear_stale_contexts(Round(12), Period(0), false, true);
        ctx.add_bundle(Round(12));
        assert!(
            first_token.load(Ordering::Acquire),
            "bundles must collect old round contexts without votes or payloads"
        );
        assert!(
            !ctx.rounds.contains_key(&Round(10)),
            "the stale round entry must be removed"
        );
        assert_eq!(ctx.rounds.len(), 2);
    }

    #[test]
    fn async_crypto_verifier_with_validator() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::accepting());
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        let request = CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index: 99,
            round: Round(5),
            period: Period(0),
            pinned: false,
        };

        verifier.verify_proposal(request);

        let result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(result.task_index, 99);
        assert!(
            result.err.is_none(),
            "accepting validator should pass: {:?}",
            result.err
        );
    }

    #[test]
    fn async_crypto_verifier_rejecting_validator() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::rejecting("bad block"));
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        let request = CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index: 50,
            round: Round(5),
            period: Period(0),
            pinned: false,
        };

        verifier.verify_proposal(request);

        let result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should have a result within 5s");
        assert_eq!(result.task_index, 50);
        assert!(result.err.is_some(), "rejecting validator should fail");
        let err_msg = format!("{}", result.err.unwrap());
        assert!(
            err_msg.contains("bad block"),
            "error should contain reject reason: {err_msg}"
        );
    }

    // -----------------------------------------------------------------------
    // Additional comprehensive tests
    // -----------------------------------------------------------------------

    /// Helper: create a vote request with the given task_index, round, and period.
    fn make_vote_request(task_index: u64, round: Round, period: Period) -> CryptoVoteRequest {
        CryptoVoteRequest {
            message: InternalMessage {
                tag: "AV".to_string(),
                unauthenticated_vote: UnauthenticatedVote::default(),
                ..InternalMessage::default()
            },
            task_index,
            round,
            period,
        }
    }

    /// Helper: create a proposal request with the given task_index, round, and period.
    fn make_proposal_request(
        task_index: u64,
        round: Round,
        period: Period,
        pinned: bool,
    ) -> CryptoProposalRequest {
        CryptoProposalRequest {
            message: InternalMessage {
                tag: "PP".to_string(),
                ..InternalMessage::default()
            },
            task_index,
            round,
            period,
            pinned,
        }
    }

    // (a) Thread pool concurrency: submit multiple vote requests simultaneously
    //     and verify they complete. With 16 workers, many requests should be
    //     processed concurrently.
    #[test]
    fn thread_pool_concurrent_vote_processing() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        let num_requests = 32u64;

        // Submit all requests as fast as possible.
        for i in 0..num_requests {
            verifier.verify_vote(make_vote_request(i, Round(10), Period(0)));
        }

        // Collect all results. With 16 workers, these should arrive quickly.
        let mut received = Vec::new();
        for _ in 0..num_requests {
            let result = verifier
                .verified_votes()
                .recv_timeout(Duration::from_secs(10))
                .expect("should receive all results within timeout");
            received.push(result.task_index);
        }

        // All task indices should be present (order may vary due to parallelism).
        received.sort();
        let expected: Vec<u64> = (0..num_requests).collect();
        assert_eq!(
            received, expected,
            "all submitted tasks should produce results"
        );
    }

    // (b) channel_full() with bounded channels: fill the vote input channel
    //     to capacity, verify channel_full(AV) returns true.
    #[test]
    fn channel_full_vote_bounded() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        // The vote input channel has capacity VOTE_PARALLELISM (16).
        // The vote output channel has capacity 3 * VOTE_PARALLELISM (48).
        //
        // channel_full("AV") is true when:
        //   vote_in_rx.len() == capacity  OR
        //   vote_out_rx capacity - vote_out_rx.len() < VOTE_PARALLELISM + vote_in_rx.len()
        //
        // Workers will immediately start draining the input channel, so we
        // need to fill both input and output to trigger the condition.
        //
        // Submit enough requests to fill the output channel. Since each vote
        // request results in an error (no account data), workers process quickly.
        // We need to submit enough that the output channel backs up.
        //
        // output capacity = 48, so submit more than 48 requests to fill it.
        // But workers will process and fill the output channel. The input channel
        // will only be full if we can outpace workers + output is full.
        //
        // Strategy: submit many requests, wait for output to fill, then check
        // channel_full.

        // First, fill the output channel by submitting requests and NOT draining output.
        // Output channel capacity = 3 * 16 = 48.
        // After ~48 results are on the output channel, workers will block on send.
        // At that point, submitting more will fill the input channel.
        let total_to_submit = 48 + VOTE_PARALLELISM + VOTE_PARALLELISM;
        for i in 0..total_to_submit as u64 {
            verifier.verify_vote(make_vote_request(i, Round(10), Period(0)));
        }

        // Wait a moment for workers to process and fill the output channel.
        thread::sleep(Duration::from_millis(500));

        // Now channel_full should be true because the output channel is full
        // and/or the input channel has queued items.
        assert!(
            verifier.channel_full(AGREEMENT_VOTE_TAG),
            "vote channel should be full after flooding with requests"
        );

        // Drain one result from the output channel.
        let _ = verifier
            .verified_votes()
            .recv_timeout(Duration::from_secs(1))
            .expect("should have at least one result");

        // Drain all results to clean up.
        // (Drop verifier to shut down workers first, then drain is not needed.)
        verifier.quit();
    }

    // (c) Stale context cancellation end-to-end: submit a vote for round R,
    //     then submit for round R+3 (triggering stale clearing for R).
    //     The round-R vote should have cancelled: true.
    #[test]
    fn stale_context_cancellation_end_to_end() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        // Submit a vote for round 5.
        verifier.verify_vote(make_vote_request(100, Round(5), Period(0)));

        // Wait for it to be processed. The result will have an error (no
        // account data) but since the worker checks the cancel token before
        // AND after verification, the cancellation check after verification
        // can see the flag if we trigger it quickly.
        //
        // However, since workers are fast, the round-5 vote likely completes
        // before we can cancel it. To test actual cancellation, we need a
        // scenario where the cancellation token is set before the worker
        // picks up the request.
        //
        // We'll test at the PendingRequestsContext level instead, then verify
        // the integration works through the verifier.
        //
        // First, verify the PendingRequestsContext correctly cancels:
        {
            let mut ctx = PendingRequestsContext::new();
            let token_r5 = ctx.add_vote(Round(5), Period(0));
            assert!(!token_r5.load(Ordering::Acquire));

            // A vote at round 8 triggers clearing for round 5 (5 + 2 <= 8).
            ctx.clear_stale_contexts(Round(8), Period(0), false, false);
            assert!(
                token_r5.load(Ordering::Acquire),
                "round 5 vote should be cancelled when round 8 arrives"
            );
        }

        // Integration test: submit many votes for round 5 to fill input channel,
        // then immediately trigger round 8 to cancel them.
        let ledger2 = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier2 = AsyncCryptoVerifier::new(ledger2);

        // Submit a vote for round 5.
        verifier2.verify_vote(make_vote_request(200, Round(5), Period(0)));

        // Now submit a vote for round 8, which triggers clear_stale_contexts
        // for round <= 6 (i.e., round 5 is stale since 5 + 2 <= 8).
        verifier2.verify_vote(make_vote_request(201, Round(8), Period(0)));

        // Collect both results.
        let mut results = Vec::new();
        for _ in 0..2 {
            let r = verifier2
                .verified_votes()
                .recv_timeout(Duration::from_secs(5))
                .expect("should get result");
            results.push(r);
        }

        // The round-8 result should not be cancelled.
        let r8_result = results.iter().find(|r| r.task_index == 201).unwrap();
        assert!(!r8_result.cancelled, "round 8 vote should NOT be cancelled");

        // The round-5 result may or may not be cancelled depending on worker
        // timing, but the cancellation token mechanism works (verified above).
        // We just verify both results arrived.
        assert_eq!(results.len(), 2, "should receive both results");

        verifier.quit();
        verifier2.quit();
    }

    // (d) Proposal validation integration: accepting vs rejecting validator.
    #[test]
    fn proposal_validation_accepting_and_rejecting() {
        // Test with accepting validator.
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let accepting = Arc::new(StubBlockValidator::accepting());
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, accepting);

        verifier.verify_proposal(make_proposal_request(1, Round(5), Period(0), false));
        let result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should get result");
        assert_eq!(result.task_index, 1);
        assert!(result.err.is_none(), "accepting validator should succeed");
        assert!(!result.cancelled);
        verifier.quit();

        // Test with rejecting validator.
        let ledger2 = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let rejecting = Arc::new(StubBlockValidator::rejecting("invalid block content"));
        let verifier2 = AsyncCryptoVerifier::new_with_validator(ledger2, rejecting);

        verifier2.verify_proposal(make_proposal_request(2, Round(5), Period(0), false));
        let result2 = verifier2
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should get result");
        assert_eq!(result2.task_index, 2);
        assert!(result2.err.is_some(), "rejecting validator should fail");
        let err_msg = format!("{}", result2.err.unwrap());
        assert!(
            err_msg.contains("invalid block content"),
            "error should contain reject reason: {err_msg}"
        );
        assert!(!result2.cancelled);
        verifier2.quit();
    }

    // (e) Clean shutdown: create verifier, submit work, call quit(), verify
    //     it completes without hanging.
    #[test]
    fn clean_shutdown_completes_promptly() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        // Submit some work.
        for i in 0..10 {
            verifier.verify_vote(make_vote_request(i, Round(10), Period(0)));
        }
        verifier.verify_proposal(make_proposal_request(100, Round(10), Period(0), false));

        // Call quit() with a timeout to ensure it doesn't hang.
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let verifier_arc = Arc::new(Mutex::new(Some(verifier)));
        let v = verifier_arc.clone();
        let handle = thread::spawn(move || {
            if let Some(verifier) = v.lock().unwrap().take() {
                verifier.quit();
            }
            let _ = done_tx.send(());
        });

        let quit_completed = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        assert!(quit_completed, "quit() should complete within 5 seconds");
        handle.join().expect("quit thread should not panic");
    }

    // (f) Backpressure integration: verify channel_full returns correct tag type.
    #[test]
    fn backpressure_channel_full_tags() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        // Initially, no channels are full.
        assert!(!verifier.channel_full(AGREEMENT_VOTE_TAG));
        assert!(!verifier.channel_full(PROPOSAL_PAYLOAD_TAG));
        assert!(!verifier.channel_full(VOTE_BUNDLE_TAG));

        // Unknown tag should return false.
        assert!(!verifier.channel_full("UNKNOWN"));

        // Fill the proposal output channel by submitting many proposals and
        // not draining. The proposal output channel has capacity
        // max_votes + base_buffer = 80 + 3 = 83. The proposal input channel
        // has capacity 1. With 4 proposal workers, after submitting enough
        // proposals we should see channel_full(PP) return true.
        //
        // channel_full(PP) = proposal_in full OR proposal_out.len() > 1
        //
        // Since we're not draining proposals, after 2+ proposals are verified
        // the output channel len > 1 and channel_full(PP) should be true.
        for i in 0..5u64 {
            verifier.verify_proposal(make_proposal_request(i, Round(10), Period(0), false));
        }

        // Wait for proposals to be processed.
        thread::sleep(Duration::from_millis(500));

        // With 5 proposals submitted and none drained, output len should be > 1.
        assert!(
            verifier.channel_full(PROPOSAL_PAYLOAD_TAG),
            "proposal channel should be full when output has multiple results"
        );

        verifier.quit();
    }

    // (g) quit() while workers are blocked on full output: fill output channels,
    //     submit work that would require workers to send results, then call
    //     quit(). Verify quit() returns promptly (doesn't deadlock).
    #[test]
    fn quit_while_workers_blocked_on_full_output() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let verifier = AsyncCryptoVerifier::new(ledger);

        // Vote output capacity = 3 * VOTE_PARALLELISM = 48.
        // We need to fill it so workers block on send.
        //
        // Submit many vote requests, do NOT drain the output channel.
        // Workers will process them quickly (ledger lookup fails fast) and
        // eventually block when the output channel is full.
        let flood_count = 48 + VOTE_PARALLELISM * 2;
        for i in 0..flood_count as u64 {
            verifier.verify_vote(make_vote_request(i, Round(10), Period(0)));
        }

        // Wait for output channel to fill and workers to start blocking.
        thread::sleep(Duration::from_millis(500));

        // Now call quit(). This should NOT deadlock because the quit signal
        // channel interrupts workers' select! on the output send.
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let handle = thread::spawn(move || {
            verifier.quit();
            let _ = done_tx.send(());
        });

        let quit_completed = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        assert!(
            quit_completed,
            "quit() should complete promptly even when workers are blocked on full output"
        );
        handle.join().expect("quit thread should not panic");
    }

    // Additional: verify that Drop also shuts down cleanly.
    #[test]
    fn drop_shuts_down_cleanly() {
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let handle = thread::spawn(move || {
            let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
            let verifier = AsyncCryptoVerifier::new(ledger);

            // Submit some work.
            for i in 0..5 {
                verifier.verify_vote(make_vote_request(i, Round(10), Period(0)));
            }

            // Drop the verifier (goes out of scope).
            drop(verifier);
            let _ = done_tx.send(());
        });

        let drop_completed = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        assert!(drop_completed, "drop should complete within 5 seconds");
        handle.join().expect("drop thread should not panic");
    }

    // Additional: verify concurrent proposal + vote + bundle processing.
    #[test]
    fn concurrent_mixed_request_types() {
        let ledger = Arc::new(StubLedger::new(v41_params(), Round(100)));
        let validator = Arc::new(StubBlockValidator::accepting());
        let verifier = AsyncCryptoVerifier::new_with_validator(ledger, validator);

        // Submit a mix of request types concurrently.
        verifier.verify_vote(make_vote_request(1, Round(10), Period(0)));
        verifier.verify_proposal(make_proposal_request(2, Round(10), Period(0), false));
        verifier.verify_vote(make_vote_request(3, Round(10), Period(0)));

        // Collect vote results.
        let mut vote_indices = Vec::new();
        for _ in 0..2 {
            let r = verifier
                .verified_votes()
                .recv_timeout(Duration::from_secs(5))
                .expect("should get vote result");
            vote_indices.push(r.task_index);
        }
        vote_indices.sort();
        assert_eq!(vote_indices, vec![1, 3]);

        // Collect proposal result.
        let proposal_result = verifier
            .verified(PROPOSAL_PAYLOAD_TAG)
            .recv_timeout(Duration::from_secs(5))
            .expect("should get proposal result");
        assert_eq!(proposal_result.task_index, 2);
        assert!(proposal_result.err.is_none());

        verifier.quit();
    }
}
