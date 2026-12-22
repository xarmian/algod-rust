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

//! TX-tag message handler — inbound transaction ingestion.
//!
//! Registers on the gossip node's [`Multiplexer`] for [`Tag::Transaction`]
//! (tag `TX`) and routes decoded signed transactions into the
//! [`TransactionPool`]. This closes the inbound half of gap **G1** in
//! [`DOC-23`]; the outbound (local-broadcast) half lands in TASK-70.
//!
//! ## Wire format
//!
//! A single TX message payload is a **streaming msgpack concatenation**
//! of up to `MaxTxGroupSize` (= 16, per consensus v18+) `SignedTransaction`
//! values. Mirrors `go-algorand/data/txHandler.go::decodeMsg` at
//! v4.6.0-stable.
//!
//! ## Dedup
//!
//! Incoming txids are tested against the [`SeenTxCache`] shared with
//! [`TxSyncer`]. A cache hit means we've processed this txid recently
//! (either via another gossip message or via a sync response), so we
//! drop it without another round-trip to the pool. Cache misses are
//! inserted before the pool call.
//!
//! ## Signature verification (issue #1043)
//!
//! When [`TxTagHandler::with_batch_verifier`] has been used to attach a
//! shared [`BatchVerifier`], each decoded (and not-already-seen) group is
//! submitted to it *before* [`TransactionPool::remember`] is called,
//! mirroring go-algorand's `data/txHandler.go` routing every incoming
//! gossip group through its `StreamToBatch` async worker pool
//! (`data/transactions/verify/txnBatch.go`) rather than verifying
//! synchronously inline. A batch-verification failure is logged and the
//! group is dropped (`Ignore`) without ever reaching the pool — it is not
//! treated as a `remember`/eval-error for `appLimiter.penalizeEvalError`
//! purposes (see that section below), since a bad signature is a distinct
//! failure kind from a valid-signature group that the evaluator rejects.
//!
//! The `BatchVerifier` is constructed against the *same*
//! `algo_validate::VerifiedTransactionCache` instance the node's
//! `BlockEvaluator` consults (mirrors go's single node-wide
//! `VerifiedTransactionCache` shared between `node.go`'s tx handler and
//! block evaluator), so a group verified here is a cache hit — not
//! redundant work — when the pool's evaluator verifies it again inside
//! `remember()`.
//!
//! Without a verifier attached (the default from [`TxTagHandler::new`]),
//! behavior is unchanged from before issue #1043: no pre-admission
//! signature verification happens in this handler, and `remember()`'s own
//! (evaluator-internal) verification is the only gate, exactly as before.
//!
//! ## Pool call
//!
//! The whole decoded group is submitted as one unit via
//! [`TransactionPool::remember`]. Pool-side validation errors are
//! logged at `warn!` level and do **not** propagate up to the
//! dispatcher — matching Go's "drop-on-error" posture for unsolicited
//! inbound txns.
//!
//! ## Return value
//!
//! For a message from a gossip connection, [`OutgoingMessage`] has
//! [`ForwardingPolicy::Ignore`] for every
//! outcome *except* the three peer-misbehavior classes documented in
//! "Peer disconnection on misbehavior" below, which return
//! [`ForwardingPolicy::Disconnect`]. For a pubsub message, handled by
//! [`TxTopicValidator`], it is [`ForwardingPolicy::Accept`] once the pool has the
//! group and this node may forward it. Relay-path rebroadcast (Go's
//! `TxHandler.net.Relay`) is handled separately via [`Self::with_relay`]
//! (issue found during the Phase 17 network-parity deep pass) rather than
//! through this return value — see that method's doc comment. Local
//! (REST-origin) broadcast lives in `local_tx_broadcast.rs`.
//!
//! ## Peer disconnection on misbehavior (issue #1491)
//!
//! go-algorand's `TxHandler.validateIncomingTxMessage`/
//! `postProcessCheckedTxn` (`data/txHandler.go`) return
//! `network.OutgoingMessage{Action: network.Disconnect}` — not merely
//! `Ignore` — for three distinct classes of inbound gossip misbehavior,
//! treating them as active peer misbehavior warranting disconnection (an
//! anti-spam/anti-DoS measure), not just a per-message drop:
//!
//! 1. **Malformed/oversized msgpack decode failure** — [`decode_tx_message`]
//!    returning any [`TxTagError`] variant. Decoding is a single strict
//!    stage (issue #2039): each element goes through
//!    `SignedTransaction::decode_from_reader` under
//!    `strict_unknown_fields`, i.e. go's `SignedTxn` msgp decoder --
//!    unknown/block-only keys (incl. `hgi`/`hgh`) are `ErrNoField`,
//!    `type`/`snd` are required, skipped-value nesting is capped at 255 --
//!    surfacing as [`TxTagError::Strict`] with the element's absolute byte
//!    offset. Mirrors `decodeMsg` returning
//!    `invalid` (`data/txHandler.go:663-703`), checked in *both* of go's
//!    transport entry points (`processIncomingTxn` for WS-gossip,
//!    `validateIncomingTxMessage` for libp2p/P2P — `:770-773`,
//!    `:811-816`), so it applies unconditionally here too.
//! 2. **Non-canonical raw encoding** -- the message's raw bytes don't
//!    re-encode to their own canonical form
//!    ([`canonical_group_bytes`] mismatch). Mirrors go v5.1.1's
//!    `checkCanonicalEncoding`, which both `processIncomingTxn` (WS-gossip)
//!    and `validateIncomingTxMessage` (libp2p/P2P) run, disconnecting the
//!    peer. (Up to v5.0.5 only the P2P entry point compared the raw bytes,
//!    which issue #1645 mirrored with an opt-in; v5.1.1 made it
//!    unconditional, so it is on for every transport here too.)
//!    **This is distinct from the canonical-cache dedup gate above**:
//!    dedup only fires for a digest already recorded (a legitimate
//!    resend, dropped as `Ignore`), while this fires the first time a
//!    group's raw bytes fail to match their own canonical form at all,
//!    regardless of whether a canonical cache is even attached.
//! 3. **Batch signature-verification failure** — a group submitted to
//!    [`Self::with_batch_verifier`]'s [`BatchVerifier`] that fails
//!    verification. Mirrors `postProcessCheckedTxn`'s `if
//!    wi.verificationErr != nil { ... disconnect ... }`
//!    (`:407-417`), which applies to both of go's transports via the
//!    shared `backlogWorker`.
//!
//! All three are distinct from a `pool.remember()`/`pool.test()`
//! rejection (bad fee, stale `LastValid`, already-committed, app
//! rate-limited, etc.), which stays `Ignore` in both go and here — a
//! transaction the pool legitimately rejects is not, by itself, evidence
//! the *peer* misbehaved.
//!
//! ## Application-call excessive-rate-limiter (ARL) gate (issue #821)
//!
//! `TxTagHandler` is the correct, and — after re-tracing go-algorand's
//! actual pull-sync path — the *only* legitimate wiring point for
//! [`algo_pool::AppRateLimiter`] in algod-rust. This is a genuinely
//! unsolicited, peer-pushed transaction ingestion path (a peer relays a
//! `TX`-tagged gossip message without algod-rust having asked for it),
//! the exact architectural analogue of go-algorand's
//! `TxHandler.processIncomingTxn`/`validateIncomingTxMessage` — the only
//! two call sites in go-algorand @ v5.0.0-stable that invoke
//! `incomingTxGroupAppRateLimit`/`appLimiter.shouldDrop`. See
//! [`algo_pool::app_rate_limiter`]'s module doc for the full trace
//! establishing that go's own pull-sync mechanism
//! (`rpcs.TxSyncer`/`data.SolicitedTxHandler`, the analogue of
//! `crates/node/algo-network/src/tx_syncer.rs`) never applies this gate,
//! and why that rules out wiring it into `tx_syncer.rs` instead.
//!
//! When [`TxTagHandler::with_app_rate_limiter`] has been used to attach a
//! limiter:
//!
//! * **Admission gate**, mirroring `incomingTxGroupAppRateLimit`: while the
//!   backlog queue holds more groups than the threshold of the message's
//!   transport ([`AppLimiterThresholds`]), a group containing an application
//!   call is checked against
//!   [`AppRateLimiter::should_drop`][algo_pool::AppRateLimiter::should_drop]
//!   keyed by the sending peer's routing address and dropped (`Ignore`, never
//!   reaching the pool) if the app is over its rate.
//! * **Eval-error penalty**, mirroring `postProcessCheckedTxn`'s
//!   `appLimiter.penalizeEvalError` call: when `pool.remember(group)`
//!   returns an error,
//!   [`AppRateLimiter::penalize_eval_error`][algo_pool::AppRateLimiter::penalize_eval_error]
//!   is called with the same group/origin so a misbehaving app is rate
//!   limited faster than its raw request volume alone would trigger. Go
//!   excludes two specific error kinds from this call
//!   (`bookkeeping.TxnDeadError` — the txn's `LastValid` has already
//!   passed, which can just mean this node fell behind, not the app's
//!   fault — and `ledgercore.ErrEvaluatorCorruptedState`, an internal
//!   fault) and, since v5.1.1, `pools.ErrTxPoolVerifyError` (the group
//!   verified under the latest block but not under the one being
//!   assembled, which the sender may not have reached yet); this port
//!   skips the same three
//!   ([`algo_pool::PoolError::VerifyForPendingBlock`] and
//!   [`algo_pool::PoolError::EvaluatorCorruptedState`] by type, a dead or
//!   early transaction by its `txn_dead`/`txn_early` pool tag, issue
//!   #2624).
//!
//! Without a limiter attached (the default from [`TxTagHandler::new`]),
//! behavior is unchanged from before issue #821: no per-app rate limiting
//! is applied.
//!
//! A group that came over a connection this node opened
//! ([`IncomingMessage::outgoing`]) is not penalized either.
//!
//! ## Relay limits of a hybrid node (issue #2809)
//!
//! A node with both networks relays what P2P peers send to its WebSocket peers.
//! Anyone can join the P2P network, so a relay limits the groups with
//! application calls from P2P peers outside the relay list
//! ([`algo_pool::P2pBridgeLimiter`]): one over the limit stays in the pool but is
//! neither relayed nor forwarded by pubsub ([`TxRelay`], go `p2pRelayAllowed`).
//!
//! ## Backlog byte bound (issue #2621)
//!
//! go v5.1.1 bounds the backlog by estimated memory as well as by count:
//! `checkCanonicalEncoding` returns the message's raw length plus
//! [`algo_types::signed_txn_size::signed_txn_size`] of every decoded
//! transaction, `enqueueBacklog` charges it to `backlogBytes` and drops a group
//! that would take it over `txBacklogMaxBytes` ([`TX_BACKLOG_MAX_BYTES`], 1 GiB;
//! [`TxTagHandler::with_backlog_max_bytes`], `0` disables), the backlog worker
//! returns the charge on dequeue, and `incomingMsgErlCheck` counts the backlog as
//! congested above `TxBacklogRateLimitingCongestionPct` percent of the bound.
//! The size estimate is proven against go's by
//! `tests/signed_txn_size_go_parity.rs`.
//!
//! ## Canonical-form dedup / anti-censoring cache and cache rotation (issue #1084)
//!
//! go-algorand's `TxHandler.processIncomingTxn` runs every decoded group
//! through `incomingTxGroupCanonicalDedup` (`data/txHandler.go`), which
//! re-encodes the group deterministically (`SignedTxn.MarshalMsg`,
//! concatenated for a multi-txn group) and drops the message if that
//! canonical digest has already been seen — *before* the group ever
//! reaches rate limiting or verification. The function's own comment
//! (`dedupCanonical`) explains why: without this, an adversary could
//! resubmit a semantically-identical group under a different *raw* byte
//! encoding (non-canonical field ordering, or simply a different wire
//! framing) and force the node to redundantly re-verify/re-relay it —
//! `TestTxHandlerProcessIncomingCensoring` pins that a re-signed variant
//! (a genuinely different signed group) is admitted, while a
//! non-canonically-*re-encoded* copy of the exact same signed group is
//! not.
//!
//! [`TxTagHandler::with_canonical_cache`] attaches this behavior, keyed
//! on `SHA512/256` over the concatenated
//! [`canonical_encode_signed_transaction`] bytes of every txn in the
//! group (mirrors `MarshalMsg`'s deterministic struct-field encoding —
//! re-derived from the *decoded* values, so it is insensitive to
//! whatever raw wire encoding the sender actually used). This check runs
//! right after the encoding check (a refused encoding must not be recorded,
//! or it would keep the genuine message out), before the existing txid-based
//! [`SeenTxCache`] fast path, mirroring go's ordering
//! (`incomingTxGroupCanonicalDedup` before `incomingTxGroupAppRateLimit`).
//! Unlike the txid-based `SeenTxCache` (which only records a group once
//! [`TransactionPool::remember`] *succeeds*), the canonical cache records
//! eagerly at decode time — so it catches a second copy of the exact
//! same signed bytes arriving while the first copy's `remember` call is
//! still in flight (or has failed), which the existing seen-cache cannot.
//! A different signature over the same txn body — go's "forged
//! signature, ensure accepted" case — hashes to a different canonical
//! digest and is therefore never suppressed by this cache; it is still
//! free to be rejected later by signature verification, exactly as go's
//! test expects.
//!
//! The canonical cache reuses [`SeenTxCache`] itself (issue #1083's
//! `cur`/`prev` two-generation rotation with a `capacity`-triggered
//! rotate and an explicit manual [`SeenTxCache::rotate`]) rather than
//! introducing a second cache type — the eviction/rotation semantics
//! [`TestTxHandlerProcessIncomingCacheRotation`] pins (drop survives one
//! rotation via `prev`, is gone after two) are identical to what
//! `SeenTxCache` already implements and has dedicated tests for in
//! `tx_syncer.rs`. When a canonical cache is attached with the *same*
//! `Arc` a [`TxSyncer`] is also periodically rotating (via
//! `TxSyncerConfig::seen_cache_rotate_interval`), the canonical cache
//! gets the same scheduled-rotation behavior
//! (`TestTxHandlerProcessIncomingCacheRotation`'s "scheduled" case) for
//! free; [`SeenTxCache::rotate`] remains available for a manual/ad-hoc
//! rotation policy instead.
//!
//! Without a canonical cache attached (the default from
//! [`TxTagHandler::new`]), behavior is unchanged: no canonical-form dedup
//! runs, exactly as before issue #1084.
//!
//! ## Backlog admission queue and drop-on-full (issue #1096)
//!
//! go-algorand's `TxHandler.processIncomingTxn`/`validateIncomingTxMessage`
//! enqueue each decoded, cache-admitted group onto a bounded
//! `backlogQueue` channel via a non-blocking `select`/`default`. On a
//! full queue the message is dropped and
//! `transactionMessagesDroppedFromBacklog` is incremented, but critically
//! `deleteFromCaches` also rolls back the cache entries that group had
//! just been inserted under, so a legitimately-dropped message isn't
//! permanently poisoned as "seen" and can be resubmitted once there's
//! room. `TestTxHandlerProcessIncomingCacheBacklogDrop`
//! (`data/txHandler_test.go`) pins this.
//!
//! [`TxTagHandler::with_backlog_queue`] attaches this behavior: a bounded
//! `tokio::sync::mpsc` channel sits between "decoded, cache-admitted,
//! rate-limit/verification-gated" and "submitted to the pool", with a
//! background consumer task pulling from it and running the same
//! `pool.remember`/seen-cache-insert/`penalize_eval_error` sequence the
//! inline path below already runs when no queue is attached. A
//! non-blocking `try_send` mirrors go's `select`/`default`: on success
//! the group is now the consumer task's responsibility; on failure (the
//! queue is full) the group is dropped, [`Self::backlog_dropped_count`]
//! is incremented, and the canonical-cache entry this group was just
//! admitted under (if a [`Self::with_canonical_cache`] cache is attached)
//! is rolled back via [`SeenTxCache::remove`].
//!
//! Unlike go's `msgCache` (populated eagerly at raw-message-dedup time,
//! before the canonical check even runs), algod-rust's txid-based `seen`
//! cache (passed to [`Self::new`]) only records a group once
//! `pool.remember` actually *succeeds* — see the "Pool call" section
//! below — so it never holds an entry for a group that was dropped here
//! and has nothing to roll back at this point in the pipeline. Only the
//! canonical cache needs the rollback.
//!
//! Without a backlog queue attached (the default from [`TxTagHandler::new`]),
//! behavior is unchanged from before issue #1096: every admitted group is
//! submitted to the pool inline (via `spawn_blocking`, awaited) exactly
//! as before, with no bounded queue to overflow.
//!
//! [`Multiplexer`]: crate::handler::Multiplexer
//! [`TransactionPool`]: algo_pool::TransactionPool
//! [`DOC-23`]: #
//! [`TxSyncer`]: crate::tx_syncer::TxSyncer
//! [`canonical_encode_signed_transaction`]: algo_codec::canonical_encode_signed_transaction

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest as Sha2DigestTrait, Sha512_256};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use algo_codec::{canonical_encode_signed_transaction, compute_txn_id};
use algo_pool::{
    classify_pool_error, AppRateLimiter, CapacityGuard, ElasticRateLimiter,
    ElasticRateLimiterError, P2pBridgeLimiter, P2pBridgeResult, PoolErrorTag, TransactionPool,
};
use algo_types::signed_txn_size::signed_txn_size;
use algo_types::{Digest, SignedTransaction};
use algo_validate::{BatchVerifier, BatchVerifyRequest, SpecialAddresses, VerificationContext};

use crate::forwarding_policy::ForwardingPolicy;
use crate::gossip_node::{GossipNode, Peer, UnicastPeer};
use crate::handler::{MessageHandler, MessageValidatorHandler, ValidatedMessage};
use crate::message::{IncomingMessage, OutgoingMessage};
use crate::tag::Tag;
use crate::tx_syncer::SeenTxCache;

// ---------------------------------------------------------------------------
// TxPoolRememberCounter — per-tag inbound-gossip `pool.remember()` failure
// counter (issue #1134)
// ---------------------------------------------------------------------------

/// Per-[`PoolErrorTag`] counter for inbound gossip transaction groups that
/// [`TransactionPool::remember`] rejected, mirroring go-algorand's
/// `data/txHandler.go`:
/// `transactionMessageTxPoolRememberCounter = metrics.NewTagCounter(
/// "algod_transaction_messages_txpool_remember_err_{TAG}", "Number of
/// transaction messages not remembered by txpool b/c of {TAG}",
/// pools.TxPoolErrTags...)`, incremented in `TxHandler.postProcessCheckedTxn`
/// at `transactionMessageTxPoolRememberCounter.Add(pools.ClassifyTxPoolError(err), 1)`
/// — the exact go-side call site [`ingest_group`] below is the structural
/// analogue of (decoded gossip group -> `pool.Remember`/`pool.remember` ->
/// classify the failure).
///
/// Lock-free fixed-size array indexed by [`PoolErrorTag`], same pattern as
/// `algo_pool::TxPoolReevalCounter`.
#[derive(Debug, Default)]
pub struct TxPoolRememberCounter {
    counts: [AtomicU64; PoolErrorTag::ALL.len()],
}

impl TxPoolRememberCounter {
    /// A fresh, all-zero counter set.
    pub fn new() -> Self {
        Self::default()
    }

    fn index_of(tag: PoolErrorTag) -> usize {
        PoolErrorTag::ALL
            .iter()
            .position(|t| *t == tag)
            .expect("PoolErrorTag::ALL is exhaustive over PoolErrorTag")
    }

    /// Record one inbound gossip group rejected by `pool.remember()`,
    /// classified as `tag`. Go:
    /// `transactionMessageTxPoolRememberCounter.Add(ClassifyTxPoolError(err), 1)`.
    pub fn record(&self, tag: PoolErrorTag) {
        self.counts[Self::index_of(tag)].fetch_add(1, Ordering::Relaxed);
    }

    /// Current count for `tag`. Zero for a tag nothing has been recorded
    /// for yet.
    pub fn count(&self, tag: PoolErrorTag) -> u64 {
        self.counts[Self::index_of(tag)].load(Ordering::Relaxed)
    }

    /// Render as Prometheus text exposition format, substituting the
    /// literal tag into `algod_transaction_messages_txpool_remember_err_{TAG}`
    /// — not as a label — matching go's `metrics.TagCounter` naming
    /// convention.
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(96 * PoolErrorTag::ALL.len());
        for tag in PoolErrorTag::ALL {
            let name = format!(
                "algod_transaction_messages_txpool_remember_err_{}",
                tag.as_str()
            );
            out.push_str(&format!(
                "# HELP {name} Number of transaction messages not remembered by txpool b/c of {}.\n# TYPE {name} counter\n{name} {}\n",
                tag.as_str(),
                self.count(*tag)
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// TxPoolCheckCounter — per-tag inbound-gossip `pool.test()`
// (`checkAlreadyCommitted`-equivalent) rejection counter (issue #1251)
// ---------------------------------------------------------------------------

/// Per-[`PoolErrorTag`] counter for inbound gossip transaction groups
/// [`TransactionPool::test`] rejects, mirroring go-algorand's
/// `data/txHandler.go`:
/// `transactionMessageTxPoolCheckCounter = metrics.NewTagCounter(
/// "algod_transaction_messages_txpool_check_err_{TAG}", "Number of
/// transaction messages that didn't pass check by {TAG}",
/// pools.TxPoolErrTags...)`, incremented in `TxHandler.checkAlreadyCommitted`
/// at `transactionMessageTxPoolCheckCounter.Add(pools.ClassifyTxPoolError(err), 1)`
/// — the exact go-side call site is the structural analogue of (decoded
/// gossip group -> `pool.Test`/`pool.test` -> classify the failure),
/// mirrored in [`TxTagHandler::handle`]'s `pool.test()` pre-check (issue
/// #1249) right below.
///
/// Lock-free fixed-size array indexed by [`PoolErrorTag`], same pattern as
/// [`TxPoolRememberCounter`] above and `algo_pool::TxPoolReevalCounter`.
#[derive(Debug, Default)]
pub struct TxPoolCheckCounter {
    counts: [AtomicU64; PoolErrorTag::ALL.len()],
}

impl TxPoolCheckCounter {
    /// A fresh, all-zero counter set.
    pub fn new() -> Self {
        Self::default()
    }

    fn index_of(tag: PoolErrorTag) -> usize {
        PoolErrorTag::ALL
            .iter()
            .position(|t| *t == tag)
            .expect("PoolErrorTag::ALL is exhaustive over PoolErrorTag")
    }

    /// Record one inbound gossip group rejected by `pool.test()`,
    /// classified as `tag`. Go:
    /// `transactionMessageTxPoolCheckCounter.Add(ClassifyTxPoolError(err), 1)`.
    pub fn record(&self, tag: PoolErrorTag) {
        self.counts[Self::index_of(tag)].fetch_add(1, Ordering::Relaxed);
    }

    /// Current count for `tag`. Zero for a tag nothing has been recorded
    /// for yet.
    pub fn count(&self, tag: PoolErrorTag) -> u64 {
        self.counts[Self::index_of(tag)].load(Ordering::Relaxed)
    }

    /// Render as Prometheus text exposition format, substituting the
    /// literal tag into `algod_transaction_messages_txpool_check_err_{TAG}`
    /// — not as a label — matching go's `metrics.TagCounter` naming
    /// convention.
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(96 * PoolErrorTag::ALL.len());
        for tag in PoolErrorTag::ALL {
            let name = format!(
                "algod_transaction_messages_txpool_check_err_{}",
                tag.as_str()
            );
            out.push_str(&format!(
                "# HELP {name} Number of transaction messages that didn't pass check by {}.\n# TYPE {name} counter\n{name} {}\n",
                tag.as_str(),
                self.count(*tag)
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// TxBacklogPeerLimiter — per-peer backlog-admission fairness gate
// (issue #1195)
// ---------------------------------------------------------------------------

/// go's `txBacklogMaxBytes` (`data/txHandler.go`): the default bound on the
/// estimated memory held by the transaction backlog.
pub const TX_BACKLOG_MAX_BYTES: i64 = 1 << 30;

/// Per-address limiter in front of the backlog queue (go's `TxHandler.erl`,
/// `erlClientMapper` and `incomingMsgErlCheck`), over
/// [`algo_pool::ElasticRateLimiter`].
///
/// * An address, identified by the routing address of its connections, gets a
///   reservation of `capacity_per_peer` units out of `max_capacity` with its
///   first message, so that a flood from another address cannot use it up. All
///   connections from the address share it. The reservation is closed with the
///   last of them, and right away if a message is handled after its connection
///   was closed (go `erlIPClient.OnClose`).
/// * [`TxTagHandler::handle`] takes a unit before it decodes a message. A
///   refused message counts as dropped, like one that finds the queue full.
/// * The unit is held while the group is in the queue. The worker returns it
///   when it takes the group off, before any further processing (go
///   `backlogWorker`).
/// * Congestion control is on while the length of the backlog, or its estimated
///   size, is above a percentage of its bound
///   ([`TxBacklogPeerLimiter::with_congestion_pct`]).
pub struct TxBacklogPeerLimiter {
    state: Mutex<PeerLimiterState>,
    max_capacity: usize,
    congestion_pct: i64,
}

/// A unit of the limiter, returned when it is dropped unless a backlog item took
/// it over (the `defer` of go's `processIncomingTxn`).
struct HeldUnit {
    limiter: Arc<TxBacklogPeerLimiter>,
    guard: Option<CapacityGuard<RoutingAddr>>,
}

impl Drop for HeldUnit {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            self.limiter.release_unserved(guard);
        }
    }
}

/// The client of the limiter: a routing address.
type RoutingAddr = Vec<u8>;

struct PeerLimiterState {
    erl: ElasticRateLimiter<RoutingAddr>,
    /// The open connections of each address that sent a message, by the address
    /// of the peer's allocation.
    connections: HashMap<RoutingAddr, HashSet<usize>>,
}

impl TxBacklogPeerLimiter {
    /// Creates a peer-fairness limiter with `max_capacity` total
    /// concurrently-admittable backlog-queue slots, of which
    /// `capacity_per_peer` units are set aside as a guaranteed reservation
    /// for each distinct routing address the first time it is seen.
    /// `service_rate_window` sizes the sliding window
    /// [`algo_pool::RedCongestionManager`] uses to estimate arrival/service
    /// rates once congestion control is enabled. `max_capacity` should
    /// typically be [`TxTagHandler::with_backlog_queue`]'s own `capacity`
    /// argument, so admission into the ERL and admission into the `mpsc`
    /// channel it guards are sized consistently.
    #[must_use]
    pub fn new(
        max_capacity: usize,
        capacity_per_peer: usize,
        service_rate_window: Duration,
    ) -> Self {
        let max_capacity = max_capacity.max(1);
        Self {
            state: Mutex::new(PeerLimiterState {
                erl: ElasticRateLimiter::new(max_capacity, capacity_per_peer, service_rate_window),
                connections: HashMap::new(),
            }),
            max_capacity,
            congestion_pct: 50,
        }
    }

    /// Sets the percentage of the backlog above which it is congested (go
    /// `TxBacklogRateLimitingCongestionPct`); the default is 50.
    #[must_use]
    pub fn with_congestion_pct(mut self, pct: i64) -> Self {
        self.congestion_pct = pct;
        self
    }

    /// go's `congestedERL`: a backlog of `len` groups with an estimated size of
    /// `bytes`, bounded by `max_bytes` (0 for no bound), is congested.
    fn congested(&self, len: usize, bytes: i64, max_bytes: i64) -> bool {
        let pct = self.congestion_pct as f64;
        let len_threshold = (self.max_capacity as f64 * pct / 100.0) as usize;
        let bytes_threshold = (max_bytes as f64 * pct / 100.0) as i64;
        len_threshold < len || (max_bytes != 0 && bytes_threshold < bytes)
    }

    fn lock(&self) -> MutexGuard<'_, PeerLimiterState> {
        self.state
            .lock()
            .expect("TxBacklogPeerLimiter mutex poisoned")
    }

    /// Track the connection of `sender` until it is closed (go
    /// `erlIPClient.register`).
    fn register(
        self: &Arc<Self>,
        state: &mut PeerLimiterState,
        addr: &[u8],
        sender: &Arc<dyn UnicastPeer>,
    ) {
        let closed = sender.closed();
        if closed.is_cancelled() {
            return;
        }
        let id = Arc::as_ptr(sender).cast::<()>() as usize;
        if !state
            .connections
            .entry(addr.to_vec())
            .or_default()
            .insert(id)
        {
            return;
        }
        let limiter = Arc::downgrade(self);
        let addr = addr.to_vec();
        // `id` stays unique while the task holds the peer
        let sender = Arc::clone(sender);
        tokio::spawn(async move {
            closed.cancelled().await;
            if let Some(limiter) = limiter.upgrade() {
                limiter.connection_closed(&addr, id);
            }
            drop(sender);
        });
    }

    /// go `erlIPClient.connClosed`.
    fn connection_closed(&self, addr: &RoutingAddr, id: usize) {
        let mut state = self.lock();
        let Some(open) = state.connections.get_mut(addr) else {
            return;
        };
        open.remove(&id);
        if open.is_empty() {
            state.connections.remove(addr);
            state.erl.close_reservation(addr);
        }
    }

    /// Take a unit for a message that `sender` sent from the routing address
    /// `addr`, and switch congestion control (go `incomingMsgErlCheck`).
    fn admit(
        self: &Arc<Self>,
        addr: &RoutingAddr,
        sender: Option<&Arc<dyn UnicastPeer>>,
        congested: bool,
    ) -> Result<CapacityGuard<RoutingAddr>, ElasticRateLimiterError> {
        let mut state = self.lock();
        if let Some(sender) = sender {
            self.register(&mut state, addr, sender);
        }
        let (is_cm_enabled, res) = state.erl.consume_capacity(addr);
        if !state.connections.contains_key(addr) {
            // nothing would close the reservation later
            state.erl.close_reservation(addr);
        }
        if res.is_err() || (!is_cm_enabled && congested) {
            state.erl.enable_congestion_control();
        } else if !congested {
            state.erl.disable_congestion_control();
        }
        res
    }

    /// Returns `guard`'s capacity unit to its origin queue and records a
    /// service-rate event, mirroring go's `backlogWorker` calling
    /// `wi.capguard.Release()` then `wi.capguard.Served()` immediately
    /// after dequeuing a work item (*not* after it finishes pool
    /// processing).
    fn release_and_serve(&self, mut guard: CapacityGuard<RoutingAddr>) {
        let mut state = self.lock();
        let _ = state.erl.release(&mut guard);
        state.erl.served(Instant::now());
    }

    /// Returns `guard`'s capacity unit to its origin queue without
    /// recording a service event — mirrors go's `processIncomingTxn`
    /// `defer`, releasing capacity for a group that was admitted by ERL but
    /// never actually reached the backlog queue (e.g. the `mpsc` channel
    /// was momentarily full).
    fn release_unserved(&self, mut guard: CapacityGuard<RoutingAddr>) {
        let _ = self.lock().erl.release(&mut guard);
    }
}

impl std::fmt::Debug for TxBacklogPeerLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxBacklogPeerLimiter")
            .field("max_capacity", &self.max_capacity)
            .finish()
    }
}

/// Maximum number of signed transactions in a single TX-tag message.
///
/// Matches `MaxTxGroupSize` in `config/consensus.go` for v18+ consensus
/// versions. Messages carrying more than this are truncated to this
/// many and the excess is reported as a decode error.
pub const MAX_TX_GROUP_SIZE: usize = 16;

/// Errors raised during TX-tag decoding or handling.
#[derive(Debug, thiserror::Error)]
pub enum TxTagError {
    /// Payload decoded to zero signed transactions.
    #[error("empty TX group (zero signed transactions)")]
    EmptyGroup,

    /// Payload contained more than [`MAX_TX_GROUP_SIZE`] signed
    /// transactions.
    #[error("TX group too large (> {MAX_TX_GROUP_SIZE})")]
    GroupTooLarge,

    /// Payload bytes remained after decoding the allowed maximum
    /// — the message is malformed.
    #[error("trailing bytes after TX group")]
    TrailingBytes,

    /// Strict `SignedTxn` decode failed: unknown or block-only key (incl.
    /// the in-block `hgi`/`hgh`, go `msgp.ErrNoField`,
    /// `data/transactions/msgp_gen.go:5644-5647`), malformed/truncated
    /// msgpack, nesting past 255, or a missing required field -- go's
    /// `SignedTxn.UnmarshalMsgWithState`. `decodeMsg` flags the message
    /// invalid (`data/txHandler.go:674-679`) and the peer is disconnected.
    ///
    /// `Display` carries the full cause text (the handler logs `%e`); the
    /// cause is deliberately not a `#[source]`, so walking the error chain
    /// does not print it a second time.
    #[error("strict SignedTxn decode failed in element starting at byte {offset}: {}", error_chain(.cause))]
    Strict {
        /// Absolute byte offset (into the payload) where the failing
        /// element starts.
        offset: usize,
        /// Underlying decoder error.
        cause: algo_error::AlgoError,
    },
}

/// `AlgoError`'s own `Display` is only "codec error: <context>"; walk the
/// source chain so logs carry the offending key / reason.
fn error_chain(e: &algo_error::AlgoError) -> String {
    // `Codec { context, source }` repeats the source text in `context`, so
    // print the innermost-first chain only when a source exists.
    let Some(first) = std::error::Error::source(e) else {
        return e.to_string();
    };
    let mut out = first.to_string();
    let mut cur = first.source();
    while let Some(s) = cur {
        out.push_str(": ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    out
}

/// Decode a TX-tag payload as a streaming concatenation of
/// [`SignedTransaction`] values.
///
/// Mirrors `go-algorand/data/txHandler.go::decodeMsg` at v4.6.0-stable:
/// we read values back-to-back until either the buffer is exhausted
/// (Ok) or a decode error occurs. An empty group is rejected as Go
/// does.
///
/// Synchronous by design: the strict-unknown-fields mode it enables is
/// thread-local and must never be held across an `.await` (callers invoke
/// this to completion before any await point).
pub fn decode_tx_message(data: &[u8]) -> Result<Vec<SignedTransaction>, TxTagError> {
    if data.is_empty() {
        return Err(TxTagError::EmptyGroup);
    }

    let mut group: Vec<SignedTransaction> = Vec::with_capacity(1);
    // Decode like go's `SignedTxn` msgp decoder (issues #1727, #1745,
    // #2039): unknown keys (incl. block-only hgi/hgh/ApplyData) are
    // rejected -- which also bounds nesting, as unknown values are only
    // ever skipped via `skip_value`'s 255 cap -- and required fields are
    // enforced. The guard is based on `data` so error offsets are absolute.
    let _strict = algo_types::strict_unknown_fields(data);
    let mut rd = data;

    while !rd.is_empty() {
        // Cap the group at MAX_TX_GROUP_SIZE. If more values remain in
        // the buffer, that's an overflow — matches Go's `dec.Remaining()
        // > 0` check after MaxTxGroupSize.
        if group.len() == MAX_TX_GROUP_SIZE {
            return Err(TxTagError::TrailingBytes);
        }
        let offset = data.len() - rd.len();
        match SignedTransaction::decode_from_reader(&mut rd) {
            Ok(tx) => group.push(tx),
            Err(cause) => return Err(TxTagError::Strict { offset, cause }),
        }
    }

    if group.is_empty() {
        return Err(TxTagError::EmptyGroup);
    }

    Ok(group)
}

/// Multiplexer handler for the TX tag.
///
/// One instance per node. Cloneable via `Arc` — registration expects an
/// `Arc<dyn MessageHandler>`.
pub struct TxTagHandler {
    ingest: Ingest,
    app_limiter_thresholds: AppLimiterThresholds,
    /// go `appLimiterCountERLDrops`.
    app_limiter_counts_peer_drops: bool,
    batch_verifier: Option<Arc<BatchVerifier>>,
    canonical_cache: Option<Arc<SeenTxCache>>,
    backlog_tx: Option<mpsc::Sender<BacklogItem>>,
    backlog_dropped: Arc<AtomicU64>,
    /// Estimated memory held by the groups in the backlog queue (go's
    /// `TxHandler.backlogBytes`), see [`signed_txn_size`].
    backlog_bytes: Arc<AtomicI64>,
    /// `backlogBytes` above which a group is dropped, 0 for no bound (go's
    /// `TxHandler.backlogMaxBytes`).
    backlog_max_bytes: i64,
    check_counter: Arc<TxPoolCheckCounter>,
    backlog_peer_limiter: Option<Arc<TxBacklogPeerLimiter>>,
    /// Stands for the length of the backlog queue in a test without one.
    #[cfg(test)]
    backlog_len_in_test: usize,
}

/// Minimal [`Peer`] wrapper carrying only an address string, used as the
/// `except` argument to [`GossipNode::relay`] — [`TxTagHandler`] only ever
/// needs to exclude the originating peer by address (mirroring go's
/// `wi.rawmsg.Sender`), never anything else `Peer` exposes.
pub struct AddrPeer(pub String);

impl Peer for AddrPeer {
    fn get_address(&self) -> &str {
        &self.0
    }

    fn get_connection_latency(&self) -> Duration {
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &[]
    }
}

impl std::fmt::Debug for TxTagHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxTagHandler")
            .field("seen_cache", &*self.ingest.seen)
            .field("app_limiter_enabled", &self.ingest.app_limiter.is_some())
            .field("app_limiter_thresholds", &self.app_limiter_thresholds)
            .field("batch_verifier_enabled", &self.batch_verifier.is_some())
            .field("canonical_cache_enabled", &self.canonical_cache.is_some())
            .field("backlog_queue_enabled", &self.backlog_tx.is_some())
            .field(
                "backlog_dropped",
                &self.backlog_dropped.load(Ordering::Relaxed),
            )
            .field(
                "backlog_peer_limiter_enabled",
                &self.backlog_peer_limiter.is_some(),
            )
            .field("relay_enabled", &self.ingest.relay.get().is_some())
            .finish()
    }
}

/// A decoded, admission-gated group queued for pool submission by
/// [`TxTagHandler::with_backlog_queue`] (issue #1096).
struct BacklogItem {
    group: CheckedGroup,
    /// Capacity unit held against a [`TxBacklogPeerLimiter`] (issue #1195),
    /// if one is attached. Released — and the service event recorded — when
    /// [`backlog_worker`] dequeues this item; released without a service
    /// event if this item is constructed but never successfully enqueued
    /// (see [`TxTagHandler::process`]'s backlog-submission block).
    peer_guard: Option<CapacityGuard<RoutingAddr>>,
    /// The estimate charged to [`TxTagHandler::backlog_bytes`] while queued.
    bytes: i64,
    /// Told what to do with the message once the pool has the group or has
    /// refused it (go `txBacklogMsg.syncCh`); only for a pubsub message.
    done: Option<oneshot::Sender<ForwardingPolicy>>,
}

impl TxTagHandler {
    /// Create a new handler.
    ///
    /// `seen` should be shared with the [`TxSyncer`] so outbound and
    /// inbound paths agree on "what we've already processed".
    ///
    /// No [`AppRateLimiter`] is attached by default — see
    /// [`Self::with_app_rate_limiter`] to enable the per-app rate-limiting
    /// gate (issue #821).
    ///
    /// [`TxSyncer`]: crate::tx_syncer::TxSyncer
    #[must_use]
    pub fn new(pool: Arc<TransactionPool>, seen: Arc<SeenTxCache>) -> Self {
        Self {
            ingest: Ingest {
                pool,
                seen,
                app_limiter: None,
                remember_counter: Arc::new(TxPoolRememberCounter::new()),
                relay: Arc::default(),
            },
            app_limiter_thresholds: AppLimiterThresholds::default(),
            app_limiter_counts_peer_drops: false,
            batch_verifier: None,
            canonical_cache: None,
            backlog_tx: None,
            backlog_dropped: Arc::new(AtomicU64::new(0)),
            backlog_bytes: Arc::new(AtomicI64::new(0)),
            backlog_max_bytes: TX_BACKLOG_MAX_BYTES,
            check_counter: Arc::new(TxPoolCheckCounter::new()),
            backlog_peer_limiter: None,
            #[cfg(test)]
            backlog_len_in_test: 0,
        }
    }

    /// Attach a [`GossipNode`] to relay successfully-admitted inbound
    /// groups to this node's other peers, mirroring go-algorand's
    /// `TxHandler.net.Relay(handler.ctx, protocol.TxnTag,
    /// reencode(verifiedTxGroup), false, wi.rawmsg.Sender)`
    /// (`data/txHandler.go`), called only after `pool.Remember` succeeds
    /// and the group is not being processed in synchronous (locally
    /// submitted) mode.
    ///
    /// Without this attached (the default from [`Self::new`]), an inbound
    /// group is ingested into the local pool but never re-propagated to
    /// other peers — a relay node's own peers other than the original
    /// sender would never learn about the transaction via gossip at all,
    /// unlike go. `net` should be the same [`GossipNode`] the transport
    /// this handler is registered on serves gossip over (e.g. the
    /// `WebsocketNetwork`/`Arc<dyn GossipNode>` passed to
    /// [`crate::local_tx_broadcast::LocalTxBroadcaster::new`] for the same
    /// node), so relay reaches this handler's actual peers.
    ///
    /// A node whose networks are not all built yet sets the target later,
    /// through [`Self::relay_target`].
    #[must_use]
    pub fn with_relay(self, net: Arc<dyn GossipNode>) -> Self {
        let _ = self.ingest.relay.set(TxRelay::Net(net));
        self
    }

    /// The place of this handler's [`TxRelay`], which can be set once.
    #[must_use]
    pub fn relay_target(&self) -> Arc<OnceLock<TxRelay>> {
        self.ingest.relay.clone()
    }

    /// Attach an [`AppRateLimiter`] (issue #821), mirroring go-algorand's
    /// `TxHandler.appLimiter`/`appLimiterBacklogThreshold`. `limiter`
    /// should typically be shared (same `Arc`) across every `TxTagHandler`
    /// instance registered on this node (e.g. one per active transport —
    /// WS-gossip and libp2p both route inbound `TX`-tagged messages
    /// through their own `TxTagHandler`), since go-algorand's `appLimiter`
    /// is a single node-wide limiter regardless of which peer/transport a
    /// message arrived on.
    ///
    /// The limiter is consulted only while the backlog queue holds more
    /// messages than the threshold of the message's kind, as in go's
    /// `incomingTxGroupAppRateLimit`. A handler without a backlog queue is
    /// never congested.
    ///
    /// Must be called *before* [`Self::with_backlog_queue`]: its worker also
    /// penalizes the applications of the groups that the pool refuses.
    #[must_use]
    pub fn with_app_rate_limiter(
        mut self,
        limiter: Arc<AppRateLimiter>,
        thresholds: AppLimiterThresholds,
    ) -> Self {
        self.ingest.app_limiter = Some(limiter);
        self.app_limiter_thresholds = thresholds;
        self
    }

    /// Let the application limiter also count the groups that the per-address
    /// limiter drops (go `TxBacklogAppRateLimitingCountERLDrops`), which are then
    /// decoded for it.
    #[must_use]
    pub fn with_app_limiter_counting_peer_drops(mut self, count: bool) -> Self {
        self.app_limiter_counts_peer_drops = count;
        self
    }

    /// go `len(handler.backlogQueue)`.
    fn backlog_len(&self) -> usize {
        #[cfg(test)]
        if self.backlog_tx.is_none() {
            return self.backlog_len_in_test;
        }
        self.backlog_tx
            .as_ref()
            .map_or(0, |tx| tx.max_capacity() - tx.capacity())
    }

    /// Attach a shared [`BatchVerifier`] (issue #1043), mirroring
    /// go-algorand's `TxHandler` routing every incoming gossip transaction
    /// group through its `StreamToBatch` async worker pool before it ever
    /// reaches the transaction pool. See the module doc's "Signature
    /// verification" section for the full behavioral contract.
    ///
    /// `verifier` should typically be shared (same `Arc`) across every
    /// `TxTagHandler` instance registered on this node (one per active
    /// transport, same as [`Self::with_app_rate_limiter`]'s `limiter`), and
    /// should be constructed against the same
    /// `algo_validate::VerifiedTransactionCache` the node's `BlockEvaluator`
    /// uses, so verification here and inside `remember()` share one cache
    /// rather than each verifying independently.
    #[must_use]
    pub fn with_batch_verifier(mut self, verifier: Arc<BatchVerifier>) -> Self {
        self.batch_verifier = Some(verifier);
        self
    }

    /// Attach a canonical-form dedup cache (issue #1084), mirroring
    /// go-algorand's `TxHandler.txCanonicalCache`. See the module doc's
    /// "Canonical-form dedup / anti-censoring cache" section for the full
    /// behavioral contract.
    ///
    /// `cache` reuses [`SeenTxCache`] itself — it is a *separate* instance
    /// from the txid-keyed `seen` cache passed to [`Self::new`] (the two
    /// serve different purposes and are keyed differently), but nothing
    /// stops sharing the same `Arc` with a [`TxSyncer`]'s own periodic
    /// rotation if a caller wants scheduled rotation for free; see the
    /// module doc.
    ///
    /// [`TxSyncer`]: crate::tx_syncer::TxSyncer
    #[must_use]
    pub fn with_canonical_cache(mut self, cache: Arc<SeenTxCache>) -> Self {
        self.canonical_cache = Some(cache);
        self
    }

    /// Attach a bounded backlog admission queue (issue #1096), mirroring
    /// go-algorand's `TxHandler.backlogQueue`/`backlogWorker`. See the
    /// module doc's "Backlog admission queue and drop-on-full" section
    /// for the full behavioral contract.
    ///
    /// Spawns a background consumer task (via [`tokio::spawn`]) that owns
    /// the receiving half of the channel for the lifetime of the
    /// returned handler, so this must be called from within a Tokio
    /// runtime. `capacity` is clamped to at least 1.
    ///
    /// Call [`Self::with_remember_counter`]/[`Self::with_backlog_peer_limiter`]
    /// (if attaching either) *before* this method — the spawned worker
    /// captures whichever [`TxPoolRememberCounter`]/[`TxBacklogPeerLimiter`]
    /// is attached at the moment this is called.
    #[must_use]
    pub fn with_backlog_queue(mut self, capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        tokio::spawn(backlog_worker(
            rx,
            self.ingest.clone(),
            self.backlog_peer_limiter.clone(),
            self.backlog_bytes.clone(),
        ));
        self.backlog_tx = Some(tx);
        self
    }

    /// Attach a [`TxBacklogPeerLimiter`] (issue #1195), gating admission
    /// onto the bounded backlog queue [`Self::with_backlog_queue`] attaches
    /// so a single flooding peer cannot exhaust another peer's guaranteed
    /// reserved share of it. See [`TxBacklogPeerLimiter`]'s doc comment for
    /// the full behavioral contract, and `bin/algod-rust/src/commands/participate.rs`
    /// for how `config.json`'s `TxBacklogReservedCapacityPerPeer`/
    /// `TxBacklogServiceRateWindowSeconds`/`EnableTxBacklogRateLimiting` feed
    /// its construction.
    ///
    /// `limiter` should typically be shared (same `Arc`) across every
    /// `TxTagHandler` instance registered on this node (same sharing
    /// rationale as [`Self::with_app_rate_limiter`]'s `limiter`), so one
    /// node-wide reservation pool sees traffic from every transport — but
    /// unlike that limiter, each `TxTagHandler`'s *own* `mpsc` backlog
    /// channel is still transport-local (WS-gossip and P2P each get their
    /// own bounded queue via their own `with_backlog_queue` call), so
    /// `max_capacity` passed to [`TxBacklogPeerLimiter::new`] should match
    /// whichever single `capacity` value is passed to every transport's
    /// `with_backlog_queue` call in practice (algod-rust computes one
    /// shared `tx_backlog_queue_capacity` and reuses it verbatim for both).
    ///
    /// Must be called *before* [`Self::with_backlog_queue`] — see that
    /// method's doc comment. Without this attached, admission onto the
    /// backlog queue is unchanged from before issue #1195: first-come,
    /// first-served, drop-on-full with no per-peer notion.
    #[must_use]
    pub fn with_backlog_peer_limiter(mut self, limiter: Arc<TxBacklogPeerLimiter>) -> Self {
        self.backlog_peer_limiter = Some(limiter);
        self
    }

    /// Attach a shared [`TxPoolRememberCounter`] (issue #1134), so its
    /// counts are shared (and thus node-wide, matching go's single
    /// `TxHandler`) across multiple `TxTagHandler` instances registered on
    /// different transports (e.g. one per WS-gossip and one per P2P — see
    /// [`Self::with_app_rate_limiter`]'s doc comment for the same sharing
    /// rationale). Without this, [`Self::new`]'s fresh, unshared counter is
    /// used.
    #[must_use]
    pub fn with_remember_counter(mut self, counter: Arc<TxPoolRememberCounter>) -> Self {
        self.ingest.remember_counter = counter;
        self
    }

    /// The per-tag `pool.remember()` failure counters this handler updates.
    /// Exposed so `GET /metrics` can render them (issue #1134).
    #[must_use]
    pub fn remember_counter(&self) -> &Arc<TxPoolRememberCounter> {
        &self.ingest.remember_counter
    }

    /// Attach a shared [`TxPoolCheckCounter`] (issue #1251), so its counts
    /// are shared (and thus node-wide, matching go's single `TxHandler`)
    /// across multiple `TxTagHandler` instances registered on different
    /// transports — same sharing rationale as
    /// [`Self::with_remember_counter`]. Without this, [`Self::new`]'s
    /// fresh, unshared counter is used.
    #[must_use]
    pub fn with_check_counter(mut self, counter: Arc<TxPoolCheckCounter>) -> Self {
        self.check_counter = counter;
        self
    }

    /// The per-tag `pool.test()` (`checkAlreadyCommitted`-equivalent)
    /// rejection counters this handler updates. Exposed so `GET /metrics`
    /// can render them (issue #1251).
    #[must_use]
    pub fn check_counter(&self) -> &Arc<TxPoolCheckCounter> {
        &self.check_counter
    }

    /// Returns a reference to the shared seen-tx cache.
    #[must_use]
    pub fn seen_cache(&self) -> Arc<SeenTxCache> {
        self.ingest.seen.clone()
    }

    /// Bound the estimated memory held by the backlog queue (go's
    /// `TxHandler.backlogMaxBytes`, `txBacklogMaxBytes` = 1 GiB by default);
    /// `0` disables the bound.
    #[must_use]
    pub fn with_backlog_max_bytes(mut self, max_bytes: i64) -> Self {
        self.backlog_max_bytes = max_bytes;
        self
    }

    /// The estimated memory currently held by the backlog queue.
    #[must_use]
    pub fn backlog_bytes(&self) -> i64 {
        self.backlog_bytes.load(Ordering::Relaxed)
    }

    /// Whether the application limiter drops `group` (go
    /// `incomingTxGroupAppRateLimit`). It counts the group only while the backlog
    /// holds more than `threshold` groups.
    fn app_rate_limited(
        &self,
        group: &[SignedTransaction],
        routing_addr: &RoutingAddr,
        threshold: usize,
    ) -> bool {
        self.ingest.app_limiter.as_ref().is_some_and(|limiter| {
            self.backlog_len() > threshold && limiter.should_drop(group, routing_addr)
        })
    }

    /// Number of groups dropped for arriving while the backlog queue
    /// (see [`Self::with_backlog_queue`]) was full — the analogue of
    /// go's `transactionMessagesDroppedFromBacklog` metric. Always `0`
    /// when no backlog queue is attached.
    #[must_use]
    pub fn backlog_dropped_count(&self) -> u64 {
        self.backlog_dropped.load(Ordering::Relaxed)
    }
}

/// Compute the canonical-form dedup digest for a decoded TX group (issue
/// #1084), mirroring go-algorand's `dedupCanonical`: `SHA512/256` over the
/// concatenation of each txn's canonical (`MarshalMsg`-equivalent)
/// encoding, re-derived from the *decoded* values rather than the
/// original wire bytes. Two groups with byte-identical decoded values
/// (including signatures) always hash to the same digest, regardless of
/// what raw encoding either sender used.
fn canonical_group_digest(group: &[SignedTransaction]) -> Digest {
    let mut hasher = Sha512_256::new();
    for tx in group {
        hasher.update(canonical_encode_signed_transaction(tx));
    }
    Digest(hasher.finalize().into())
}

/// Compute the canonical raw-byte re-encoding of a decoded TX group
/// (issue #1491), mirroring go-algorand's `reencode()`
/// (`data/txHandler.go:285`): the concatenation of each txn's canonical
/// (`MarshalMsg`-equivalent) encoding, in group order. Used by
/// [`TxTagHandler::handle`]'s non-canonical raw-encoding gate to compare
/// against the message's original raw bytes.
fn canonical_group_bytes(group: &[SignedTransaction]) -> Vec<u8> {
    let mut out = Vec::with_capacity(group.len().saturating_mul(256));
    for tx in group {
        out.extend_from_slice(&canonical_encode_signed_transaction(tx));
    }
    out
}

/// Build a [`BatchVerifyRequest`] for pre-admission signature verification
/// of an inbound gossip group, from the pool's current ledger tip (issue
/// #1043).
///
/// Returns `None` when the ledger has no committed tip yet (e.g. during
/// node startup, before `pool.on_new_block` has bootstrapped an
/// evaluator) -- in that case pre-admission verification is skipped and
/// `pool.remember()` itself surfaces the appropriate
/// `NoPendingBlockEvaluator`-style error, exactly as it did before a
/// `BatchVerifier` was attached.
fn build_verify_request(
    pool: &TransactionPool,
    group: &[SignedTransaction],
) -> Option<BatchVerifyRequest> {
    let ledger = pool.ledger();
    let round = ledger.latest();
    let hdr = ledger.block_hdr(round).ok()?;
    let params = ledger.consensus_params(round).ok()?;
    Some(BatchVerifyRequest {
        group: group.to_vec(),
        context: VerificationContext {
            spec_addrs: SpecialAddresses {
                fee_sink: hdr.fee_sink,
                rewards_pool: hdr.rewards_pool,
            },
            consensus_version: hdr.current_protocol,
        },
        params,
    })
}

/// Extract the `origin` byte string used to key [`AppRateLimiter`]
/// entries from a gossip message's sender address string (e.g.
/// `"1.2.3.4:4160"`). Strips the port, mirroring go-algorand's
/// `wsPeer.RoutingAddr()`/`gsPeer.RoutingAddr()` (both return the peer's
/// IP only, deliberately excluding the ephemeral port so that repeated
/// connections from the same origin address bucket together). Falls back
/// to the raw sender string's bytes when it doesn't parse as a
/// `host:port` socket address (e.g. a synthetic/test sender, or a P2P
/// peer id string) — still deterministic per distinct sender, just not
/// byte-identical to go's IP-octet encoding, which is immaterial since
/// these bytes are only ever hashed locally within this process.
fn origin_bytes(sender: &str) -> Vec<u8> {
    match sender.parse::<std::net::SocketAddr>() {
        Ok(addr) => match addr.ip() {
            std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
            std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
        },
        Err(_) => sender.as_bytes().to_vec(),
    }
}

/// go `processIncomingTxn`: a message from a gossip connection.
#[async_trait]
impl MessageHandler for TxTagHandler {
    async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
        self.process(msg, false).await
    }
}

/// go `validateIncomingTxMessage`: the validator of the messages that arrive
/// over pubsub, which forwards one only after this returns `Accept`. The handler
/// is shared with the gossip connections, as go's `TxHandler` is, and so are its
/// caches, its backlog and its limiters.
pub struct TxTopicValidator(pub Arc<TxTagHandler>);

#[async_trait]
impl MessageValidatorHandler for TxTopicValidator {
    async fn validate(&self, _msg: &IncomingMessage) -> Option<ValidatedMessage> {
        Some(ValidatedMessage(Box::new(())))
    }

    async fn handle(&self, msg: IncomingMessage, _validated: ValidatedMessage) -> OutgoingMessage {
        self.0.process(msg, true).await
    }
}

impl TxTagHandler {
    /// Process an inbound transaction group. For a `pubsub` message this waits
    /// until the pool has the group or has refused it, and the action says
    /// whether pubsub forwards the message.
    async fn process(&self, msg: IncomingMessage, pubsub: bool) -> OutgoingMessage {
        let routing_addr = msg
            .sender_routing_addr
            .clone()
            .unwrap_or_else(|| origin_bytes(&msg.sender));

        // The per-address limiter comes first, so that what it refuses costs
        // nothing more (go `processIncomingTxn`; `validateIncomingTxMessage` does
        // not consult it).
        let mut unit = None;
        if let Some(limiter) = self
            .backlog_peer_limiter
            .as_ref()
            .filter(|_| !pubsub && self.backlog_tx.is_some())
        {
            let congested = limiter.congested(
                self.backlog_len(),
                self.backlog_bytes(),
                self.backlog_max_bytes,
            );
            match limiter.admit(&routing_addr, msg.respond_to.as_ref(), congested) {
                Ok(guard) => {
                    unit = Some(HeldUnit {
                        limiter: Arc::clone(limiter),
                        guard: Some(guard),
                    });
                }
                Err(_) => {
                    self.backlog_dropped.fetch_add(1, Ordering::Relaxed);
                    if self.app_limiter_counts_peer_drops {
                        if let Ok(group) = decode_tx_message(&msg.data) {
                            let threshold = self.app_limiter_thresholds.gossip;
                            self.app_rate_limited(&group, &routing_addr, threshold);
                        }
                    }
                    debug!(
                        sender = %msg.sender,
                        "TxTagHandler: dropped by backlog peer-fairness limiter",
                    );
                    return OutgoingMessage {
                        action: ForwardingPolicy::Ignore,
                        tag: Tag::Transaction,
                        payload: Vec::new(),
                        topics: None,
                    };
                }
            }
        }

        // Decode the payload. A malformed/oversized msgpack payload is
        // treated as active peer misbehavior, not just an unparseable
        // message -- mirrors go's `TxHandler.processIncomingTxn` AND
        // `validateIncomingTxMessage` (`data/txHandler.go:770-773`,
        // `:811-816`) both returning `network.Disconnect` (not `Ignore`)
        // when `decodeMsg` reports `invalid` (issue #1491). Both of go's
        // transport-specific entry points agree on this, so it applies
        // unconditionally here regardless of which transport this
        // `TxTagHandler` instance is registered on.
        let group = match decode_tx_message(&msg.data) {
            Ok(g) => g,
            Err(e) => {
                warn!(
                    sender = %msg.sender,
                    bytes = msg.data.len(),
                    error = %e,
                    "TxTagHandler: failed to decode TX message, disconnecting peer",
                );
                return OutgoingMessage {
                    action: ForwardingPolicy::Disconnect,
                    tag: Tag::Transaction,
                    payload: Vec::new(),
                    topics: None,
                };
            }
        };

        // Non-canonical raw-encoding gate (issue #1491), mirroring go's
        // `validateIncomingTxMessage` comparing the message's raw bytes
        // against a fresh canonical re-encoding of the decoded group
        // (`data/txHandler.go:824-834`: `if reencoded == nil { reencoded
        // = reencode(unverifiedTxGroup) }; if !bytes.Equal(rawmsg.Data,
        // reencoded) { return Disconnect }`). This is a *distinct* check
        // from the canonical-cache dedup block just below, which must not
        // record a group whose encoding is refused here (a copy with another
        // encoding would keep the genuine message out): dedup only
        // fires for a digest this cache has already recorded (a second
        // copy of a group we've legitimately seen before, dropped as
        // `Ignore` — not misbehavior), whereas this check fires the
        // *first* time a group's raw wire bytes fail to match their own
        // canonical form at all, regardless of whether a canonical cache
        // is even attached — exactly mirroring go computing `reencoded`
        // unconditionally (falling back to a fresh `reencode()` call)
        // rather than only when `txCanonicalCache != nil`.
        //
        // go v5.1.1 `checkCanonicalEncoding`, run by both entry points.
        let backlog_size: i64 = {
            let canonical_bytes = canonical_group_bytes(&group);
            if msg.data.as_slice() != canonical_bytes.as_slice() {
                warn!(
                    sender = %msg.sender,
                    group_len = group.len(),
                    "TxTagHandler: TX message did not re-encode to its own canonical form, disconnecting peer",
                );
                return OutgoingMessage {
                    action: ForwardingPolicy::Disconnect,
                    tag: Tag::Transaction,
                    payload: Vec::new(),
                    topics: None,
                };
            }
            // go's `checkCanonicalEncoding` size: the raw bytes plus the
            // estimate of every decoded transaction.
            msg.data.len() as i64 + group.iter().map(signed_txn_size).sum::<i64>()
        };

        // Canonical-form dedup / anti-censoring gate (issue #1084),
        // mirroring go's `incomingTxGroupCanonicalDedup` — runs
        // after the encoding check, before the txid-based fast path
        // below, and keys on the full signed encoding (signature
        // included) so a re-signed variant of the same txn body is never
        // suppressed here. See the module doc for the full contract.
        // Recorded (only when a canonical cache is attached and this
        // group was actually admitted by it, i.e. not an early-return
        // dup above) so a later full-backlog-queue drop can roll this
        // entry back — see the backlog-submission block below.
        let mut canonical_digest: Option<Digest> = None;
        if let Some(cache) = &self.canonical_cache {
            let digest = canonical_group_digest(&group);
            if !cache.insert(digest) {
                debug!(
                    sender = %msg.sender,
                    group_len = group.len(),
                    "TxTagHandler: dropped by canonical-form dedup cache",
                );
                return OutgoingMessage {
                    action: ForwardingPolicy::Ignore,
                    tag: Tag::Transaction,
                    payload: Vec::new(),
                    topics: None,
                };
            }
            canonical_digest = Some(digest);
        }

        // Compute txids once up front — `compute_txn_id` hashes the
        // Transaction body (not the signature), so we can dedup
        // consistently across different signed variants of the same
        // txn.
        let txids: Vec<algo_types::Digest> =
            group.iter().map(|tx| compute_txn_id(&tx.txn)).collect();

        // Dedup fast-path: if every txid in the group has already been
        // *successfully ingested* (see below — we only insert on
        // Ok(())), the pool would just return duplicates. Skip the
        // round-trip.
        let any_new = txids.iter().any(|id| !self.ingest.seen.contains(id));
        if !any_new {
            debug!(
                sender = %msg.sender,
                group_len = group.len(),
                "TxTagHandler: all txns in group already seen, dropping",
            );
            return OutgoingMessage {
                action: ForwardingPolicy::Ignore,
                tag: Tag::Transaction,
                payload: Vec::new(),
                topics: None,
            };
        }

        // Application-call excessive-rate-limiter (ARL) admission gate
        // (issue #821), mirroring go's
        // `TxHandler.incomingTxGroupAppRateLimit`: only engages once the
        // backlog is congested, and only ever drops the *entire* group (a
        // single over-rate app in a group is enough to drop it all,
        // matching go's `shouldDrop` semantics — see
        // `algo_pool::app_rate_limiter`'s doc comment).
        let threshold = if pubsub {
            self.app_limiter_thresholds.pubsub
        } else {
            self.app_limiter_thresholds.gossip
        };
        if self.app_rate_limited(&group, &routing_addr, threshold) {
            debug!(
                sender = %msg.sender,
                group_len = group.len(),
                "TxTagHandler: dropped by application rate limiter",
            );
            return OutgoingMessage {
                action: ForwardingPolicy::Ignore,
                tag: Tag::Transaction,
                payload: Vec::new(),
                topics: None,
            };
        }

        // `checkAlreadyCommitted`-equivalent pre-check (issue #1249),
        // mirroring go's `backlogWorker` calling `checkAlreadyCommitted(wi)`
        // -- which calls `txPool.Test(tx.unverifiedTxGroup)` -- immediately
        // after pulling an item off the backlog queue, *before* handing the
        // group to `streamVerifierChan` (`data/txHandler.go:341`, `:905`).
        // `TransactionPool::test()` runs the same well-formedness /
        // duplicate / eviction-fee checks `remember()`'s evaluator step
        // does, against the pool's live pending-block-evaluator state, but
        // without storing anything and without any cryptographic signature
        // verification. The `seen`/canonical-form dedup caches above only
        // catch a group this node has personally, successfully remembered
        // before via this exact gossip path -- they miss a group that's
        // already committed to the ledger, conflicts with a currently
        // pending group, or would be rejected on fee/eviction-priority
        // grounds under pool congestion. Without this check, such a group
        // falls through to full batch signature verification below only to
        // be rejected by `pool.remember()` afterward anyway -- exactly the
        // wasted crypto work `pool.Test()` exists to short-circuit.
        //
        // A rejection here mirrors go's `continue` right after
        // `checkAlreadyCommitted` returns `true`: the group never reaches
        // batch verification or `pool.remember()`, and the canonical-cache
        // entry it was tentatively admitted under above is rolled back
        // (mirroring the other early-drop paths in this handler) since the
        // group never earns a legitimate `seen`/canonical slot.
        if let Err(e) = self.ingest.pool.test(&group) {
            // `transactionMessageTxPoolCheckCounter.Add(ClassifyTxPoolError(err), 1)`
            // (issue #1251). Not for a pool paused for a live catchup (issue
            // #1683): that is no verdict on the group.
            if !e.is_catching_up() {
                self.check_counter.record(classify_pool_error(&e));
            }
            debug!(
                sender = %msg.sender,
                group_len = group.len(),
                error = %e,
                "TxTagHandler: dropped by pool pre-check (already committed/duplicate/rejected)",
            );
            if let (Some(digest), Some(cache)) = (canonical_digest, &self.canonical_cache) {
                cache.remove(&digest);
            }
            return OutgoingMessage {
                action: ForwardingPolicy::Ignore,
                tag: Tag::Transaction,
                payload: Vec::new(),
                topics: None,
            };
        }

        // Batch signature verification (issue #1043), mirroring go's
        // `TxHandler` routing every incoming gossip group through
        // `StreamToBatch` before it reaches the pool. Only engages when a
        // verifier has been attached (see module doc); a rejection here
        // drops the group without ever calling `pool.remember()` and
        // without penalizing the app rate limiter -- a bad signature is a
        // distinct failure kind from a `remember`/eval-error.
        // The group was verified against the latest committed block, as go's
        // `Remember` requires: the pool then reports a failure of its own
        // verification under the pending block header as `ErrTxPoolVerifyError`
        // (issue #2624).
        let mut pre_verified = false;
        if let Some(verifier) = &self.batch_verifier {
            if let Some(request) = build_verify_request(&self.ingest.pool, &group) {
                if let Err(e) = verifier.verify(request).await {
                    // Mirrors go's `postProcessCheckedTxn`: `if
                    // wi.verificationErr != nil { ... disconnect from
                    // peer ... }` (`data/txHandler.go:407-417`) — a batch
                    // signature-verification failure is treated as peer
                    // misbehavior, not a benign per-message rejection
                    // (issue #1491). Distinct from a `pool.remember()`
                    // failure below (bad fee, stale, etc.), which stays
                    // `Ignore` in both go and here.
                    warn!(
                        sender = %msg.sender,
                        error = %e,
                        "TxTagHandler: batch signature verification rejected inbound TX group, disconnecting peer",
                    );
                    return OutgoingMessage {
                        action: ForwardingPolicy::Disconnect,
                        tag: Tag::Transaction,
                        payload: Vec::new(),
                        topics: None,
                    };
                }
                pre_verified = true;
            }
            // `None` means the ledger has no committed tip yet -- fall
            // through to `pool.remember()` below, which surfaces the
            // correct error for that case itself.
        }

        let mut action = ForwardingPolicy::Ignore;
        let checked = CheckedGroup {
            group,
            txids,
            data: msg.data,
            sender: msg.sender.clone(),
            routing_addr,
            outgoing: msg.outgoing,
            canonical_rollback: canonical_digest.zip(self.canonical_cache.clone()),
            pre_verified,
            pubsub,
        };

        // Hand the group off for pool submission -- either onto the
        // bounded backlog queue (issue #1096, if attached) or, as
        // before #1096, straight to `pool.remember()` inline.
        if let Some(backlog_tx) = &self.backlog_tx {
            let (done, outcome) = oneshot::channel();
            let item = BacklogItem {
                group: checked,
                peer_guard: unit.as_mut().and_then(|unit| unit.guard.take()),
                bytes: backlog_size,
                done: pubsub.then_some(done),
            };
            // go's `enqueueBacklog`: charge the estimate first, and drop a
            // group that would take the backlog over `backlogMaxBytes`.
            let total = self
                .backlog_bytes
                .fetch_add(backlog_size, Ordering::Relaxed)
                .saturating_add(backlog_size);
            let over_bytes = self.backlog_max_bytes != 0 && total > self.backlog_max_bytes;
            // Non-blocking `try_send` mirrors go's `select { case
            // backlogQueue <- wi: ... default: ... }`: a full queue
            // drops the message rather than blocking this handler (and
            // therefore this peer's whole dispatch loop).
            let sent = if over_bytes {
                Err(item)
            } else {
                backlog_tx.try_send(item).map_err(|e| e.into_inner())
            };
            if let Err(item) = sent {
                self.backlog_bytes
                    .fetch_sub(backlog_size, Ordering::Relaxed);
                self.backlog_dropped.fetch_add(1, Ordering::Relaxed);
                // Roll back the canonical-cache entry this group was
                // just admitted under so it isn't permanently poisoned
                // as "seen" -- mirrors go's `deleteFromCaches`. The
                // txid-based `seen` cache needs no rollback here: it
                // only records on a successful `remember()`, which
                // never happened for a group dropped before reaching
                // the pool. See the module doc for the full rationale.
                if let (Some(digest), Some(cache)) = (canonical_digest, &self.canonical_cache) {
                    cache.remove(&digest);
                }
                // Its unit goes back to the limiter (go `processIncomingTxn`'s
                // `defer`).
                if let Some(unit) = &mut unit {
                    unit.guard = item.peer_guard;
                }
                debug!(
                    sender = %msg.sender,
                    "TxTagHandler: dropped, backlog queue full",
                );
            } else if pubsub {
                // The worker is gone only when the node stops.
                action = outcome.await.unwrap_or(ForwardingPolicy::Ignore);
            }
        } else {
            let outcome = ingest_group(&self.ingest, checked).await;
            if pubsub {
                action = outcome;
            }
        }

        OutgoingMessage {
            action,
            tag: Tag::Transaction,
            payload: Vec::new(),
            topics: None,
        }
    }
}

/// One-line description of a gossiped group for debug logs: per member the
/// type, sender / declared authorizer / rekey target (last 6 chars of the
/// base32 addresses), amount and fee. Only used for diagnostics.
fn summarize_group(group: &[SignedTransaction]) -> String {
    fn short(a: &algo_types::Address) -> String {
        let s = a.to_string();
        s[s.len().saturating_sub(6)..].to_string()
    }
    let parts: Vec<String> = group
        .iter()
        .map(|stx| {
            let t = &stx.txn;
            format!(
                "{}(snd={} auth={} rekey={} amt={} fee={})",
                t.txn_type.as_str(),
                short(&t.sender),
                stx.auth_addr.as_ref().map_or("-".to_string(), short),
                t.rekey_to.as_ref().map_or("-".to_string(), short),
                t.amount,
                t.fee,
            )
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

/// The length of the backlog queue above which the application rate limiter is
/// consulted, by the way a message arrived.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppLimiterThresholds {
    /// For messages from gossip connections (go `appLimiterBacklogThreshold`).
    pub gossip: usize,
    /// For messages received over pubsub (go `appLimiterP2PBacklogThreshold`).
    /// They hold a backlog entry only while pubsub validates them, so they fill
    /// a smaller part of the backlog than WebSocket messages do.
    pub pubsub: usize,
}

impl AppLimiterThresholds {
    /// The thresholds go's `MakeTxHandler` derives from `TxBacklogSize` and
    /// `TxBacklogAppRateLimitingCongestionPct`: that part of the backlog, and for
    /// pubsub at most one percent of it (`p2pAppLimiterBacklogFraction`).
    #[must_use]
    pub fn new(tx_backlog_size: usize, congestion_pct: i64) -> Self {
        let gossip = (tx_backlog_size as f64 * congestion_pct as f64 / 100.0) as usize;
        Self {
            gossip,
            pubsub: gossip.min(tx_backlog_size / 100),
        }
    }
}

/// A node with a WebSocket and a P2P network (go `data.HybridRelayer`, and the
/// `Relay` of its `HybridP2PNetwork`).
#[async_trait]
pub trait HybridRelayer: Send + Sync {
    /// Relay a transaction message to the peers of both networks except the one
    /// at address `except`.
    async fn relay(&self, data: Vec<u8>, except: &str);

    /// Relay a transaction message to the WebSocket peers only (go
    /// `BridgeP2PToWS`).
    async fn bridge_p2p_to_ws(&self, data: Vec<u8>, except: &str);

    /// Whether `sender` is a P2P peer whose peer ID is in neither the configured
    /// phonebook nor the DNS bootstrap records.
    fn is_unlisted_p2p_peer(&self, sender: &str) -> bool;
}

/// Where the groups that the pool accepted are relayed to.
pub enum TxRelay {
    /// The peers of the node's only network.
    Net(Arc<dyn GossipNode>),
    /// The peers of a hybrid node. `limiter` is set when the node relays
    /// messages: it limits the groups with application calls that are relayed
    /// from P2P peers outside the relay list. A node that does not relay has no
    /// WebSocket peers to relay to, and must keep forwarding over P2P.
    Hybrid {
        net: Arc<dyn HybridRelayer>,
        limiter: Option<P2pBridgeLimiter>,
        counters: Arc<P2pRelayCounters>,
    },
}

/// The P2P groups that the relay limits counted (go
/// `transactionMessagesP2PWithinRelayLimits` and its two neighbours).
#[derive(Debug, Default)]
pub struct P2pRelayCounters {
    within_limits: AtomicU64,
    app_address_limited: AtomicU64,
    sender_limited: AtomicU64,
}

impl P2pRelayCounters {
    /// Groups within the limits, over the application limit, and over the sender
    /// limit.
    #[must_use]
    pub fn counts(&self) -> (u64, u64, u64) {
        (
            self.within_limits.load(Ordering::Relaxed),
            self.app_address_limited.load(Ordering::Relaxed),
            self.sender_limited.load(Ordering::Relaxed),
        )
    }

    /// The Prometheus text of the counters, under go's names.
    #[must_use]
    pub fn to_prometheus_text(&self) -> String {
        let (within, app_address, sender) = self.counts();
        [
            (
                "within_relay_limits",
                "counted by the relay limits and within them",
                within,
            ),
            (
                "not_bridged_app_address",
                "not relayed because of the per application and address limit",
                app_address,
            ),
            (
                "not_bridged_sender",
                "not relayed because of the per sender limit",
                sender,
            ),
        ]
        .iter()
        .map(|(name, help, count)| {
            let name = format!("algod_transaction_messages_p2p_{name}");
            format!(
                "# HELP {name} Number of p2p transaction messages {help}\n\
                 # TYPE {name} counter\n{name} {count}\n"
            )
        })
        .collect()
    }
}

impl TxRelay {
    /// Whether this node may relay `group`, which the pool accepted from
    /// `sender` (go `p2pRelayAllowed`). False only for a group with an
    /// application call from a P2P peer outside the relay list, when the limiter
    /// has already counted its limit of groups calling one of the group's
    /// applications from the peer's routing address, or of groups from one of the
    /// group's senders.
    fn p2p_relay_allowed(
        &self,
        group: &[SignedTransaction],
        sender: &str,
        routing_addr: &[u8],
    ) -> bool {
        let TxRelay::Hybrid {
            net,
            limiter: Some(limiter),
            counters,
        } = self
        else {
            return true;
        };
        if !net.is_unlisted_p2p_peer(sender) {
            return true;
        }
        let (counter, allowed) = match limiter.check(group, routing_addr) {
            P2pBridgeResult::NotCounted => return true,
            P2pBridgeResult::Allowed => (&counters.within_limits, true),
            P2pBridgeResult::AppAddressLimited => (&counters.app_address_limited, false),
            P2pBridgeResult::SenderLimited => (&counters.sender_limited, false),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        allowed
    }
}

/// What [`ingest_group`] needs of the handler.
#[derive(Clone)]
struct Ingest {
    pool: Arc<TransactionPool>,
    seen: Arc<SeenTxCache>,
    app_limiter: Option<Arc<AppRateLimiter>>,
    remember_counter: Arc<TxPoolRememberCounter>,
    relay: Arc<OnceLock<TxRelay>>,
}

/// A decoded group that passed the checks of [`TxTagHandler::process`], and what
/// is needed of the message that carried it.
struct CheckedGroup {
    group: Vec<SignedTransaction>,
    txids: Vec<Digest>,
    /// The canonical encoding of the group.
    data: Vec<u8>,
    sender: String,
    /// The sender's routing address (go `RoutingAddr`).
    routing_addr: Vec<u8>,
    /// See [`IncomingMessage::outgoing`].
    outgoing: bool,
    /// Canonical-form dedup entry this group was admitted under (if a cache
    /// is attached), rolled back if the pool turns out to be paused for a
    /// live catchup (issue #1683) so the peer's re-gossip is not dropped as a
    /// duplicate.
    canonical_rollback: Option<(Digest, Arc<SeenTxCache>)>,
    /// Verified against the latest committed block (see
    /// [`TxTagHandler::process`]).
    pre_verified: bool,
    /// The message arrived over pubsub, which forwards it to P2P peers itself
    /// once it is accepted.
    pubsub: bool,
}

#[cfg(test)]
impl CheckedGroup {
    /// A group that came from an incoming gossip connection.
    fn for_test(group: Vec<SignedTransaction>, sender: &str) -> Self {
        Self {
            txids: group.iter().map(|tx| compute_txn_id(&tx.txn)).collect(),
            data: canonical_group_bytes(&group),
            sender: sender.to_string(),
            routing_addr: origin_bytes(sender),
            outgoing: false,
            canonical_rollback: None,
            pre_verified: false,
            pubsub: false,
            group,
        }
    }
}

/// Submit a group to the pool on the blocking executor and apply go's
/// `postProcessCheckedTxn` after it: on success record its transaction IDs in
/// `seen` and relay it, on failure penalize its applications in `app_limiter`
/// (if attached). Shared by the inline (no backlog queue) path of
/// [`TxTagHandler::process`] and [`backlog_worker`]'s consumer loop. The result
/// is what pubsub does with the message.
///
/// `TransactionPool::remember` is a synchronous mutex/condvar flow that
/// can wait up to ~`timeout_on_new_block` (default 1 s) when the
/// evaluator lags, so running it inline on a Tokio worker would stall
/// progress -- we offload to `spawn_blocking` so the caller's async task
/// can proceed immediately once this completes.
///
/// On `Ok(())` the txids are recorded in the seen cache so subsequent
/// duplicates short-circuit. On failure, the txids are NOT recorded — a
/// bad-signed or otherwise rejected variant must not suppress a valid
/// retransmission of the same Transaction body (txids are body-derived).
/// Errors are logged and dropped; unsolicited inbound txns must never
/// panic or propagate back to the dispatcher.
async fn ingest_group(ingest: &Ingest, checked: CheckedGroup) -> ForwardingPolicy {
    let CheckedGroup {
        group,
        txids,
        data,
        sender,
        routing_addr,
        outgoing,
        canonical_rollback,
        pre_verified,
        pubsub,
    } = checked;
    let group = Arc::new(group);
    let pool_for_task = ingest.pool.clone();
    let group_for_task = group.clone();
    let result = tokio::task::spawn_blocking(move || {
        let group = group_for_task.as_ref().clone();
        if pre_verified {
            pool_for_task.remember_verified(group)
        } else {
            pool_for_task.remember(group)
        }
    })
    .await;
    match result {
        Ok(Ok(())) => {
            for id in &txids {
                ingest.seen.insert(*id);
            }
            debug!(
                sender = %sender,
                ingested = txids.len(),
                "TxTagHandler: group accepted",
            );
            let Some(relay) = ingest.relay.get() else {
                return ForwardingPolicy::Accept;
            };
            // The relay limits are decided here for both pubsub and
            // gossip-stream messages, so that a relay policy has one call site
            // whichever way the group arrived.
            if !relay.p2p_relay_allowed(&group, &sender, &routing_addr) {
                // The group stays in the pool. `Ignore` also keeps pubsub from
                // forwarding it: a relay in the relay list that received it from
                // this node would relay it to WebSocket peers without a limit.
                return ForwardingPolicy::Ignore;
            }
            match relay {
                TxRelay::Hybrid { net, .. } if pubsub => {
                    net.bridge_p2p_to_ws(data, &sender).await;
                }
                TxRelay::Hybrid { net, .. } => net.relay(data, &sender).await,
                TxRelay::Net(_) if pubsub => {}
                // Without the relay a peer two hops from the originator would
                // never learn of the transaction. The sender is excluded by
                // address only (go `wi.rawmsg.Sender`).
                TxRelay::Net(net) => {
                    let except: Arc<dyn Peer> = Arc::new(AddrPeer(sender.clone()));
                    if let Err(e) = net.relay(Tag::Transaction, data, false, Some(except)).await {
                        debug!(sender = %sender, error = %e, "TxTagHandler: relay failed");
                    }
                }
            }
            return ForwardingPolicy::Accept;
        }
        // Issue #1683: the pool is paused for a live catchpoint catchup. That
        // says nothing about the group or the peer: drop silently -- no
        // warning, no eval-error counter, and above all no app-rate-limiter
        // penalty (the peer did nothing wrong).
        Ok(Err(e)) if e.is_catching_up() => {
            // Roll back the canonical-form dedup entry like the other
            // early-drop paths, or the peer's re-gossip after the catchup
            // would be dropped as a duplicate of a group never ingested.
            if let Some((digest, cache)) = &canonical_rollback {
                cache.remove(digest);
            }
            debug!(
                sender = %sender,
                "TxTagHandler: dropped inbound TX group while the node is catching up",
            );
        }
        Ok(Err(e)) => {
            // go logs every `Remember` failure at Debugf (`data/txHandler.go`
            // `postProcessCheckedTxn`: "could not remember tx") and counts it
            // by class (below): rejections of gossiped groups are routine
            // (duplicates from many peers, expired, full pool) and at relay
            // rates a WARN here produced ~80k lines in a 2.5 h mainnet soak
            // (issue #1919).
            if tracing::enabled!(tracing::Level::DEBUG) {
                debug!(
                    sender = %sender,
                    error = %e,
                    group = summarize_group(&group),
                    "TxTagHandler: pool rejected inbound TX group",
                );
            }
            // Issue #1134: mirrors go's `postProcessCheckedTxn` calling
            // `transactionMessageTxPoolRememberCounter.Add(ClassifyTxPoolError(err), 1)`
            // on a `Remember` failure.
            ingest.remember_counter.record(classify_pool_error(&e));
            // go's `postProcessCheckedTxn` does not penalize the applications of
            // a group from an outgoing connection, a dead or early
            // transaction (`TxnDeadError`: this node may be out of sync), a
            // group that verified under the latest block but not under the one
            // being assembled (`ErrTxPoolVerifyError`: the sender may not have
            // reached the new protocol yet), nor one an evaluator refused after
            // a recovered panic (`ErrEvaluatorCorruptedState`).
            let penalize = !outgoing
                && !e.is_verify_for_pending_block()
                && !e.is_evaluator_corrupted_state()
                && !matches!(
                    classify_pool_error(&e),
                    PoolErrorTag::TxnDead | PoolErrorTag::TxnEarly
                );
            if let (true, Some(limiter)) = (penalize, &ingest.app_limiter) {
                limiter.penalize_eval_error(&group, &routing_addr);
            }
        }
        Err(join_err) => {
            warn!(
                sender = %sender,
                error = %join_err,
                "TxTagHandler: pool ingest task join failed",
            );
        }
    }
    ForwardingPolicy::Ignore
}

/// Background consumer for [`TxTagHandler::with_backlog_queue`] (issue
/// #1096): pulls admitted groups off the bounded channel one at a time
/// and runs them through [`ingest_group`], exactly mirroring go's
/// `TxHandler.backlogWorker` draining `backlogQueue`.
///
/// If a [`TxBacklogPeerLimiter`] (issue #1195) is attached, each item's
/// capacity unit is released back — and its service event recorded — the
/// moment it is dequeued here, mirroring go's `backlogWorker` calling
/// `wi.capguard.Release()` then `wi.capguard.Served()` immediately after
/// pulling a work item off `backlogQueue`, *before* `checkAlreadyCommitted`
/// or any further processing (`data/txHandler.go:331-365`).
async fn backlog_worker(
    mut rx: mpsc::Receiver<BacklogItem>,
    ingest: Ingest,
    peer_limiter: Option<Arc<TxBacklogPeerLimiter>>,
    backlog_bytes: Arc<AtomicI64>,
) {
    while let Some(item) = rx.recv().await {
        backlog_bytes.fetch_sub(item.bytes, Ordering::Relaxed);
        if let (Some(limiter), Some(guard)) = (&peer_limiter, item.peer_guard) {
            limiter.release_and_serve(guard);
        }
        let outcome = ingest_group(&ingest, item.group).await;
        if let Some(done) = item.done {
            let _ = done.send(outcome);
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    /// Build a minimal valid-shape signed transaction for decode tests.
    ///
    /// These txns do not have real signatures or fees — they are used
    /// only to exercise the msgpack decoder path, not the pool. We
    /// start from [`Default`] and tweak just the `fee` field so the
    /// round-trip test can distinguish decoded txns.
    fn make_signed_txn(fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.fee = fee;
        // `type` and `snd` are both `codec:"...,required"` in go
        // (`data/transactions/transaction.go`) — always encoded, never
        // omitted — and the canonical encoder
        // ([`canonical_encode_signed_transaction`], now used by
        // `encode_group` below instead of `rmp_serde::to_vec_named` per
        // issue #1491) correctly omits an *empty* string / zero address
        // via its omitempty rules, so both must be set to a real
        // (non-default) value for these fixtures to round-trip through
        // `decode_tx_message`.
        stx.txn.txn_type = algo_types::TxnType::Pay;
        stx.txn.sender = algo_types::Address([0xABu8; 32]);
        stx
    }

    /// Builds a TX-tag wire payload the same way
    /// [`crate::local_tx_broadcast::encode_tx_group`] does — canonical
    /// per-txn encoding, not `rmp_serde::to_vec_named` (issue #1491's
    /// non-canonical-form gate disconnects a group whose raw bytes don't
    /// match their own canonical re-encoding, so test input must already
    /// be canonical unless a test is deliberately exercising that gate).
    fn encode_group(group: &[SignedTransaction]) -> Vec<u8> {
        let mut out = Vec::new();
        for tx in group {
            let bytes = canonical_encode_signed_transaction(tx);
            out.extend_from_slice(&bytes);
        }
        out
    }

    #[test]
    fn decode_single_txn() {
        let tx = make_signed_txn(1000);
        let encoded = encode_group(std::slice::from_ref(&tx));
        let group = decode_tx_message(&encoded).expect("single-txn decode");
        assert_eq!(group.len(), 1);
        assert_eq!(group[0].txn.fee, 1000);
    }

    /// go `TestTxHandlerDecodeMsgNoStaleFields`: go's `decodeMsg` decodes into a
    /// pooled scratch buffer, so a previous message's fields must not leak
    /// into the next. A decode here allocates fresh values, so a full
    /// "dirty" group (note and auth address set) followed by a "clean"
    /// single transaction without either decodes to exactly the clean one.
    #[test]
    fn decode_does_not_leak_fields_between_messages() {
        let dirty: Vec<SignedTransaction> = (0..16)
            .map(|i| {
                let mut t = make_signed_txn(100 + i);
                t.txn.note = serde_bytes::ByteBuf::from(vec![i as u8; 8]);
                t.auth_addr = Some(algo_types::Address([7; 32]));
                t
            })
            .collect();
        let mut clean = make_signed_txn(5);
        clean.txn.note = serde_bytes::ByteBuf::new();
        clean.auth_addr = None;
        let dirty_bytes = encode_group(&dirty);
        let clean_bytes = encode_group(std::slice::from_ref(&clean));
        for i in 0..100 {
            assert_eq!(decode_tx_message(&dirty_bytes).expect("dirty").len(), 16);
            let group = decode_tx_message(&clean_bytes).expect("clean");
            assert_eq!(
                group,
                vec![clean.clone()],
                "iteration {i} decoded stale fields"
            );
        }
    }

    #[test]
    fn decode_group_of_three() {
        let group_in = vec![make_signed_txn(1), make_signed_txn(2), make_signed_txn(3)];
        let encoded = encode_group(&group_in);
        let group = decode_tx_message(&encoded).expect("group decode");
        assert_eq!(group.len(), 3);
        assert_eq!(group[0].txn.fee, 1);
        assert_eq!(group[1].txn.fee, 2);
        assert_eq!(group[2].txn.fee, 3);
    }

    #[test]
    fn decode_empty_payload_is_error() {
        let err = decode_tx_message(&[]).unwrap_err();
        assert!(matches!(err, TxTagError::EmptyGroup));
    }

    #[test]
    fn decode_oversized_group_is_error() {
        let big: Vec<SignedTransaction> = (0..MAX_TX_GROUP_SIZE + 2)
            .map(|i| make_signed_txn(i as u64 + 1))
            .collect();
        let encoded = encode_group(&big);
        let err = decode_tx_message(&encoded).unwrap_err();
        assert!(
            matches!(err, TxTagError::TrailingBytes),
            "expected TrailingBytes, got {err:?}",
        );
    }

    /// Round-3 review of #1727: go decodes gossip txns as `SignedTxn`,
    /// whose msgp decoder rejects unknown fields
    /// (`data/transactions/msgp_gen.go:5644-5647`); `decodeMsg` then flags
    /// the message invalid (`data/txHandler.go:674-679`) and
    /// `processIncomingTxn` disconnects the peer (`:772-776`). The
    /// in-block-only `hgi`/`hgh` must be a decode error here too.
    #[test]
    fn decode_in_block_only_field_is_error() {
        for (hgi, hgh) in [(true, false), (false, true)] {
            let mut stx = make_signed_txn(7);
            stx.has_genesis_id = hgi;
            stx.has_genesis_hash = hgh;
            // `encode_group` uses the client (`SignedTxn`) encoder, which
            // never emits the flags; a misbehaving peer sends the in-block
            // (STIB) shape.
            let mut encoded = encode_group(&[make_signed_txn(1)]);
            encoded.extend_from_slice(&algo_codec::canonical_encode_signed_txn_in_block(&stx));
            let first_len = encode_group(&[make_signed_txn(1)]).len();
            let err = decode_tx_message(&encoded).unwrap_err();
            assert!(
                matches!(err, TxTagError::Strict { offset, .. } if offset == first_len),
                "expected Strict at the 2nd element (byte {first_len}), got {err:?}",
            );
        }
    }

    /// Issue #1745: go's per-element msgp decode fails on the FIRST element
    /// with an unknown field, before it ever looks at what follows -- so a
    /// flagged txn followed by garbage (or by an over-long tail) is an
    /// in-block-only-field error, not a decode/trailing-bytes one.
    #[test]
    fn in_block_only_field_is_checked_per_element_while_decoding() {
        let mut stx = make_signed_txn(7);
        stx.has_genesis_hash = true;
        let flagged = algo_codec::canonical_encode_signed_txn_in_block(&stx);

        let mut garbage_tail = flagged.clone();
        garbage_tail.extend_from_slice(&[0xC1, 0xC1]);
        let err = decode_tx_message(&garbage_tail).unwrap_err();
        assert!(
            matches!(err, TxTagError::Strict { offset: 0, .. }),
            "flagged first element must win over a malformed tail, got {err:?}",
        );

        let mut overlong = flagged;
        for i in 0..MAX_TX_GROUP_SIZE + 1 {
            overlong.extend_from_slice(&encode_group(&[make_signed_txn(i as u64 + 20)]));
        }
        let err = decode_tx_message(&overlong).unwrap_err();
        assert!(
            matches!(err, TxTagError::Strict { offset: 0, .. }),
            "flagged first element must win over trailing bytes, got {err:?}",
        );
    }

    /// Append `key: value` to a canonical msgpack fixmap.
    fn with_extra_key(encoded: &[u8], key: &str, value: &[u8]) -> Vec<u8> {
        assert_eq!(encoded[0] & 0xF0, 0x80, "fixmap expected");
        let n = (encoded[0] & 0x0F) + 1;
        assert!(n < 16 && key.len() < 32);
        let mut out = vec![0x80 | n];
        out.extend_from_slice(&encoded[1..]);
        out.push(0xA0 | key.len() as u8);
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(value);
        out
    }

    /// Issue #2039: a 300-deep nested value under a block-only key (`dt`)
    /// must be a decode error (go: AllowableDepth 255 / `ErrNoField`).
    #[test]
    fn decode_deeply_nested_block_only_key_is_error() {
        let base = encode_group(&[make_signed_txn(1)]);
        let mut deep = vec![0x91u8; 300];
        deep.push(0xC0);
        let encoded = with_extra_key(&base, "dt", &deep);
        assert!(decode_tx_message(&encoded).is_err());
    }

    /// Issue #2039: block-only / unknown keys are `ErrNoField` in go's
    /// `SignedTxn` decoder.
    #[test]
    fn decode_unknown_and_block_only_keys_are_errors() {
        let base = encode_group(&[make_signed_txn(1)]);
        for key in ["dt", "ca", "zz"] {
            let encoded = with_extra_key(&base, key, &[0x01]);
            assert!(decode_tx_message(&encoded).is_err(), "key {key} accepted");
        }
        let mut g = base.clone();
        g.extend_from_slice(&with_extra_key(&base, "zz", &[0x01]));
        assert!(decode_tx_message(&g).is_err());
    }

    /// Issue #2039: `type` and `snd` are `codec:",required"` in go.
    #[test]
    fn decode_missing_required_fields_is_error() {
        let mut no_sender = make_signed_txn(1);
        no_sender.txn.sender = algo_types::Address([0u8; 32]);
        assert!(decode_tx_message(&encode_group(&[no_sender])).is_err());
        let mut no_type = make_signed_txn(1);
        no_type.txn.txn_type = algo_types::TxnType::default();
        assert!(decode_tx_message(&encode_group(&[no_type])).is_err());
    }

    /// Explicit `snd` key holding 32 zero bytes: go's `required` check is
    /// value-based (`Sender.MsgIsZero()`), so key presence does not help.
    #[test]
    fn decode_explicit_zero_sender_is_error() {
        let ok = encode_group(&[make_signed_txn(1)]);
        // Find "snd" + bin8(32) of 0xAB and zero it in place.
        let mut bad = ok.clone();
        let pat: Vec<u8> = [&[0xA3u8, b's', b'n', b'd', 0xC4, 0x20][..], &[0xABu8; 32]].concat();
        let at = ok
            .windows(pat.len())
            .position(|w| w == pat.as_slice())
            .expect("snd present");
        bad[at + 6..at + 38].fill(0);
        assert!(decode_tx_message(&ok).is_ok());
        let err = decode_tx_message(&bad).unwrap_err();
        assert!(
            matches!(err, TxTagError::Strict { offset: 0, .. }),
            "{err:?}"
        );
    }

    /// Issue #2039: strict mode must still accept every field go's
    /// `SignedTxn` accepts -- a fully featured app call (boxes, resources,
    /// schemas), multisig, logicsig and keyreg all decode and round-trip
    /// byte-for-byte.
    #[test]
    fn decode_fully_featured_valid_txns_under_strict_mode() {
        use algo_types::{Address, BoxRef, StateSchema, TxnType};
        use serde_bytes::ByteBuf;

        let mut app = make_signed_txn(2000);
        app.txn.txn_type = TxnType::Appl;
        app.txn.application_id = 77;
        app.txn.on_completion = 1;
        app.txn.approval_program = Some(ByteBuf::from(vec![8, 0x81, 1]));
        app.txn.clear_state_program = Some(ByteBuf::from(vec![8, 0x81, 1]));
        app.txn.app_arguments = Some(vec![Some(ByteBuf::from(vec![1, 2, 3]))]);
        app.txn.accounts = Some(vec![Address([3u8; 32])]);
        app.txn.foreign_apps = Some(vec![5, 6]);
        app.txn.foreign_assets = Some(vec![9]);
        app.txn.boxes = Some(vec![BoxRef {
            index: 0,
            name: Some(ByteBuf::from(b"box1".to_vec())),
        }]);
        app.txn.global_state_schema = Some(StateSchema {
            num_uint: 1,
            num_byte_slice: 2,
        });
        app.txn.local_state_schema = Some(StateSchema {
            num_uint: 3,
            num_byte_slice: 4,
        });
        app.txn.extra_program_pages = 1;
        app.auth_addr = Some(Address([4u8; 32]));
        app.sig = [7u8; 64];

        let mut msig = make_signed_txn(3000);
        msig.msig = Some(algo_types::MultisigSig {
            version: 1,
            threshold: 1,
            subsigs: vec![algo_types::MultisigSubsig {
                public_key: [5u8; 32],
                signature: [6u8; 64],
            }],
        });

        let mut lsig = make_signed_txn(4000);
        lsig.lsig = Some(algo_types::LogicSig {
            logic: ByteBuf::from(vec![8, 0x81, 1]),
            args: Some(vec![Some(ByteBuf::from(vec![9, 9]))]),
            ..Default::default()
        });

        let mut keyreg = make_signed_txn(5000);
        keyreg.txn.txn_type = TxnType::Keyreg;
        keyreg.txn.vote_pk = Some([1u8; 32]);
        keyreg.txn.selection_pk = Some([2u8; 32]);
        keyreg.txn.state_proof_pk = Some([3u8; 64]);
        keyreg.txn.vote_first = 1;
        keyreg.txn.vote_last = 100;
        keyreg.txn.vote_key_dilution = 10;

        let group_in = vec![app, msig, lsig, keyreg];
        let encoded = encode_group(&group_in);
        let group = decode_tx_message(&encoded).expect("strict decode of valid txns");
        assert_eq!(group.len(), 4);
        assert_eq!(encode_group(&group), encoded, "round-trip must be lossless");
    }

    #[test]
    fn decode_malformed_msgpack_is_error() {
        // 0xC1 is "never used" in msgpack and decodes to an error.
        let err = decode_tx_message(&[0xC1, 0xC1, 0xC1]).unwrap_err();
        assert!(
            matches!(err, TxTagError::Strict { .. }),
            "expected Strict, got {err:?}",
        );
    }

    #[test]
    fn decode_truncated_tail_is_error() {
        // A valid txn followed by a truncated msgpack object must be
        // rejected, not silently accepted with the partial tail
        // dropped. Regression for a prior bug where the EOF-check keyed
        // off the reader position *after* an UnexpectedEof, which could
        // land at `data.len()` when the partial object consumed the
        // remaining bytes; the error must point at the 2nd element.
        let good = encode_group(&[make_signed_txn(42)]);
        let mut truncated = good.clone();
        // Append a msgpack "map of 3 entries" header (0x83) with no
        // entries — an unexpected-EOF candidate.
        truncated.push(0x83);

        let err = decode_tx_message(&truncated).unwrap_err();
        assert!(
            matches!(err, TxTagError::Strict { offset, .. } if offset == good.len()),
            "expected Strict error at the truncated 2nd element, got {err:?}",
        );
    }

    /// Issue #2039 (A): in strict mode a deep value under a block-only key
    /// is rejected as an unknown field *before* its value is read, so the
    /// 255 cap is not reachable through the strict path (the only
    /// `skip_value` calls are for unknown keys, which strict mode turns
    /// into errors first). Pin that exact kind here ...
    #[test]
    fn deep_value_under_block_only_key_is_rejected_as_unknown_field() {
        let base = encode_group(&[make_signed_txn(1)]);
        let mut deep = vec![0x91u8; 300];
        deep.push(0xC0);
        let err = decode_tx_message(&with_extra_key(&base, "dt", &deep)).unwrap_err();
        match err {
            TxTagError::Strict {
                offset: 0,
                cause: algo_error::AlgoError::Codec { source, .. },
            } => assert!(
                source.is::<algo_types::UnknownFieldError>(),
                "expected UnknownFieldError, got {source}"
            ),
            other => panic!("unexpected error {other:?}"),
        }
    }

    /// Outside the strict guard (a block read) the same unknown key is still
    /// `ErrNoField`, as in go (issue #2394): the reader errors on the key
    /// before it looks at the value, so no skip (and no depth cap) is involved.
    #[test]
    fn signed_txn_reader_rejects_unknown_key_without_the_guard() {
        let base = encode_group(&[make_signed_txn(1)]);
        let mut deep = vec![0x91u8; 300];
        deep.push(0xC0);
        for value in [&deep[..], &[0x01u8][..]] {
            let bytes = with_extra_key(&base, "zz", value);
            let mut rd = &bytes[..];
            let err = SignedTransaction::decode_from_reader(&mut rd).unwrap_err();
            let msg = format!("{err:?}");
            assert!(msg.contains("no matching struct field found"), "got: {msg}");
        }
    }

    /// (C) the logged error names the offending key and element offset.
    #[test]
    fn strict_error_display_names_key_and_offset() {
        let base = encode_group(&[make_signed_txn(1)]);
        let mut g = base.clone();
        g.extend_from_slice(&with_extra_key(&base, "zz", &[0x01]));
        let msg = decode_tx_message(&g).unwrap_err().to_string();
        assert!(msg.contains(&format!("byte {}", base.len())), "{msg}");
        assert!(msg.contains("zz"), "{msg}");

        // Walking the full chain (as an error reporter would) must print
        // the key exactly once: the cause is in Display, not a `#[source]`.
        let err = decode_tx_message(&g).unwrap_err();
        let mut full = err.to_string();
        let mut cur = std::error::Error::source(&err);
        while let Some(s) = cur {
            full.push_str(": ");
            full.push_str(&s.to_string());
            cur = s.source();
        }
        assert_eq!(full.matches("zz").count(), 1, "{full}");
    }

    /// (B) non-canonical encodings go's msgp accepts must decode here too.
    #[test]
    fn decode_accepts_go_accepted_non_canonical_encodings() {
        let tx = make_signed_txn(1000);
        // serde's to_vec_named output (field order, not sorted keys).
        let named = rmp_serde::to_vec_named(&tx).expect("encode");
        let g = decode_tx_message(&named).expect("to_vec_named output");
        assert_eq!(g[0].txn.fee, 1000);

        // Hand-built: non-minimal integer widths (u64 marker for a small
        // value). No str-as-bin leniency: the shared readers stay bin-only.
        let mut b = vec![0x81, 0xA3, b't', b'x', b'n', 0x83];
        b.extend_from_slice(&[0xA4, b't', b'y', b'p', b'e', 0xA3, b'p', b'a', b'y']);
        b.extend_from_slice(&[0xA3, b's', b'n', b'd', 0xC4, 0x20]); // bin8 len 32
        b.extend_from_slice(&[0xABu8; 32]);
        b.extend_from_slice(&[0xA3, b'f', b'e', b'e', 0xCF, 0, 0, 0, 0, 0, 0, 0x03, 0xE8]);
        let g = decode_tx_message(&b).expect("wide ints");
        assert_eq!(g[0].txn.fee, 1000);
        assert_eq!(g[0].txn.sender.0, [0xABu8; 32]);
        assert_eq!(g[0].txn.txn_type, algo_types::TxnType::Pay);
    }

    #[test]
    fn decode_exactly_max_group_size() {
        let group_in: Vec<SignedTransaction> = (0..MAX_TX_GROUP_SIZE)
            .map(|i| make_signed_txn(i as u64 + 1))
            .collect();
        let encoded = encode_group(&group_in);
        let group = decode_tx_message(&encoded).expect("max-size group decode");
        assert_eq!(group.len(), MAX_TX_GROUP_SIZE);
    }

    // -----------------------------------------------------------------
    // origin_bytes (issue #821)
    // -----------------------------------------------------------------

    #[test]
    fn origin_bytes_strips_port_from_ipv4_socket_addr() {
        assert_eq!(origin_bytes("1.2.3.4:4160"), vec![1u8, 2, 3, 4]);
        // Same IP, different port -> same origin bytes (go's RoutingAddr
        // deliberately ignores the ephemeral port so reconnects bucket
        // together).
        assert_eq!(origin_bytes("1.2.3.4:9999"), vec![1u8, 2, 3, 4]);
    }

    #[test]
    fn origin_bytes_falls_back_to_raw_string_for_unparseable_sender() {
        // A P2P peer-id-shaped sender (not a `host:port` socket address)
        // still yields a deterministic, non-empty byte string.
        let a = origin_bytes("12D3KooWAbCdEf");
        let b = origin_bytes("12D3KooWAbCdEf");
        let c = origin_bytes("12D3KooWDifferent");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(!a.is_empty());
    }

    // -----------------------------------------------------------------
    // TxPoolRememberCounter (issue #1134)
    // -----------------------------------------------------------------

    #[test]
    fn remember_counter_starts_at_zero_for_every_tag() {
        let c = TxPoolRememberCounter::new();
        for tag in algo_pool::PoolErrorTag::ALL {
            assert_eq!(c.count(*tag), 0);
        }
    }

    #[test]
    fn remember_counter_record_increments_only_matching_tag() {
        let c = TxPoolRememberCounter::new();
        c.record(algo_pool::PoolErrorTag::Overspend);
        c.record(algo_pool::PoolErrorTag::Overspend);
        c.record(algo_pool::PoolErrorTag::Cap);

        assert_eq!(c.count(algo_pool::PoolErrorTag::Overspend), 2);
        assert_eq!(c.count(algo_pool::PoolErrorTag::Cap), 1);
        assert_eq!(c.count(algo_pool::PoolErrorTag::Fee), 0);
    }

    #[test]
    fn remember_counter_prometheus_text_uses_tag_in_series_name() {
        let c = TxPoolRememberCounter::new();
        c.record(algo_pool::PoolErrorTag::TealReject);
        let text = c.to_prometheus_text();

        assert!(text.contains("algod_transaction_messages_txpool_remember_err_teal_reject 1\n"));
        assert!(text
            .contains("# TYPE algod_transaction_messages_txpool_remember_err_teal_reject counter"));
        assert!(!text.contains("tag=\""));
    }

    // -----------------------------------------------------------------
    // TxPoolCheckCounter (issue #1251)
    // -----------------------------------------------------------------

    #[test]
    fn check_counter_starts_at_zero_for_every_tag() {
        let c = TxPoolCheckCounter::new();
        for tag in algo_pool::PoolErrorTag::ALL {
            assert_eq!(c.count(*tag), 0);
        }
    }

    #[test]
    fn check_counter_record_increments_only_matching_tag() {
        let c = TxPoolCheckCounter::new();
        c.record(algo_pool::PoolErrorTag::Overspend);
        c.record(algo_pool::PoolErrorTag::Overspend);
        c.record(algo_pool::PoolErrorTag::Cap);

        assert_eq!(c.count(algo_pool::PoolErrorTag::Overspend), 2);
        assert_eq!(c.count(algo_pool::PoolErrorTag::Cap), 1);
        assert_eq!(c.count(algo_pool::PoolErrorTag::Fee), 0);
    }

    #[test]
    fn check_counter_prometheus_text_uses_tag_in_series_name() {
        let c = TxPoolCheckCounter::new();
        c.record(algo_pool::PoolErrorTag::TealReject);
        let text = c.to_prometheus_text();

        assert!(text.contains("algod_transaction_messages_txpool_check_err_teal_reject 1\n"));
        assert!(
            text.contains("# TYPE algod_transaction_messages_txpool_check_err_teal_reject counter")
        );
        assert!(!text.contains("tag=\""));
    }
}

// ---------------------------------------------------------------------------
// Tests: application rate limiter wiring (issue #821)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod app_rate_limiter_wiring_tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use algo_error::AlgoError;
    use algo_pool::traits::{BlockEvaluator, PoolLedger};
    use algo_pool::{AppRateLimiter, PoolConfig, TransactionPool};
    use algo_types::{Address, Block, BlockHeader, ConsensusParams, Round, TxnType};

    use super::*;
    use crate::tx_syncer::SeenTxCache;

    /// Minimal stub ledger, replicated from the pattern already used by
    /// `tests/tx_propagation_inproc.rs` — see that file's doc comment.
    /// `fail` lets a test force `remember` to fail so the eval-error
    /// penalty path can be exercised deterministically.
    struct StubLedger {
        round: Round,
        fail: std::sync::Arc<AtomicBool>,
        /// With `fail`: fail as go's batch verifier does (a verification verdict).
        verify_failure: std::sync::Arc<AtomicBool>,
    }

    impl PoolLedger for StubLedger {
        fn latest(&self) -> Round {
            self.round
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(StubEvaluator {
                round: self.round.next(),
                fail: self.fail.clone(),
                verify_failure: self.verify_failure.clone(),
            }))
        }
    }

    struct StubEvaluator {
        round: Round,
        fail: std::sync::Arc<AtomicBool>,
        verify_failure: std::sync::Arc<AtomicBool>,
    }

    impl BlockEvaluator for StubEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            if self.fail.load(Ordering::SeqCst) {
                let message = if self.verify_failure.load(Ordering::SeqCst) {
                    algo_error::BATCH_HAS_FAILED_SIGS
                } else {
                    "stub eval failure"
                };
                Err(AlgoError::Validation {
                    message: message.to_string(),
                })
            } else {
                Ok(())
            }
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Build a pool with a stub evaluator wired via `on_new_block`, plus
    /// the shared `fail` flag that controls whether `remember` succeeds.
    pub(super) fn make_pool() -> (Arc<TransactionPool>, std::sync::Arc<AtomicBool>) {
        let (pool, fail, _) = make_pool_with_verify_flag();
        (pool, fail)
    }

    /// [`make_pool`] plus the flag that makes the forced failure a
    /// verification verdict.
    fn make_pool_with_verify_flag() -> (
        Arc<TransactionPool>,
        std::sync::Arc<AtomicBool>,
        std::sync::Arc<AtomicBool>,
    ) {
        let fail = std::sync::Arc::new(AtomicBool::new(false));
        let verify_failure = std::sync::Arc::new(AtomicBool::new(false));
        let ledger: Arc<dyn PoolLedger> = Arc::new(StubLedger {
            round: Round(1),
            fail: fail.clone(),
            verify_failure: verify_failure.clone(),
        });
        let pool = Arc::new(TransactionPool::new(PoolConfig::default(), ledger));
        pool.on_new_block(&Block::default(), &HashSet::new());
        (pool, fail, verify_failure)
    }

    /// An application-call transaction touching `app_id`, otherwise
    /// well-formed enough to pass the pool's admission checks.
    pub(super) fn make_app_call_txn(app_id: u64, note: u8) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Appl;
        stx.txn.sender = Address([1u8; 32]);
        stx.txn.fee = 1_000_000;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1_000);
        stx.txn.application_id = app_id;
        stx.txn.note = serde_bytes::ByteBuf::from(vec![note]);
        stx
    }

    /// Builds a TX-tag wire payload the same way
    /// [`crate::local_tx_broadcast::encode_tx_group`] does — canonical
    /// per-txn encoding, not `rmp_serde::to_vec_named` (issue #1491's
    /// non-canonical-form gate disconnects a group whose raw bytes don't
    /// match their own canonical re-encoding, so test input must already
    /// be canonical unless a test is deliberately exercising that gate).
    fn encode_group(group: &[SignedTransaction]) -> Vec<u8> {
        let mut out = Vec::new();
        for tx in group {
            let bytes = canonical_encode_signed_transaction(tx);
            out.extend_from_slice(&bytes);
        }
        out
    }

    pub(super) fn incoming(group: &[SignedTransaction], sender: &str) -> IncomingMessage {
        let data = encode_group(group);
        IncomingMessage::new(Tag::Transaction, data, sender.to_string(), 0)
    }

    /// Below the congestion threshold, the limiter must never engage —
    /// mirrors go's `congestedARL := len(handler.backlogQueue) >
    /// handler.appLimiterBacklogThreshold` guard on
    /// `incomingTxGroupAppRateLimit`.
    #[tokio::test]
    async fn admits_when_pool_is_not_congested_even_if_limiter_would_drop() {
        let (pool, _fail) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        // A limiter with rate 0/window: the very first attempt would be
        // dropped once congested. Congestion threshold is high (100), so
        // with an empty pool this must NOT engage.
        let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
        let handler = TxTagHandler::new(pool.clone(), seen).with_app_rate_limiter(
            limiter,
            AppLimiterThresholds {
                gossip: 100,
                pubsub: 100,
            },
        );

        let tx = make_app_call_txn(7, 1);
        let msg = incoming(std::slice::from_ref(&tx), "1.2.3.4:4160");
        let out = handler.handle(msg).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);

        let txid = compute_txn_id(&tx.txn);
        assert!(
            pool.pending_tx_ids().contains(&txid),
            "group should be admitted to the pool while uncongested"
        );
    }

    /// Once the backlog is congested (length > threshold), a *second*
    /// attempt from the same app/origin pair, over the configured rate,
    /// must be dropped before it ever reaches the pool — mirrors go's
    /// `incomingTxGroupAppRateLimit`/`shouldDrop`. (A brand-new
    /// `(app, origin)` pair is always admitted unconditionally on its
    /// first sighting — see `AppRateLimiter::should_drop_keys` — so the
    /// rate check only bites from the second attempt onward.)
    #[tokio::test]
    async fn drops_over_rate_app_group_once_congested() {
        let (pool, _fail) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        // Rate 0/window, congestion threshold 0: any queued group counts
        // as "congested", and any repeat attempt is instantly over rate.
        let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
        let mut handler = TxTagHandler::new(pool.clone(), seen)
            .with_app_rate_limiter(limiter, AppLimiterThresholds::default());

        handler.backlog_len_in_test = 1;

        // First attempt for app 7 from this origin: a brand-new
        // (app, origin) pair is always admitted.
        let tx1 = make_app_call_txn(7, 1);
        let txid1 = compute_txn_id(&tx1.txn);
        let msg1 = incoming(&[tx1], "1.2.3.4:4160");
        let out1 = handler.handle(msg1).await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert!(
            pool.pending_tx_ids().contains(&txid1),
            "first attempt for a fresh (app, origin) pair must be admitted"
        );

        // Second attempt, same app + same origin: now over rate.
        let tx2 = make_app_call_txn(7, 2);
        let txid2 = compute_txn_id(&tx2.txn);
        let msg2 = incoming(&[tx2], "1.2.3.4:4160");
        let out2 = handler.handle(msg2).await;
        assert_eq!(out2.action, ForwardingPolicy::Ignore);
        assert!(
            !pool.pending_tx_ids().contains(&txid2),
            "over-rate app group must be dropped before reaching the pool"
        );
    }

    /// A `remember` failure must penalize the app so a *subsequent*
    /// attempt from the same app/origin gets rate limited faster than
    /// raw volume alone would trigger — mirrors go's
    /// `postProcessCheckedTxn`'s `appLimiter.penalizeEvalError` call.
    #[tokio::test]
    async fn penalizes_app_on_remember_failure() {
        let (pool, fail) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        // Rate 0/window: the penalty (`max(1, service_rate_per_window /
        // 4)` = `max(1, 0)` = 1) plus the next attempt's own `+1` already
        // exceeds the window's admitted rate of 0, so a *second* attempt
        // for the same (app, origin) pair — this time via the success
        // path — must be dropped. Congestion threshold 0 so the gate
        // always runs once anything is pending.
        let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
        let mut handler = TxTagHandler::new(pool.clone(), seen)
            .with_app_rate_limiter(limiter, AppLimiterThresholds::default());

        // First: force `remember` to fail and penalize app 9.
        fail.store(true, Ordering::SeqCst);
        let failing_tx = make_app_call_txn(9, 1);
        let msg = incoming(&[failing_tx], "5.6.7.8:4160");
        let out = handler.handle(msg).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert_eq!(pool.pending_count(), 0, "failed remember admits nothing");

        // Issue #1134: the failed `remember()` must also increment the
        // per-tag remember-error counter (go: `transactionMessageTxPoolRememberCounter`).
        // The stub evaluator's generic failure message matches no known
        // substring in `classify_pool_error`, so it falls into `EvalGeneric`.
        assert_eq!(
            handler
                .remember_counter()
                .count(algo_pool::PoolErrorTag::EvalGeneric),
            1,
            "remember counter should record one EvalGeneric rejection"
        );

        // Now let remember succeed again, with a congested backlog.
        fail.store(false, Ordering::SeqCst);
        handler.backlog_len_in_test = 1;

        // Same app id + same origin: the penalty already recorded should
        // now cause this admission attempt to be dropped even though it's
        // the "first" successful attempt from this origin.
        let tx = make_app_call_txn(9, 2);
        let txid = compute_txn_id(&tx.txn);
        let msg = incoming(&[tx], "5.6.7.8:4160");
        let out = handler.handle(msg).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(
            !pool.pending_tx_ids().contains(&txid),
            "app penalized for the earlier eval error should be rate limited on retry"
        );
    }

    /// Issue #2624, go v5.1.1 `postProcessCheckedTxn`: a group that verified
    /// under the latest block but not under the one being assembled
    /// (`ErrTxPoolVerifyError`, tag `verify`) does not penalize the app's rate
    /// limiter, since the sender may not have reached the new protocol yet; the
    /// same verification failure of a group nobody verified does.
    #[tokio::test]
    async fn verify_for_pending_block_failure_does_not_penalize_the_app() {
        for (pre_verified, admitted_after) in [(true, true), (false, false)] {
            let (pool, fail, verify_failure) = make_pool_with_verify_flag();
            let seen = Arc::new(SeenTxCache::new(1024));
            let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
            let mut handler = TxTagHandler::new(pool.clone(), seen.clone())
                .with_app_rate_limiter(limiter.clone(), AppLimiterThresholds::default());

            fail.store(true, Ordering::SeqCst);
            verify_failure.store(true, Ordering::SeqCst);
            let failing_tx = make_app_call_txn(9, 1);
            let mut group = CheckedGroup::for_test(vec![failing_tx], "5.6.7.8:4160");
            group.pre_verified = pre_verified;
            ingest_group(&handler.ingest, group).await;
            assert_eq!(
                handler
                    .remember_counter()
                    .count(algo_pool::PoolErrorTag::Verify),
                u64::from(pre_verified),
                "pre_verified {pre_verified}: `verify` tag"
            );

            fail.store(false, Ordering::SeqCst);
            handler.backlog_len_in_test = 1;
            let tx = make_app_call_txn(9, 2);
            let txid = compute_txn_id(&tx.txn);
            handler.handle(incoming(&[tx], "5.6.7.8:4160")).await;
            assert_eq!(
                pool.pending_tx_ids().contains(&txid),
                admitted_after,
                "pre_verified {pre_verified}: later admission of the same app"
            );
        }
    }

    /// Issue #1683: while the pool is paused for a live catchpoint catchup, an
    /// inbound group is dropped without penalising the peer or the app: no
    /// eval-error counter, no app-rate-limiter penalty -- so the same app
    /// from the same origin is admitted as soon as the pool resumes. Covers
    /// both the `pool.test()` pre-check (via `handle`) and `ingest_group`'s
    /// `remember` failure arm (called directly).
    #[tokio::test]
    async fn catching_up_pool_drops_without_penalising_peer_or_app() {
        let (pool, _fail) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        // Rate 0/window: any recorded penalty would block the retry below.
        let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
        let mut handler = TxTagHandler::new(pool.clone(), seen.clone())
            .with_app_rate_limiter(limiter.clone(), AppLimiterThresholds::default());

        pool.pause_evaluator();

        // Pre-check path.
        let out = handler
            .handle(incoming(&[make_app_call_txn(9, 1)], "5.6.7.8:4160"))
            .await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);

        // `remember` failure arm, reached directly.
        let tx = make_app_call_txn(9, 2);
        let counter = handler.remember_counter();
        let group = CheckedGroup::for_test(vec![tx], "5.6.7.8:4160");
        ingest_group(&handler.ingest, group).await;
        for tag in algo_pool::PoolErrorTag::ALL {
            assert_eq!(counter.count(*tag), 0, "no rejection counted for {tag}");
            assert_eq!(
                handler.check_counter().count(*tag),
                0,
                "the pre-check records nothing for a paused pool ({tag})"
            );
        }
        assert_eq!(pool.pending_count(), 0);

        // Resumed, with a congested backlog: the same app/origin is admitted
        // (a recorded penalty would have dropped it).
        pool.resume_evaluator(true);
        handler.backlog_len_in_test = 1;
        let tx = make_app_call_txn(9, 3);
        let txid = compute_txn_id(&tx.txn);
        let out = handler.handle(incoming(&[tx], "5.6.7.8:4160")).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(
            pool.pending_tx_ids().contains(&txid),
            "no penalty was recorded while catching up, so the retry is admitted"
        );
    }

    /// A non-application-call group must never be gated by the app rate
    /// limiter, congested or not — mirrors `txgroupToKeys` returning
    /// `None`/empty for a group with no `ApplicationCallTx`.
    #[tokio::test]
    async fn non_app_call_group_is_never_gated() {
        let (pool, _fail) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
        let mut handler = TxTagHandler::new(pool.clone(), seen)
            .with_app_rate_limiter(limiter, AppLimiterThresholds::default());

        // Congested, so the gate actually runs — this test must prove the
        // app rate limiter itself never engages for a
        // non-application-call group, not merely that the congestion
        // pre-check was skipped.
        handler.backlog_len_in_test = 1;

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Pay;
        stx.txn.sender = Address([4u8; 32]);
        stx.txn.fee = 1_000_000;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1_000);
        stx.txn.note = serde_bytes::ByteBuf::from(vec![0xCC]);
        let txid = compute_txn_id(&stx.txn);

        let msg = incoming(&[stx], "9.9.9.9:4160");
        let out = handler.handle(msg).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(
            pool.pending_tx_ids().contains(&txid),
            "a plain payment group must never be gated by the app rate limiter"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: BatchVerifier wiring into the live gossip tx-admission path
// (issue #1043)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod batch_verifier_wiring_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use algo_error::AlgoError;
    use algo_pool::traits::{BlockEvaluator, PoolLedger};
    use algo_pool::{PoolConfig, TransactionPool};
    use algo_types::{Address, Block, BlockHeader, ConsensusParams, Round, TxnType};
    use algo_validate::{
        BatchVerifier, BatchVerifierConfig, BatchVerifyRequest, VerifiedTransactionCache,
    };

    use super::*;
    use crate::tx_syncer::SeenTxCache;

    /// Test-only alias for a `BatchVerifier::spawn_with_verifier` closure
    /// (the real crate uses an equivalent private alias internally).
    type TestVerifyFn = dyn Fn(&BatchVerifyRequest, &VerifiedTransactionCache) -> Result<(), AlgoError>
        + Send
        + Sync;

    /// Minimal stub ledger/evaluator, replicated from
    /// `app_rate_limiter_wiring_tests::StubLedger` above -- `remember`
    /// always succeeds so these tests isolate the *verification* gate.
    struct StubLedger {
        round: Round,
    }

    impl PoolLedger for StubLedger {
        fn latest(&self) -> Round {
            self.round
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(StubEvaluator {
                round: self.round.next(),
            }))
        }
    }

    struct StubEvaluator {
        round: Round,
    }

    impl BlockEvaluator for StubEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    fn make_pool() -> Arc<TransactionPool> {
        let ledger: Arc<dyn PoolLedger> = Arc::new(StubLedger { round: Round(1) });
        let pool = Arc::new(TransactionPool::new(PoolConfig::default(), ledger));
        pool.on_new_block(&Block::default(), &std::collections::HashSet::new());
        pool
    }

    /// Ledger/evaluator whose `test_transaction_group` always rejects --
    /// used to prove the `pool.test()` pre-check (issue #1249) gates
    /// admission *before* batch signature verification, the way go's
    /// `checkAlreadyCommitted` gates admission before `streamVerifierChan`.
    struct RejectingTestLedger {
        round: Round,
    }

    impl PoolLedger for RejectingTestLedger {
        fn latest(&self) -> Round {
            self.round
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(RejectingTestEvaluator {
                round: self.round.next(),
            }))
        }
    }

    struct RejectingTestEvaluator {
        round: Round,
    }

    impl BlockEvaluator for RejectingTestEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Err(AlgoError::Validation {
                message: "injected: already committed / duplicate / rejected".into(),
            })
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            // Would succeed if reached -- proves the pre-check, not
            // `remember()`'s own evaluator step, is what gates this group.
            Ok(())
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    fn make_pool_rejecting_test() -> Arc<TransactionPool> {
        let ledger: Arc<dyn PoolLedger> = Arc::new(RejectingTestLedger { round: Round(1) });
        let pool = Arc::new(TransactionPool::new(PoolConfig::default(), ledger));
        pool.on_new_block(&Block::default(), &std::collections::HashSet::new());
        pool
    }

    fn make_payment_txn(sender_byte: u8, note: u8) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Pay;
        stx.txn.sender = Address([sender_byte; 32]);
        stx.txn.fee = 1_000_000;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1_000);
        stx.txn.note = serde_bytes::ByteBuf::from(vec![note]);
        stx
    }

    /// Builds a TX-tag wire payload the same way
    /// [`crate::local_tx_broadcast::encode_tx_group`] does — canonical
    /// per-txn encoding, not `rmp_serde::to_vec_named` (issue #1491's
    /// non-canonical-form gate disconnects a group whose raw bytes don't
    /// match their own canonical re-encoding, so test input must already
    /// be canonical unless a test is deliberately exercising that gate).
    fn encode_group(group: &[SignedTransaction]) -> Vec<u8> {
        let mut out = Vec::new();
        for tx in group {
            let bytes = canonical_encode_signed_transaction(tx);
            out.extend_from_slice(&bytes);
        }
        out
    }

    fn incoming(group: &[SignedTransaction], sender: &str) -> IncomingMessage {
        let data = encode_group(group);
        IncomingMessage::new(Tag::Transaction, data, sender.to_string(), 0)
    }

    /// A group that verifies successfully must be routed through the
    /// attached `BatchVerifier` (proven by the injected verify function
    /// being invoked) and then still reach the pool exactly as before.
    #[tokio::test]
    async fn successful_verification_routes_through_batch_verifier_then_admits_to_pool() {
        let pool = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let cache = Arc::new(VerifiedTransactionCache::new(100));
        let verify_fn: Arc<TestVerifyFn> = Arc::new(move |_request, _cache| {
            calls_for_closure.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let verifier = Arc::new(BatchVerifier::spawn_with_verifier(
            BatchVerifierConfig::default(),
            cache,
            verify_fn,
        ));
        let handler = TxTagHandler::new(pool.clone(), seen).with_batch_verifier(verifier.clone());

        let tx = make_payment_txn(1, 1);
        let txid = compute_txn_id(&tx.txn);
        let msg = incoming(std::slice::from_ref(&tx), "1.2.3.4:4160");
        let out = handler.handle(msg).await;

        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the injected BatchVerifier verify function must be invoked exactly once"
        );
        assert!(
            pool.pending_tx_ids().contains(&txid),
            "a group that verifies successfully must still reach the pool"
        );

        drop(handler);
        Arc::try_unwrap(verifier)
            .unwrap_or_else(|_| panic!("verifier still shared"))
            .shutdown()
            .await;
    }

    /// A group that fails batch verification must never reach the pool at
    /// all -- proving the verifier actually *gates* admission rather than
    /// being called and ignored. It must also return `Disconnect` (issue
    /// #1491), mirroring go's `postProcessCheckedTxn`: `if
    /// wi.verificationErr != nil { ... disconnect from peer ... }`
    /// (`data/txHandler.go:407-417`) -- a batch signature-verification
    /// failure is peer misbehavior, not a benign per-message drop.
    #[tokio::test]
    async fn failed_verification_disconnects_peer_and_never_reaches_the_pool() {
        let pool = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let cache = Arc::new(VerifiedTransactionCache::new(100));
        let verify_fn: Arc<TestVerifyFn> = Arc::new(|_request, _cache| {
            Err(AlgoError::Validation {
                message: "injected verification failure".into(),
            })
        });
        let verifier = Arc::new(BatchVerifier::spawn_with_verifier(
            BatchVerifierConfig::default(),
            cache,
            verify_fn,
        ));
        let handler = TxTagHandler::new(pool.clone(), seen).with_batch_verifier(verifier.clone());

        let tx = make_payment_txn(2, 2);
        let txid = compute_txn_id(&tx.txn);
        let msg = incoming(std::slice::from_ref(&tx), "5.6.7.8:4160");
        let out = handler.handle(msg).await;

        assert_eq!(
            out.action,
            ForwardingPolicy::Disconnect,
            "a batch signature-verification failure must disconnect the sending peer"
        );
        assert_eq!(
            pool.pending_count(),
            0,
            "a failed-verification group must admit nothing"
        );
        assert!(
            !pool.pending_tx_ids().contains(&txid),
            "a failed-verification group must never reach the pool"
        );

        drop(handler);
        Arc::try_unwrap(verifier)
            .unwrap_or_else(|_| panic!("verifier still shared"))
            .shutdown()
            .await;
    }

    /// A group `TransactionPool::test()` rejects (already committed,
    /// conflicting with a pending group, or otherwise doomed under
    /// `remember()`) must be dropped *before* it ever reaches the attached
    /// `BatchVerifier` -- proving the `checkAlreadyCommitted`-equivalent
    /// pre-check (issue #1249) actually short-circuits batch signature
    /// verification rather than running it unconditionally. Mirrors go's
    /// `backlogWorker` calling `checkAlreadyCommitted(wi)` (which calls
    /// `txPool.Test(...)`) before handing the group to
    /// `streamVerifierChan` (`data/txHandler.go:341`).
    #[tokio::test]
    async fn pool_test_rejection_never_reaches_batch_verifier_or_pool() {
        let pool = make_pool_rejecting_test();
        let seen = Arc::new(SeenTxCache::new(1024));
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let cache = Arc::new(VerifiedTransactionCache::new(100));
        let verify_fn: Arc<TestVerifyFn> = Arc::new(move |_request, _cache| {
            calls_for_closure.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let verifier = Arc::new(BatchVerifier::spawn_with_verifier(
            BatchVerifierConfig::default(),
            cache,
            verify_fn,
        ));
        let handler = TxTagHandler::new(pool.clone(), seen).with_batch_verifier(verifier.clone());

        let tx = make_payment_txn(3, 3);
        let txid = compute_txn_id(&tx.txn);
        let msg = incoming(std::slice::from_ref(&tx), "9.9.9.9:4160");
        let out = handler.handle(msg).await;

        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the pool pre-check must reject the group before batch verification ever runs"
        );
        assert!(
            !pool.pending_tx_ids().contains(&txid),
            "a group rejected by the pool pre-check must never reach the pool"
        );

        drop(handler);
        Arc::try_unwrap(verifier)
            .unwrap_or_else(|_| panic!("verifier still shared"))
            .shutdown()
            .await;
    }

    /// A `pool.test()` rejection must increment the `TxPoolCheckCounter`
    /// (issue #1251), mirroring go's `checkAlreadyCommitted` calling
    /// `transactionMessageTxPoolCheckCounter.Add(ClassifyTxPoolError(err), 1)`
    /// right before dropping the group.
    #[tokio::test]
    async fn pool_test_rejection_increments_check_counter() {
        let pool = make_pool_rejecting_test();
        let seen = Arc::new(SeenTxCache::new(1024));
        let check_counter = Arc::new(TxPoolCheckCounter::new());
        let handler =
            TxTagHandler::new(pool.clone(), seen).with_check_counter(check_counter.clone());

        let tx = make_payment_txn(4, 4);
        let msg = incoming(std::slice::from_ref(&tx), "1.1.1.1:4160");
        let out = handler.handle(msg).await;

        assert_eq!(out.action, ForwardingPolicy::Ignore);
        let total: u64 = algo_pool::PoolErrorTag::ALL
            .iter()
            .map(|t| check_counter.count(*t))
            .sum();
        assert_eq!(
            total, 1,
            "exactly one tag must be incremented by the pool.test() rejection"
        );
    }

    /// Concurrently-submitted gossip transaction groups must both be
    /// processed through the *same* shared `BatchVerifier` instance, not
    /// each bypass it independently -- the core architectural claim of
    /// issue #1043.
    #[tokio::test]
    async fn concurrent_submissions_share_one_batch_verifier() {
        let pool = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let cache = Arc::new(VerifiedTransactionCache::new(100));
        let verify_fn: Arc<TestVerifyFn> = Arc::new(move |_request, _cache| {
            calls_for_closure.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let verifier = Arc::new(BatchVerifier::spawn_with_verifier(
            BatchVerifierConfig {
                num_workers: 2,
                max_batch_size: 8,
                batch_linger: std::time::Duration::from_millis(20),
                ..Default::default()
            },
            cache,
            verify_fn,
        ));
        let handler =
            Arc::new(TxTagHandler::new(pool.clone(), seen).with_batch_verifier(verifier.clone()));

        let tx1 = make_payment_txn(3, 1);
        let tx2 = make_payment_txn(4, 2);
        let txid1 = compute_txn_id(&tx1.txn);
        let txid2 = compute_txn_id(&tx2.txn);
        let msg1 = incoming(std::slice::from_ref(&tx1), "9.9.9.1:4160");
        let msg2 = incoming(std::slice::from_ref(&tx2), "9.9.9.2:4160");

        let h1 = handler.clone();
        let h2 = handler.clone();
        let (out1, out2) = tokio::join!(h1.handle(msg1), h2.handle(msg2));

        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(out2.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "both concurrently-submitted groups must be verified via the shared pool"
        );
        assert!(pool.pending_tx_ids().contains(&txid1));
        assert!(pool.pending_tx_ids().contains(&txid2));

        drop(h1);
        drop(h2);
        drop(handler);
        Arc::try_unwrap(verifier)
            .unwrap_or_else(|_| panic!("verifier still shared"))
            .shutdown()
            .await;
    }
}

// ---------------------------------------------------------------------------
// Tests: canonical-form dedup / anti-censoring cache and cache rotation
// (issue #1084)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod canonical_cache_wiring_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use algo_error::AlgoError;
    use algo_pool::traits::{BlockEvaluator, PoolLedger};
    use algo_pool::{PoolConfig, TransactionPool};
    use algo_types::{Address, Block, BlockHeader, ConsensusParams, Round, TxnType};

    use super::*;
    use crate::tx_syncer::SeenTxCache;

    /// Stub ledger/evaluator, replicated from
    /// `app_rate_limiter_wiring_tests::StubLedger` — `fail` lets a test
    /// force `remember` to fail deterministically, `calls` counts every
    /// time the evaluator actually runs a group so tests can prove
    /// whether a resend reached it or was dropped upstream.
    struct StubLedger {
        round: Round,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl PoolLedger for StubLedger {
        fn latest(&self) -> Round {
            self.round
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(StubEvaluator {
                round: self.round.next(),
                fail: self.fail.clone(),
                calls: self.calls.clone(),
            }))
        }
    }

    struct StubEvaluator {
        round: Round,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl BlockEvaluator for StubEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                Err(AlgoError::Validation {
                    message: "stub eval failure".to_string(),
                })
            } else {
                Ok(())
            }
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    fn make_pool() -> (Arc<TransactionPool>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let fail = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let ledger: Arc<dyn PoolLedger> = Arc::new(StubLedger {
            round: Round(1),
            fail: fail.clone(),
            calls: calls.clone(),
        });
        let pool = Arc::new(TransactionPool::new(PoolConfig::default(), ledger));
        pool.on_new_block(&Block::default(), &std::collections::HashSet::new());
        (pool, fail, calls)
    }

    fn make_payment_txn(sender_byte: u8, note: u8, fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Pay;
        stx.txn.sender = Address([sender_byte; 32]);
        stx.txn.fee = fee;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1_000);
        stx.txn.note = serde_bytes::ByteBuf::from(vec![note]);
        stx
    }

    /// Builds a TX-tag wire payload the same way
    /// [`crate::local_tx_broadcast::encode_tx_group`] does — canonical
    /// per-txn encoding, not `rmp_serde::to_vec_named` (issue #1491's
    /// non-canonical-form gate disconnects a group whose raw bytes don't
    /// match their own canonical re-encoding, so test input must already
    /// be canonical unless a test is deliberately exercising that gate).
    fn encode_group(group: &[SignedTransaction]) -> Vec<u8> {
        let mut out = Vec::new();
        for tx in group {
            let bytes = canonical_encode_signed_transaction(tx);
            out.extend_from_slice(&bytes);
        }
        out
    }

    fn incoming(group: &[SignedTransaction], sender: &str) -> IncomingMessage {
        let data = encode_group(group);
        IncomingMessage::new(Tag::Transaction, data, sender.to_string(), 0)
    }

    /// The canonical cache must drop an exact resend of the same signed
    /// bytes even when the first attempt's `remember` failed — proving
    /// this is a genuinely independent gate from the txid-based
    /// `SeenTxCache` (which only records a group once `remember`
    /// succeeds, so it alone would let this resend straight through).
    #[tokio::test]
    async fn drops_exact_resend_even_after_remember_failed() {
        let (pool, fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let canonical = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen).with_canonical_cache(canonical);

        fail.store(true, Ordering::SeqCst);
        let tx = make_payment_txn(1, 1, 1_000_000);
        let msg1 = incoming(std::slice::from_ref(&tx), "1.2.3.4:4160");
        let out1 = handler.handle(msg1).await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "first attempt must reach the evaluator"
        );

        // Resend the exact same bytes — must be dropped by the canonical
        // cache before ever reaching the evaluator again.
        let msg2 = incoming(std::slice::from_ref(&tx), "1.2.3.4:4160");
        let out2 = handler.handle(msg2).await;
        assert_eq!(out2.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "exact resend must be dropped by the canonical cache, not reach the evaluator again"
        );
    }

    /// Issue #1683: a group dropped because the pool is paused for a live
    /// catchup never earned its canonical-form dedup slot, so the peer's
    /// re-gossip after the catchup is admitted, not dropped as a duplicate.
    /// Covers the pre-check path (via `handle`) and `ingest_group`'s
    /// `remember` failure arm (called directly).
    #[tokio::test]
    async fn catching_up_drop_rolls_back_the_canonical_cache_entry() {
        let (pool, _fail, _calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let canonical = Arc::new(SeenTxCache::new(1024));
        let handler =
            TxTagHandler::new(pool.clone(), seen.clone()).with_canonical_cache(canonical.clone());

        // Pre-check path.
        pool.pause_evaluator();
        let tx = make_payment_txn(1, 1, 1_000_000);
        let txid = compute_txn_id(&tx.txn);
        let out = handler
            .handle(incoming(std::slice::from_ref(&tx), "1.2.3.4:4160"))
            .await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(pool.pending_tx_ids().is_empty());

        // `ingest_group` failure arm: the digest was admitted by the cache.
        let digest = canonical_group_digest(std::slice::from_ref(&tx));
        assert!(canonical.insert(digest));
        let mut group = CheckedGroup::for_test(vec![tx.clone()], "1.2.3.4:4160");
        group.canonical_rollback = Some((digest, canonical.clone()));
        ingest_group(&handler.ingest, group).await;
        assert!(
            !canonical.contains(&digest),
            "the catching-up drop must roll back the canonical entry"
        );

        // After the catchup the same bytes are admitted.
        pool.resume_evaluator(true);
        let out = handler
            .handle(incoming(std::slice::from_ref(&tx), "1.2.3.4:4160"))
            .await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(
            pool.pending_tx_ids().contains(&txid),
            "re-gossip after resume must be admitted, not deduped"
        );
    }

    /// A different signature over the *same* txn body must not be
    /// suppressed by the canonical cache — go's "forged signature, ensure
    /// accepted" case (`TestTxHandlerProcessIncomingCensoring`).
    #[tokio::test]
    async fn admits_forged_signature_variant_of_a_cached_group() {
        let (pool, fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let canonical = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen).with_canonical_cache(canonical);

        fail.store(true, Ordering::SeqCst);
        let mut tx = make_payment_txn(2, 1, 1_000_000);
        let msg1 = incoming(std::slice::from_ref(&tx), "5.6.7.8:4160");
        let out1 = handler.handle(msg1).await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Same body, different signature bytes: different canonical
        // digest, must reach the evaluator again.
        tx.sig = [7u8; 64];
        let msg2 = incoming(std::slice::from_ref(&tx), "5.6.7.8:4160");
        let out2 = handler.handle(msg2).await;
        assert_eq!(out2.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a re-signed variant of the same txn body must not be suppressed by the canonical cache"
        );
    }

    /// Two manual rotations forget a previously-cached group, letting an
    /// identical resend through again — mirrors
    /// `TestTxHandlerProcessIncomingCacheRotation`'s "manual" sub-test:
    /// one rotation is not enough (the entry survives via `prev`), a
    /// second one is.
    #[tokio::test]
    async fn two_rotations_let_an_exact_resend_through_again() {
        let (pool, fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let canonical = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen).with_canonical_cache(canonical.clone());

        // `remember` must fail throughout, so the txid-based `seen` cache
        // (which only records on success) never itself starts
        // suppressing the resends — this test isolates the *canonical*
        // cache's rotation behavior specifically.
        fail.store(true, Ordering::SeqCst);
        let tx = make_payment_txn(3, 1, 1_000_000);

        let msg1 = incoming(std::slice::from_ref(&tx), "9.9.9.9:4160");
        let out1 = handler.handle(msg1).await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // One rotation: entry moved from `cur` into `prev`, still live.
        canonical.rotate();
        let msg2 = incoming(std::slice::from_ref(&tx), "9.9.9.9:4160");
        let out2 = handler.handle(msg2).await;
        assert_eq!(out2.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "one rotation must not yet forget the entry (still visible via prev)"
        );

        // Second rotation: the old `prev` (holding the entry) is
        // discarded outright.
        canonical.rotate();
        let msg3 = incoming(std::slice::from_ref(&tx), "9.9.9.9:4160");
        let out3 = handler.handle(msg3).await;
        assert_eq!(out3.action, ForwardingPolicy::Ignore);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "two rotations must forget the entry, admitting an exact resend again"
        );
    }

    /// Without a canonical cache attached, behavior is unchanged: repeat
    /// resends of the same bytes still reach the evaluator every time
    /// (only the txid-based `SeenTxCache`, keyed on success, applies —
    /// and it never records a `remember` failure).
    #[tokio::test]
    async fn no_canonical_cache_attached_does_not_dedup_on_resend() {
        let (pool, fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        fail.store(true, Ordering::SeqCst);
        let tx = make_payment_txn(4, 1, 1_000_000);
        let msg1 = incoming(std::slice::from_ref(&tx), "1.1.1.1:4160");
        handler.handle(msg1).await;
        let msg2 = incoming(std::slice::from_ref(&tx), "1.1.1.1:4160");
        handler.handle(msg2).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "without a canonical cache attached, both resends must reach the evaluator"
        );
    }

    // -----------------------------------------------------------------
    // Peer-disconnection-on-misbehavior tests (issue #1491)
    // -----------------------------------------------------------------

    /// A malformed/undecodable msgpack payload must disconnect the
    /// sending peer, not just drop the message -- mirrors go's
    /// `processIncomingTxn`/`validateIncomingTxMessage` both returning
    /// `network.Disconnect` when `decodeMsg` reports `invalid`
    /// (`data/txHandler.go:770-773`, `:811-816`). It must also never
    /// reach the pool.
    #[tokio::test]
    async fn malformed_msgpack_disconnects_peer() {
        let (pool, _fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        // Not valid msgpack at all (an unterminated map header byte).
        let garbage = vec![0x81u8];
        let msg = IncomingMessage::new(Tag::Transaction, garbage, "6.6.6.6:4160".to_string(), 0);
        let out = handler.handle(msg).await;

        assert_eq!(
            out.action,
            ForwardingPolicy::Disconnect,
            "a malformed/undecodable TX message must disconnect the sending peer"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a malformed message must never reach the pool"
        );
    }

    /// With the strict canonical-reencode check opted in (issue #1645 --
    /// the P2P/libp2p transport's own handler registration), a TX
    /// message whose raw bytes decode successfully but do not re-encode
    /// to their own canonical form must disconnect the sending peer --
    /// mirrors go's `validateIncomingTxMessage`: `!bytes.Equal(rawmsg.Data,
    /// reencoded)` (`data/txHandler.go:824-834`). Built with the
    /// pre-#1491 `rmp_serde::to_vec_named` encoding (struct field order,
    /// not lexicographically-sorted keys) to produce a legal-but-non-canonical
    /// encoding of the exact same signed transaction `encode_group`'s
    /// canonical form above decodes fine.
    #[tokio::test]
    async fn non_canonical_raw_encoding_disconnects_peer() {
        let (pool, _fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        let tx = make_payment_txn(9, 1, 1_000_000);
        let non_canonical = rmp_serde::to_vec_named(&tx).expect("encode stxn (non-canonical)");
        assert_ne!(
            non_canonical,
            canonical_encode_signed_transaction(&tx),
            "test fixture must actually be non-canonical for this test to be meaningful"
        );
        let msg = IncomingMessage::new(
            Tag::Transaction,
            non_canonical,
            "7.7.7.7:4160".to_string(),
            0,
        );
        let out = handler.handle(msg).await;

        assert_eq!(
            out.action,
            ForwardingPolicy::Disconnect,
            "a non-canonically-encoded TX message must disconnect the sending peer when the strict check is enabled"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a non-canonically-encoded message must never reach the pool when disconnected"
        );
    }

    /// go v5.1.1 `processIncomingTxn` (the WS-gossip entry point) now also
    /// rejects a non-canonically-encoded TX message (`checkCanonicalEncoding`),
    /// so the default handler disconnects the sender and never reaches the
    /// pool (before v5.1.1 only the P2P entry point did, issue #1645).
    #[tokio::test]
    async fn non_canonical_raw_encoding_disconnects_peer_by_default() {
        let (pool, _fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        let tx = make_payment_txn(9, 1, 1_000_000);
        let non_canonical = rmp_serde::to_vec_named(&tx).expect("encode stxn (non-canonical)");
        assert_ne!(
            non_canonical,
            canonical_encode_signed_transaction(&tx),
            "test fixture must actually be non-canonical for this test to be meaningful"
        );
        let msg = IncomingMessage::new(
            Tag::Transaction,
            non_canonical,
            "7.7.7.7:4160".to_string(),
            0,
        );
        let out = handler.handle(msg).await;

        assert_eq!(
            out.action,
            ForwardingPolicy::Disconnect,
            "a non-canonically-encoded TX message must disconnect the sending peer (go v5.1.1 on both transports)"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a non-canonically-encoded message must never reach the pool"
        );
    }

    /// Sanity/no-regression check: a canonically-encoded message (the
    /// shape [`incoming`] builds, and the shape
    /// [`crate::local_tx_broadcast::encode_tx_group`] now always
    /// produces) is never disconnected by the new non-canonical-form
    /// gate and reaches the pool normally.
    #[tokio::test]
    async fn canonically_encoded_message_is_not_disconnected() {
        let (pool, _fail, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        let tx = make_payment_txn(10, 1, 1_000_000);
        let msg = incoming(std::slice::from_ref(&tx), "8.8.8.8:4160");
        let out = handler.handle(msg).await;

        assert_ne!(
            out.action,
            ForwardingPolicy::Disconnect,
            "a canonically-encoded message must never trigger the non-canonical-form disconnect gate"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a canonically-encoded message must reach the pool"
        );
    }

    /// go `TestCheckCanonicalEncoding` (the accept/reject half, through the
    /// handler's gate): canonical groups of 1, 2 and 16 transactions pass the
    /// gate, a reordered-field encoding is a disconnect, and so is a group
    /// where one transaction of sixteen is non-canonical. The size estimate
    /// `checkCanonicalEncoding` also returns feeds go's backlog byte bound,
    /// which this handler does not have (tracked separately).
    #[tokio::test]
    async fn canonical_encoding_gate_accepts_groups_and_rejects_one_bad_member() {
        for n in [1usize, 2, 16] {
            let (pool, _fail, calls) = make_pool();
            let handler = TxTagHandler::new(pool, Arc::new(SeenTxCache::new(1024)));
            let group: Vec<SignedTransaction> = (0..n)
                .map(|i| make_payment_txn(30 + i as u8, i as u8, 1_000_000))
                .collect();
            let out = handler.handle(incoming(&group, "9.9.9.9:4160")).await;
            assert_ne!(out.action, ForwardingPolicy::Disconnect, "group of {n}");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "group of {n} reaches the pool"
            );
        }

        let group: Vec<SignedTransaction> = (0..16)
            .map(|i| make_payment_txn(60 + i as u8, i as u8, 1_000_000))
            .collect();
        for bad in [0usize, 7, 15] {
            let (pool, _fail, calls) = make_pool();
            let handler = TxTagHandler::new(pool, Arc::new(SeenTxCache::new(1024)));
            let mut data = Vec::new();
            for (j, t) in group.iter().enumerate() {
                if j == bad {
                    let enc = rmp_serde::to_vec_named(t).expect("non-canonical encoding");
                    assert_ne!(enc, canonical_encode_signed_transaction(t));
                    data.extend_from_slice(&enc);
                } else {
                    data.extend_from_slice(&canonical_encode_signed_transaction(t));
                }
            }
            let msg = IncomingMessage::new(Tag::Transaction, data, "9.9.9.9:4160".to_string(), 0);
            let out = handler.handle(msg).await;
            assert_eq!(out.action, ForwardingPolicy::Disconnect, "member {bad}");
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }

    /// Re-encode `tx`'s canonical bytes with `edit` applied to its `txn` map.
    fn with_edited_txn_map(
        tx: &SignedTransaction,
        edit: impl Fn(&mut Vec<(rmpv::Value, rmpv::Value)>),
    ) -> Vec<u8> {
        let canonical = canonical_encode_signed_transaction(tx);
        let mut value = rmpv::decode::read_value(&mut canonical.as_slice()).expect("decode");
        let rmpv::Value::Map(entries) = &mut value else {
            panic!("signed txn is a map")
        };
        for (k, v) in entries.iter_mut() {
            if k.as_str() == Some("txn") {
                let rmpv::Value::Map(txn) = v else {
                    panic!("txn is a map")
                };
                edit(txn);
            }
        }
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, &value).expect("encode");
        out
    }

    /// go `TestCheckCanonicalEncoding` "zero value field" and "repeated field"
    /// cases: an encoding that carries a field the canonical form omits (an
    /// explicit empty `note`), or repeats a field, is not the canonical encoding
    /// of what it decodes to, so the sender is disconnected and the group never
    /// reaches the pool. (go decodes the repeated field last-wins and fails the
    /// canonical comparison; either rejection disconnects.)
    #[tokio::test]
    async fn crafted_zero_value_and_repeated_field_encodings_disconnect() {
        let tx = make_payment_txn(70, 1, 1_000_000);
        let zero_note = with_edited_txn_map(&tx, |txn| {
            txn.retain(|(k, _)| k.as_str() != Some("note"));
            txn.insert(0, ("note".into(), rmpv::Value::Binary(Vec::new())));
        });
        let repeated_fee = with_edited_txn_map(&tx, |txn| {
            let fee = txn
                .iter()
                .find(|(k, _)| k.as_str() == Some("fee"))
                .cloned()
                .expect("fee present");
            txn.insert(0, fee);
        });
        for (name, data) in [
            ("zero value field", zero_note),
            ("repeated field", repeated_fee),
        ] {
            assert_ne!(data, canonical_encode_signed_transaction(&tx), "{name}");
            let (pool, _fail, calls) = make_pool();
            let handler = TxTagHandler::new(pool, Arc::new(SeenTxCache::new(1024)));
            let msg = IncomingMessage::new(Tag::Transaction, data, "9.9.9.9:4160".to_string(), 0);
            let out = handler.handle(msg).await;
            assert_eq!(out.action, ForwardingPolicy::Disconnect, "{name}");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{name}");
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: backlog admission queue and drop-on-full (issue #1096)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod backlog_queue_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use algo_error::AlgoError;
    use algo_pool::traits::{BlockEvaluator, PoolLedger};
    use algo_pool::{PoolConfig, TransactionPool};
    use algo_types::{Address, Block, BlockHeader, ConsensusParams, Round, TxnType};

    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::errors::PeerError;
    use crate::topics::Topics;
    use crate::tx_syncer::SeenTxCache;

    /// Stub ledger/evaluator, replicated from
    /// `canonical_cache_wiring_tests::StubLedger` -- `calls` counts every
    /// time the evaluator actually runs a group so tests can prove
    /// whether a group reached the pool or was dropped upstream.
    struct StubLedger {
        round: Round,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl PoolLedger for StubLedger {
        fn latest(&self) -> Round {
            self.round
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(StubEvaluator {
                round: self.round.next(),
                fail: self.fail.clone(),
                calls: self.calls.clone(),
            }))
        }
    }

    struct StubEvaluator {
        round: Round,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl BlockEvaluator for StubEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                Err(AlgoError::Validation {
                    message: "stub eval failure".to_string(),
                })
            } else {
                Ok(())
            }
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    fn make_pool() -> (Arc<TransactionPool>, Arc<AtomicUsize>) {
        let fail = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let ledger: Arc<dyn PoolLedger> = Arc::new(StubLedger {
            round: Round(1),
            fail,
            calls: calls.clone(),
        });
        let pool = Arc::new(TransactionPool::new(PoolConfig::default(), ledger));
        pool.on_new_block(&Block::default(), &std::collections::HashSet::new());
        (pool, calls)
    }

    fn make_payment_txn(sender_byte: u8, note: u8) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Pay;
        stx.txn.sender = Address([sender_byte; 32]);
        stx.txn.fee = 1_000_000;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1_000);
        stx.txn.note = serde_bytes::ByteBuf::from(vec![note]);
        stx
    }

    /// Builds a TX-tag wire payload the same way
    /// [`crate::local_tx_broadcast::encode_tx_group`] does — canonical
    /// per-txn encoding, not `rmp_serde::to_vec_named` (issue #1491's
    /// non-canonical-form gate disconnects a group whose raw bytes don't
    /// match their own canonical re-encoding, so test input must already
    /// be canonical unless a test is deliberately exercising that gate).
    fn encode_group(group: &[SignedTransaction]) -> Vec<u8> {
        let mut out = Vec::new();
        for tx in group {
            let bytes = canonical_encode_signed_transaction(tx);
            out.extend_from_slice(&bytes);
        }
        out
    }

    fn incoming(group: &[SignedTransaction], sender: &str) -> IncomingMessage {
        let data = encode_group(group);
        IncomingMessage::new(Tag::Transaction, data, sender.to_string(), 0)
    }

    /// Build a handler with a capacity-1 backlog queue whose receiver is
    /// held open but never drained -- mirrors go's
    /// `makeTestTxHandlerOrphanedWithContext` (backlog worker not
    /// started) so the queue genuinely fills instead of racing a live
    /// consumer task that would otherwise drain the first item before
    /// the second `handle()` call observes the queue as full.
    fn make_orphaned_handler(
        pool: Arc<TransactionPool>,
        canonical: Arc<SeenTxCache>,
    ) -> (TxTagHandler, mpsc::Receiver<BacklogItem>) {
        let seen = Arc::new(SeenTxCache::new(1024));
        let (tx, rx) = mpsc::channel(1);
        let mut handler = TxTagHandler::new(pool, seen).with_canonical_cache(canonical);
        handler.backlog_tx = Some(tx);
        (handler, rx)
    }

    /// TDD regression for issue #1096, pinning go's exact
    /// `TestTxHandlerProcessIncomingCacheBacklogDrop` semantics: with a
    /// full capacity-1 backlog queue and no consumer draining it, a
    /// second, distinct group is dropped, the drop counter increments by
    /// exactly 1, and the canonical cache still holds exactly 1 entry
    /// (the first group's) -- proving the dropped group's entry was
    /// rolled back, not left dangling.
    #[tokio::test]
    async fn drop_on_full_backlog_rolls_back_canonical_cache() {
        let (pool, _calls) = make_pool();
        let canonical = Arc::new(SeenTxCache::new(1024));
        let (handler, _rx) = make_orphaned_handler(pool, canonical.clone());

        let tx1 = make_payment_txn(1, 1);
        let out1 = handler
            .handle(incoming(std::slice::from_ref(&tx1), "1.2.3.4:4160"))
            .await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(canonical.len(), 1);
        assert_eq!(handler.backlog_dropped_count(), 0);

        let tx2 = make_payment_txn(2, 2);
        let out2 = handler
            .handle(incoming(std::slice::from_ref(&tx2), "1.2.3.4:4160"))
            .await;
        assert_eq!(out2.action, ForwardingPolicy::Ignore);

        assert_eq!(
            canonical.len(),
            1,
            "the dropped group's canonical-cache entry must be rolled back"
        );
        assert_eq!(
            handler.backlog_dropped_count(),
            1,
            "drop counter must increment by exactly 1"
        );
    }

    /// go's `checkCanonicalEncoding` size of `group`: the raw bytes plus the
    /// `signedTxnSize` of every transaction.
    fn backlog_size_of(group: &[SignedTransaction]) -> i64 {
        encode_group(group).len() as i64 + group.iter().map(signed_txn_size).sum::<i64>()
    }

    /// Issue #2621, go v5.1.1 `enqueueBacklog`: a group that would take the
    /// estimated backlog memory over `backlogMaxBytes` is dropped even though the
    /// queue has room by count, its charge is returned, and its canonical-cache
    /// entry is rolled back.
    #[tokio::test]
    async fn backlog_byte_bound_drops_group_that_would_exceed_it() {
        let (pool, _calls) = make_pool();
        let canonical = Arc::new(SeenTxCache::new(1024));
        let seen = Arc::new(SeenTxCache::new(1024));
        let (tx, mut rx) = mpsc::channel(100);
        let mut handler = TxTagHandler::new(pool, seen).with_canonical_cache(canonical.clone());
        handler.backlog_tx = Some(tx);

        let tx1 = make_payment_txn(1, 1);
        let size = backlog_size_of(std::slice::from_ref(&tx1));
        assert!(size > 2000, "the estimate is not just the encoded size");
        // room for one group, not two
        let mut handler = handler.with_backlog_max_bytes(size + size / 2);

        handler
            .handle(incoming(std::slice::from_ref(&tx1), "1.2.3.4:4160"))
            .await;
        assert_eq!(handler.backlog_dropped_count(), 0);
        assert_eq!(handler.backlog_bytes(), size);

        let tx2 = make_payment_txn(2, 2);
        handler
            .handle(incoming(std::slice::from_ref(&tx2), "1.2.3.4:4160"))
            .await;
        assert_eq!(handler.backlog_dropped_count(), 1, "over the byte bound");
        assert_eq!(handler.backlog_bytes(), size, "the charge is returned");
        assert_eq!(canonical.len(), 1, "the dropped group is rolled back");
        assert_eq!(rx.recv().await.expect("first group queued").bytes, size);

        // 0 disables the bound, as in go
        handler = handler.with_backlog_max_bytes(0);
        handler
            .handle(incoming(std::slice::from_ref(&tx2), "1.2.3.4:4160"))
            .await;
        assert_eq!(handler.backlog_dropped_count(), 1);
        assert_eq!(handler.backlog_bytes(), 2 * size);
    }

    /// Issue #2621: `incomingMsgErlCheck` treats the backlog as congested above
    /// `TxBacklogRateLimitingCongestionPct` percent of its length or of
    /// `backlogMaxBytes`.
    #[test]
    fn the_backlog_is_congested_above_a_percentage_of_either_bound() {
        let limiter = TxBacklogPeerLimiter::new(100, 1, Duration::from_secs(1));
        assert!(!limiter.congested(50, 500, 1000));
        assert!(limiter.congested(51, 0, 1000));
        assert!(limiter.congested(0, 501, 1000));
        assert!(!limiter.congested(50, 501, 0), "no byte bound");
        let limiter = limiter.with_congestion_pct(10);
        assert!(!limiter.congested(10, 100, 1000));
        assert!(limiter.congested(11, 0, 1000));
        assert!(limiter.congested(0, 101, 1000));
        let limiter = limiter.with_congestion_pct(0);
        assert!(!limiter.congested(0, 0, 1000));
        assert!(limiter.congested(1, 0, 1000));
    }

    /// Issue #2621, `TestTxHandlerIncomingTxHandleDrops`: with a backlog too small
    /// for the load every group is either processed or counted as dropped, and the
    /// byte charge returns to zero once the queue has drained.
    #[tokio::test]
    async fn backlog_drops_account_for_every_group_and_release_bytes() {
        let (pool, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(4096));
        let one = backlog_size_of(&[make_payment_txn(1, 1)]);
        let handler = TxTagHandler::new(pool, seen)
            .with_backlog_queue(1000)
            .with_backlog_max_bytes(3 * one);
        let total = 300u64;
        for i in 0..total {
            let tx = make_payment_txn((i / 200) as u8 + 20, (i % 200) as u8);
            handler
                .handle(incoming(std::slice::from_ref(&tx), "1.2.3.4:4160"))
                .await;
        }
        for _ in 0..400 {
            if calls.load(Ordering::SeqCst) as u64 + handler.backlog_dropped_count() == total
                && handler.backlog_bytes() == 0
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst) as u64 + handler.backlog_dropped_count(),
            total
        );
        assert_eq!(handler.backlog_bytes(), 0);
    }

    /// Proves the rollback in the test above actually un-poisons the
    /// entry (rather than merely leaving the count unchanged by
    /// coincidence): after a group is dropped for a full backlog queue,
    /// resubmitting the *exact same bytes* once the queue has room again
    /// must reach the evaluator, not be suppressed as an already-seen
    /// canonical duplicate.
    #[tokio::test]
    async fn dropped_group_can_be_resubmitted_after_rollback() {
        let (pool, calls) = make_pool();
        let canonical = Arc::new(SeenTxCache::new(1024));
        let (handler, mut rx) = make_orphaned_handler(pool, canonical.clone());

        // Fill the capacity-1 queue with an unrelated filler group.
        let filler = make_payment_txn(9, 9);
        handler
            .handle(incoming(std::slice::from_ref(&filler), "9.9.9.9:4160"))
            .await;

        // This group is dropped -- the queue is full and nothing is
        // draining it yet.
        let dropped = make_payment_txn(5, 5);
        handler
            .handle(incoming(std::slice::from_ref(&dropped), "5.5.5.5:4160"))
            .await;
        assert_eq!(handler.backlog_dropped_count(), 1);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "nothing has been drained yet"
        );

        // Drain the filler out of the channel, freeing capacity.
        rx.recv().await.expect("filler item present");

        // Resubmit the exact same bytes that were dropped -- if the
        // rollback worked, the canonical cache holds no entry for it and
        // it is enqueued fresh (not suppressed as a dup).
        handler
            .handle(incoming(std::slice::from_ref(&dropped), "5.5.5.5:4160"))
            .await;
        assert_eq!(
            handler.backlog_dropped_count(),
            1,
            "the resubmission must be enqueued, not dropped again"
        );

        let requeued = rx.recv().await.expect("resubmitted item present");
        assert_eq!(requeued.group.sender, "5.5.5.5:4160");
    }

    /// Without a backlog queue attached, behavior is unchanged from
    /// before issue #1096: every admitted group reaches the pool inline,
    /// and the drop counter never moves.
    #[tokio::test]
    async fn no_backlog_queue_attached_admits_inline() {
        let (pool, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen);

        let tx = make_payment_txn(1, 1);
        let txid = compute_txn_id(&tx.txn);
        let out = handler
            .handle(incoming(std::slice::from_ref(&tx), "1.2.3.4:4160"))
            .await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        assert!(pool.pending_tx_ids().contains(&txid));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(handler.backlog_dropped_count(), 0);
    }

    /// A capacity that comfortably fits every concurrently-admitted group
    /// must let all of them reach the pool via the background consumer
    /// task -- proving `with_backlog_queue` is a real end-to-end path,
    /// not just an enqueue-and-drop stub.
    #[tokio::test]
    async fn backlog_queue_consumer_admits_to_pool() {
        let (pool, calls) = make_pool();
        let seen = Arc::new(SeenTxCache::new(1024));
        let handler = TxTagHandler::new(pool.clone(), seen).with_backlog_queue(8);

        let tx1 = make_payment_txn(1, 1);
        let tx2 = make_payment_txn(2, 2);
        let txid1 = compute_txn_id(&tx1.txn);
        let txid2 = compute_txn_id(&tx2.txn);

        let out1 = handler
            .handle(incoming(std::slice::from_ref(&tx1), "1.1.1.1:4160"))
            .await;
        let out2 = handler
            .handle(incoming(std::slice::from_ref(&tx2), "2.2.2.2:4160"))
            .await;
        assert_eq!(out1.action, ForwardingPolicy::Ignore);
        assert_eq!(out2.action, ForwardingPolicy::Ignore);

        // The consumer task runs concurrently -- poll briefly for it to
        // catch up rather than asserting immediately.
        for _ in 0..200 {
            if pool.pending_tx_ids().contains(&txid1) && pool.pending_tx_ids().contains(&txid2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(pool.pending_tx_ids().contains(&txid1));
        assert!(pool.pending_tx_ids().contains(&txid2));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(handler.backlog_dropped_count(), 0);
    }

    // ── TxBacklogPeerLimiter (issue #1195) ──────────────────────────────

    /// One connection from the address `[n; 4]`.
    struct Conn {
        addr: RoutingAddr,
        peer: Arc<dyn UnicastPeer>,
    }

    struct MockPeer(RoutingAddr, CancellationToken);

    impl Peer for MockPeer {
        fn get_address(&self) -> &str {
            "mock"
        }
        fn get_connection_latency(&self) -> Duration {
            Duration::ZERO
        }
        fn routing_addr(&self) -> &[u8] {
            &self.0
        }
    }

    #[async_trait]
    impl UnicastPeer for MockPeer {
        async fn request(&self, _tag: Tag, _topics: Topics) -> Result<Topics, PeerError> {
            unimplemented!()
        }
        async fn respond(&self, _hash: u64, _topics: Topics) -> Result<(), PeerError> {
            unimplemented!()
        }
        fn closed(&self) -> CancellationToken {
            self.1.clone()
        }
    }

    impl Conn {
        fn new(n: u8) -> Self {
            let addr = vec![n; 4];
            let peer = Arc::new(MockPeer(addr.clone(), CancellationToken::new()));
            Self { addr, peer }
        }

        fn message(&self, tx: &SignedTransaction) -> IncomingMessage {
            incoming(std::slice::from_ref(tx), &format!("{}.host", self.addr[0]))
                .with_routing_addr(self.addr.clone())
                .with_respond_to(self.peer.clone())
        }

        fn admit(
            &self,
            limiter: &Arc<TxBacklogPeerLimiter>,
        ) -> Result<CapacityGuard<RoutingAddr>, ElasticRateLimiterError> {
            limiter.admit(&self.addr, Some(&self.peer), false)
        }

        /// Close the connection, and let the tasks that wait for it run.
        async fn close(&self) {
            self.peer.closed().cancel();
            while Arc::strong_count(&self.peer) > 1 {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Builds a handler with a [`TxBacklogPeerLimiter`] attached and a
    /// generously-sized (never-fills) orphaned backlog queue, so every
    /// drop this test observes is attributable to the ERL admission gate
    /// itself rather than a full `mpsc` channel -- the equivalent
    /// isolation `make_orphaned_handler` gives the plain-queue tests
    /// above.
    fn make_peer_limited_handler(
        pool: Arc<TransactionPool>,
        limiter: Arc<TxBacklogPeerLimiter>,
    ) -> (TxTagHandler, mpsc::Receiver<BacklogItem>) {
        let seen = Arc::new(SeenTxCache::new(1024));
        let (tx, rx) = mpsc::channel(100);
        let mut handler = TxTagHandler::new(pool, seen).with_backlog_peer_limiter(limiter);
        handler.backlog_tx = Some(tx);
        (handler, rx)
    }

    /// TDD anchor for issue #1195: a flooding peer must not be able to
    /// exhaust another peer's guaranteed reserved share of the backlog
    /// queue.
    ///
    /// `max_capacity=4`, `capacity_per_peer=2`. The "quiet" peer opens its
    /// reservation and consumes its first of 2 reserved units. The "noisy"
    /// peer then floods: its own first two messages open and drain its own
    /// 2-unit reservation (drawing the last of the shared pool to do so),
    /// and every message after that is rejected once the shared pool is
    /// empty -- proving the flood is capped, not merely slowed. Crucially,
    /// the quiet peer's *second* message -- drawn from its own untouched
    /// reservation -- is still admitted afterward, even though the shared
    /// pool the noisy peer drained is completely empty. Nothing drains the
    /// queue in this test (orphaned, no consumer task), so this isolates
    /// the ERL gate's admission decisions from the `mpsc` channel and from
    /// any capacity the background worker's dequeue-time release would
    /// otherwise return.
    #[tokio::test]
    async fn backlog_peer_limiter_protects_reserved_share_from_a_flooding_peer() {
        let (pool, _calls) = make_pool();
        let limiter = Arc::new(TxBacklogPeerLimiter::new(
            4,
            2,
            std::time::Duration::from_secs(10),
        ));
        let (handler, mut rx) = make_peer_limited_handler(pool, limiter);
        let (conn1, conn2) = (Conn::new(1), Conn::new(2));

        // Quiet peer's first message: opens its reservation, consumes 1 of
        // its 2 reserved units.
        let quiet1 = make_payment_txn(1, 1);
        handler.handle(conn1.message(&quiet1)).await;
        assert_eq!(
            handler.backlog_dropped_count(),
            0,
            "quiet peer's first message must be admitted"
        );

        // Noisy peer floods 4 messages. Its first 2 open and fully drain
        // its own reservation (2 units, drawn from what's left of the
        // shared pool: max_capacity(4) - quiet's reservation(2) = 2). The
        // remaining 2 fall through to the now-empty shared pool and are
        // dropped.
        for i in 0..4u8 {
            let noisy = make_payment_txn(100 + i, i);
            handler.handle(conn2.message(&noisy)).await;
        }
        assert_eq!(
            handler.backlog_dropped_count(),
            2,
            "noisy peer's flood must be capped at its own reservation plus the drained shared pool"
        );

        // Quiet peer's second message draws from its own reservation's
        // last unit -- untouched by the noisy peer's flood -- and must
        // still be admitted despite the shared pool being fully drained.
        let quiet2 = make_payment_txn(2, 2);
        handler.handle(conn1.message(&quiet2)).await;
        assert_eq!(
            handler.backlog_dropped_count(),
            2,
            "quiet peer's reserved second message must not be starved by the flood"
        );

        // Sanity: exactly 4 groups (quiet x2, noisy x2) actually reached
        // the backlog queue; the other 2 noisy groups never got that far.
        let mut senders = Vec::new();
        while let Ok(item) = rx.try_recv() {
            senders.push(item.group.sender);
        }
        assert_eq!(senders.len(), 4);
        assert_eq!(senders.iter().filter(|s| s.starts_with("1.")).count(), 2);
        assert_eq!(senders.iter().filter(|s| s.starts_with("2.")).count(), 2);
    }

    /// A capacity unit consumed by the ERL gate but never actually
    /// enqueued (the `mpsc` channel itself was full) must be released
    /// immediately rather than leaked -- otherwise a peer's *next*
    /// legitimate message would incorrectly find its reservation still
    /// exhausted. Mirrors go's `processIncomingTxn` `defer` releasing
    /// `capguard` when `!accepted`.
    #[tokio::test]
    async fn backlog_peer_limiter_releases_capacity_when_mpsc_queue_is_full() {
        let (pool, _calls) = make_pool();
        // capacity_per_peer=1 so a single peer's reservation is exactly 1
        // unit -- easy to prove it comes back after a full-queue drop.
        let limiter = Arc::new(TxBacklogPeerLimiter::new(
            4,
            1,
            std::time::Duration::from_secs(10),
        ));
        let conn1 = Conn::new(1);
        let seen = Arc::new(SeenTxCache::new(1024));
        // A capacity-1 `mpsc` channel, orphaned (nothing drains it), so
        // the *second* message from the same peer is ERL-admitted (it has
        // no reservation yet on the first call, so the first call opens
        // one and drains it into the channel) but then rejected by the
        // full `mpsc` channel.
        let (tx, mut rx) = mpsc::channel(1);
        let mut handler = TxTagHandler::new(pool, seen).with_backlog_peer_limiter(limiter.clone());
        handler.backlog_tx = Some(tx);

        let tx1 = make_payment_txn(1, 1);
        handler.handle(conn1.message(&tx1)).await;
        assert_eq!(handler.backlog_dropped_count(), 0, "first message admitted");

        // Second message from the same peer: its 1-unit reservation is
        // already exhausted (msg1 consumed it), so ERL falls back to the
        // shared pool -- which has room and admits it -- but the `mpsc`
        // channel is still full since nothing has drained msg1 out of it
        // yet, so this message is dropped there instead.
        let tx2 = make_payment_txn(2, 2);
        handler.handle(conn1.message(&tx2)).await;
        assert_eq!(
            handler.backlog_dropped_count(),
            1,
            "second message dropped by the full mpsc channel"
        );

        // Drain the one item that did make it onto the queue.
        let queued = rx.try_recv().expect("first message reached the queue");
        assert_eq!(queued.group.sender, "1.host");

        // If the second message's capacity unit was correctly released
        // back on the full-queue drop (rather than leaked), a *third*
        // message from the same peer -- after freeing `mpsc` capacity by
        // draining the first item above -- must be admitted again rather
        // than immediately rejected by a starved reservation.
        let tx3 = make_payment_txn(3, 3);
        handler.handle(conn1.message(&tx3)).await;
        assert_eq!(
            handler.backlog_dropped_count(),
            1,
            "third message must be admitted once mpsc capacity is free again"
        );
    }

    /// The limiter comes before decoding, and a message that does not reach the
    /// queue for another reason gives its unit back.
    #[tokio::test]
    async fn the_peer_limiter_runs_before_decoding_and_keeps_no_unit() {
        let (pool, _calls) = make_pool();
        let limiter = Arc::new(TxBacklogPeerLimiter::new(1, 1, Duration::from_secs(10)));
        let (handler, rx) = make_peer_limited_handler(pool, limiter);
        let conn = Conn::new(1);
        let invalid = || {
            let mut msg = conn.message(&make_payment_txn(1, 1));
            msg.data = vec![0xc1];
            msg
        };
        for _ in 0..3 {
            let action = handler.handle(invalid()).await.action;
            assert_eq!(action, ForwardingPolicy::Disconnect);
        }
        assert_eq!(handler.backlog_dropped_count(), 0);
        handler.handle(conn.message(&make_payment_txn(1, 1))).await;
        assert_eq!(rx.len(), 1);
        // over its limit, the message is not looked at
        let action = handler.handle(invalid()).await.action;
        assert_eq!(action, ForwardingPolicy::Ignore);
        assert_eq!(handler.backlog_dropped_count(), 1);
    }

    /// go `TxBacklogAppRateLimitingCountERLDrops`.
    #[tokio::test]
    async fn the_app_limiter_counts_what_the_peer_limiter_drops_if_told_to() {
        for count in [false, true] {
            let (pool, _calls) = make_pool();
            let peers = Arc::new(TxBacklogPeerLimiter::new(1, 1, Duration::from_secs(3)));
            let window = Duration::from_secs(3);
            let apps = Arc::new(algo_pool::AppRateLimiter::new(100, 1, window));
            let (handler, _rx) = make_peer_limited_handler(pool, peers);
            let handler = handler
                .with_app_rate_limiter(apps.clone(), AppLimiterThresholds::new(1, 0))
                .with_app_limiter_counting_peer_drops(count);
            let conn = Conn::new(1);
            for (note, dropped) in [(1, 0), (2, 1)] {
                let mut call = make_payment_txn(1, note);
                call.txn.txn_type = TxnType::Appl;
                call.txn.application_id = 1;
                handler.handle(conn.message(&call)).await;
                assert_eq!(handler.backlog_dropped_count(), dropped);
            }
            assert_eq!(apps.len(), usize::from(count));
        }
    }

    /// go's `TestTxHandlerERLIPClient`.
    #[tokio::test]
    async fn connections_from_one_address_share_a_reservation() {
        let (pool, _calls) = make_pool();
        let limiter = Arc::new(TxBacklogPeerLimiter::new(10, 5, Duration::from_secs(100)));
        let (handler, rx) = make_peer_limited_handler(pool, limiter);
        let conns = [1, 2, 3, 1, 2].map(Conn::new);
        // the third address gets nothing
        for (i, queued) in [1, 2, 2, 3, 4].into_iter().enumerate() {
            let msg = conns[i].message(&make_payment_txn(1, i as u8));
            handler.handle(msg).await;
            assert_eq!(rx.len(), queued, "message {i}");
        }
    }

    /// go's `TestTxHandlerErlClientMapper`.
    #[tokio::test]
    async fn a_reservation_is_closed_with_the_last_connection_of_its_address() {
        let limiter = Arc::new(TxBacklogPeerLimiter::new(4, 2, Duration::from_secs(10)));
        let conns = [1, 1, 2].map(Conn::new);
        for conn in &conns {
            limiter.release_unserved(conn.admit(&limiter).unwrap());
        }
        let tracked = || {
            let state = limiter.lock();
            let count = |addr: u8| state.connections.get(&vec![addr; 4]).map(HashSet::len);
            (count(1), count(2), state.erl.shared_capacity_len())
        };
        assert_eq!(tracked(), (Some(2), Some(1), 0));
        conns[0].close().await;
        assert_eq!(tracked(), (Some(1), Some(1), 0));
        conns[1].close().await;
        assert_eq!(tracked(), (None, Some(1), 2));
        conns[2].close().await;
        assert_eq!(tracked(), (None, None, 4));
    }

    /// More addresses than reservations come and go one after another.
    #[tokio::test]
    async fn closed_connections_leave_no_reservation() {
        let (pool, _calls) = make_pool();
        let limiter = Arc::new(TxBacklogPeerLimiter::new(4, 2, Duration::from_secs(10)));
        let (handler, mut rx) = make_peer_limited_handler(pool, limiter.clone());
        for addr in 1..=10 {
            let conn = Conn::new(addr);
            handler
                .handle(conn.message(&make_payment_txn(addr, 0)))
                .await;
            assert_eq!(handler.backlog_dropped_count(), 0, "address {addr}");
            let item = rx.try_recv().expect("queued");
            limiter.release_and_serve(item.peer_guard.unwrap());
            conn.close().await;
        }
        assert_eq!(limiter.lock().erl.shared_capacity_len(), 4);
    }

    /// Messages that the connection's receive loop still had when it was closed.
    #[tokio::test]
    async fn a_message_handled_after_its_connection_closed_leaves_no_reservation() {
        let limiter = Arc::new(TxBacklogPeerLimiter::new(4, 2, Duration::from_secs(10)));
        for addr in 1..=10 {
            let conn = Conn::new(addr);
            conn.close().await;
            let unit = conn.admit(&limiter).expect("a unit of the shared capacity");
            limiter.release_and_serve(unit);
        }
        let state = limiter.lock();
        assert!(state.connections.is_empty());
        assert_eq!(state.erl.shared_capacity_len(), 4);
    }

    /// go's `TestTxHandlerAppRateLimiterERLEnabled`: both limiters are on, and
    /// the application limiter counts only once the backlog is congested.
    #[tokio::test]
    async fn app_rate_limiter_counts_behind_the_peer_limiter_once_congested() {
        let (pool, _calls) = make_pool();
        let peers = Arc::new(TxBacklogPeerLimiter::new(23, 20, Duration::from_secs(3)));
        let apps = Arc::new(algo_pool::AppRateLimiter::new(
            100,
            1,
            Duration::from_secs(3),
        ));
        let (handler, rx) = make_peer_limited_handler(pool, peers);
        let handler = handler.with_app_rate_limiter(apps.clone(), AppLimiterThresholds::new(3, 50));
        let conn = Conn::new(1);
        for (note, counted) in [(1, 0), (2, 0), (3, 1)] {
            let mut call = make_payment_txn(1, note);
            call.txn.txn_type = TxnType::Appl;
            call.txn.application_id = 1;
            handler.handle(conn.message(&call)).await;
            assert_eq!(rx.len(), usize::from(note));
            assert_eq!(apps.len(), counted, "message {note}");
        }
    }
}

/// go v5.1.2's relay limits and the pubsub entry point (issue #2809).
#[cfg(test)]
mod p2p_relay_tests {
    use super::app_rate_limiter_wiring_tests::{incoming, make_app_call_txn, make_pool};
    use super::*;
    use algo_types::TxnType;

    const LISTED: &str = "listed";
    const UNLISTED: &str = "unlisted";

    /// go's `testHybridRelayer`, recording what is relayed.
    #[derive(Default)]
    struct MockHybrid {
        relayed: Mutex<Vec<Vec<u8>>>,
        bridged: Mutex<Vec<Vec<u8>>>,
    }

    impl MockHybrid {
        fn counts(&self) -> (usize, usize) {
            (
                self.relayed.lock().unwrap().len(),
                self.bridged.lock().unwrap().len(),
            )
        }
    }

    #[async_trait]
    impl HybridRelayer for MockHybrid {
        async fn relay(&self, data: Vec<u8>, _except: &str) {
            self.relayed.lock().unwrap().push(data);
        }
        async fn bridge_p2p_to_ws(&self, data: Vec<u8>, _except: &str) {
            self.bridged.lock().unwrap().push(data);
        }
        fn is_unlisted_p2p_peer(&self, sender: &str) -> bool {
            sender == UNLISTED
        }
    }

    /// A handler of a hybrid node, over [`make_pool`].
    struct Hybrid {
        handler: Arc<TxTagHandler>,
        net: Arc<MockHybrid>,
        counters: Arc<P2pRelayCounters>,
        pool: Arc<TransactionPool>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    fn hybrid(build: impl FnOnce(TxTagHandler) -> TxTagHandler) -> Hybrid {
        let (pool, fail) = make_pool();
        let handler = build(TxTagHandler::new(
            pool.clone(),
            Arc::new(SeenTxCache::new(1024)),
        ));
        let net = Arc::new(MockHybrid::default());
        let counters = Arc::new(P2pRelayCounters::default());
        let target = handler.relay_target();
        assert!(target
            .set(TxRelay::Hybrid {
                net: net.clone(),
                limiter: Some(P2pBridgeLimiter::new()),
                counters: counters.clone(),
            })
            .is_ok());
        Hybrid {
            handler: Arc::new(handler),
            net,
            counters,
            pool,
            fail,
        }
    }

    impl Hybrid {
        /// Deliver a group over pubsub.
        async fn publish(&self, group: &[SignedTransaction], sender: &str) -> ForwardingPolicy {
            let validator = TxTopicValidator(self.handler.clone());
            let msg = incoming(group, sender);
            let validated = validator.validate(&msg).await.expect("validated");
            validator.handle(msg, validated).await.action
        }

        fn has(&self, tx: &SignedTransaction) -> bool {
            self.pool
                .pending_tx_ids()
                .contains(&compute_txn_id(&tx.txn))
        }
    }

    /// go's `TestTxHandlerAppLimiterP2PBacklogThreshold`.
    #[test]
    fn app_limiter_pubsub_backlog_threshold() {
        let backlog = algo_config::Local::default().tx_backlog_size;
        for pct in [10, 0] {
            let got = AppLimiterThresholds::new(backlog as usize, pct);
            let gossip = backlog as usize * pct as usize / 100;
            assert_eq!(got.gossip, gossip);
            assert_eq!(got.pubsub, gossip.min(backlog as usize / 100));
            // At most 1024 pubsub messages are validated at once, so they can
            // exceed the threshold only if it is below that.
            assert!(got.pubsub < 1024);
        }
    }

    /// go's `TestTxHandlerP2PRelayAllowedCounts`.
    #[test]
    fn p2p_relay_allowed_counts_only_app_calls_of_unlisted_peers() {
        let app = [make_app_call_txn(11, 1)];
        let mut pay = make_app_call_txn(0, 1);
        pay.txn.txn_type = TxnType::Pay;
        let pay = [pay];
        let counters = Arc::new(P2pRelayCounters::default());
        let mut relay = TxRelay::Hybrid {
            net: Arc::new(MockHybrid::default()),
            limiter: Some(P2pBridgeLimiter::new()),
            counters: counters.clone(),
        };
        let tracked = |relay: &TxRelay| match relay {
            TxRelay::Hybrid {
                limiter: Some(l), ..
            } => l.tracked(),
            _ => unreachable!(),
        };

        // groups from a relay in the relay list are not counted, nor is a group
        // without an application call
        assert!(relay.p2p_relay_allowed(&app, LISTED, &[1]));
        assert!(relay.p2p_relay_allowed(&pay, UNLISTED, &[2]));
        assert_eq!(tracked(&relay), (0, 0));
        assert_eq!(counters.counts(), (0, 0, 0));

        // a group with an application call from an unlisted peer is counted per
        // application and address, and per sender
        assert!(relay.p2p_relay_allowed(&app, UNLISTED, &[2]));
        assert_eq!(tracked(&relay), (1, 1));
        assert_eq!(counters.counts(), (1, 0, 0));

        // without a limiter nothing is counted
        if let TxRelay::Hybrid { limiter, .. } = &mut relay {
            *limiter = None;
        }
        assert!(relay.p2p_relay_allowed(&app, UNLISTED, &[2]));
        assert_eq!(counters.counts(), (1, 0, 0));
    }

    /// An accepted pubsub message is bridged to the WebSocket peers only, since
    /// pubsub forwards it to the P2P peers; a gossip message goes to both.
    #[tokio::test]
    async fn accepted_group_reaches_the_other_network_once() {
        for queued in [false, true] {
            let h = hybrid(|h| if queued { h.with_backlog_queue(8) } else { h });
            let tx = make_app_call_txn(7, 1);
            let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
            assert_eq!(got, ForwardingPolicy::Accept);
            // the verdict is known only after the pool has the group
            assert!(h.has(&tx));
            assert_eq!(h.net.counts(), (0, 1));
            assert_eq!(h.net.bridged.lock().unwrap()[0], incoming(&[tx], "").data);
        }

        let h = hybrid(|h| h);
        let msg = incoming(&[make_app_call_txn(7, 2)], LISTED);
        h.handler.handle(msg).await;
        assert_eq!(h.net.counts(), (1, 0));
    }

    /// A group over the limits stays in the pool, but this node neither bridges
    /// it nor lets pubsub forward it.
    #[tokio::test]
    async fn group_over_the_relay_limits_is_kept_but_not_forwarded() {
        // The limits count per window of the wall clock, and the next window has
        // room again: do not start near the end of one.
        let window = algo_pool::p2p_bridge_limiter::P2P_BRIDGE_WINDOW.as_nanos();
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let left = window - now % window;
        if left < window / 2 {
            tokio::time::sleep(Duration::from_nanos(left as u64)).await;
        }

        let h = hybrid(|h| h);
        let app_call = |note: usize| {
            let mut tx = make_app_call_txn(7, 0);
            tx.txn.note = serde_bytes::ByteBuf::from(note.to_le_bytes().to_vec());
            tx
        };
        let mut accepted = 0;
        let refused = loop {
            let tx = app_call(accepted);
            match h.publish(std::slice::from_ref(&tx), UNLISTED).await {
                ForwardingPolicy::Accept => accepted += 1,
                other => {
                    assert_eq!(other, ForwardingPolicy::Ignore);
                    break tx;
                }
            }
            assert!(accepted < 1000, "the limits were never reached");
        };
        assert!(h.has(&refused));
        assert_eq!(h.net.counts(), (0, accepted));
        // all groups have one sender, whose limit is the lower one
        assert_eq!(h.counters.counts(), (accepted as u64, 0, 1));

        // the limits hold for a gossip stream of the same peer too
        let tx = app_call(1001);
        let msg = incoming(std::slice::from_ref(&tx), UNLISTED);
        h.handler.handle(msg).await;
        assert!(h.has(&tx));
        assert_eq!(h.net.counts(), (0, accepted));
        assert_eq!(h.counters.counts(), (accepted as u64, 0, 2));

        // and not for a relay in the relay list
        let got = h.publish(&[app_call(1002)], LISTED).await;
        assert_eq!(got, ForwardingPolicy::Accept);
        assert_eq!(h.net.counts(), (0, accepted + 1));
    }

    /// What pubsub does with a message that is not accepted (go
    /// `validateIncomingTxMessage`).
    #[tokio::test]
    async fn refused_pubsub_messages_are_not_forwarded() {
        let h = hybrid(|h| h.with_canonical_cache(Arc::new(SeenTxCache::new(1024))));
        let tx = make_app_call_txn(7, 1);

        // not decodable
        let mut msg = incoming(std::slice::from_ref(&tx), LISTED);
        msg.data.truncate(5);
        let got = h.handler.process(msg, true).await.action;
        assert_eq!(got, ForwardingPolicy::Disconnect);

        // refused by the pool
        h.fail.store(true, Ordering::SeqCst);
        let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
        assert_eq!(got, ForwardingPolicy::Ignore);

        // already handled
        h.fail.store(false, Ordering::SeqCst);
        let tx = make_app_call_txn(7, 2);
        let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
        assert_eq!(got, ForwardingPolicy::Accept);
        let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
        assert_eq!(got, ForwardingPolicy::Ignore);
        assert_eq!(h.net.counts(), (0, 1));
    }

    /// Nothing waits for a pubsub message that the backlog had no room for, and
    /// it can be sent again.
    #[tokio::test]
    async fn pubsub_message_over_the_backlog_bound_is_ignored() {
        let cache = Arc::new(SeenTxCache::new(1024));
        let h = hybrid(|h| {
            h.with_canonical_cache(cache.clone())
                .with_backlog_max_bytes(1)
                .with_backlog_queue(8)
        });
        let tx = make_app_call_txn(7, 1);
        let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
        assert_eq!(got, ForwardingPolicy::Ignore);
        assert_eq!(h.handler.backlog_dropped_count(), 1);
        assert!(!cache.contains(&canonical_group_digest(&[tx])));
    }

    /// Pubsub messages are compared with their own threshold.
    #[tokio::test]
    async fn app_limiter_uses_the_threshold_of_the_transport() {
        for (pubsub, admitted) in [(true, false), (false, true)] {
            let h = hybrid(|h| {
                let limiter = Arc::new(AppRateLimiter::new(1024, 0, Duration::from_secs(10)));
                let thresholds = AppLimiterThresholds {
                    gossip: 5,
                    pubsub: 1,
                };
                let mut h = h.with_app_rate_limiter(limiter, thresholds);
                h.backlog_len_in_test = 3;
                h
            });
            // the first group of an application is always admitted
            let msg = |note| incoming(&[make_app_call_txn(7, note)], LISTED);
            h.handler.process(msg(1), pubsub).await;
            h.handler.process(msg(2), pubsub).await;
            assert!(h.has(&make_app_call_txn(7, 1)));
            assert_eq!(h.has(&make_app_call_txn(7, 2)), admitted, "{pubsub}");
        }
    }

    /// go's `TestTxHandlerAppLimiter_NotPenalizeOutgoing`: a group that the pool
    /// refuses counts against its application, but not if it came over a
    /// connection that this node opened. With and without the backlog queue,
    /// whose worker must have the limiter as well.
    #[tokio::test]
    async fn refused_group_from_an_outgoing_connection_is_not_penalized() {
        for queued in [false, true] {
            let limiter = Arc::new(AppRateLimiter::new(1024, 100, Duration::from_secs(10)));
            let h = hybrid(|h| {
                let h = h.with_app_rate_limiter(limiter.clone(), AppLimiterThresholds::default());
                if queued {
                    h.with_backlog_queue(8)
                } else {
                    h
                }
            });
            h.fail.store(true, Ordering::SeqCst);
            for (note, outgoing) in [(1, true), (2, false)] {
                let msg = incoming(&[make_app_call_txn(1, note)], LISTED).with_outgoing(outgoing);
                // pubsub, so that the outcome is known on return
                let got = h.handler.process(msg, true).await.action;
                assert_eq!(got, ForwardingPolicy::Ignore);
                assert_eq!(limiter.is_empty(), outgoing, "outgoing {outgoing}");
            }
        }
    }

    /// A copy with another encoding is refused before the canonical form is
    /// recorded, so it cannot keep the genuine message out.
    #[tokio::test]
    async fn non_canonical_copy_does_not_block_the_canonical_message() {
        let h = hybrid(|h| h.with_canonical_cache(Arc::new(SeenTxCache::new(1024))));
        let tx = make_app_call_txn(7, 1);
        let mut copy = incoming(std::slice::from_ref(&tx), LISTED);
        copy.data = rmp_serde::to_vec_named(&tx).unwrap();
        assert_ne!(copy.data, incoming(std::slice::from_ref(&tx), LISTED).data);
        let got = h.handler.process(copy, true).await.action;
        assert_eq!(got, ForwardingPolicy::Disconnect);
        let got = h.publish(std::slice::from_ref(&tx), LISTED).await;
        assert_eq!(got, ForwardingPolicy::Accept);
    }
}
