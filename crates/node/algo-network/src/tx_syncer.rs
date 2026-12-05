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

//! Transaction synchronizer (`TxSyncer`) — skeleton.
//!
//! Mirrors [`go-algorand/rpcs/txSyncer.go`][go-src] (v4.6.0-stable).
//! A background task ticks at a configurable interval, samples a peer, and
//! asks it for transactions missing from the local pool. Accepted transaction
//! groups are forwarded to a [`SolicitedTxHandler`] which (once TASK-69 lands)
//! will submit them to `algo-pool::TransactionPool`.
//!
//! ## Scope
//!
//! This module is the PR-1 skeleton landed under
//! [PLAN-33 · P2P & Gossip Completion]. It intentionally ships:
//!
//! - State machine: [`TxSyncer`], start/stop lifecycle, [`sync_round`].
//! - Peer / pool / handler abstractions ([`TxSyncPeerClient`], [`PeerSource`],
//!   [`PendingTxAggregate`], [`SolicitedTxHandler`]).
//! - A bounded FIFO LRU ([`SeenTxCache`]) for deduping incoming tx IDs — used
//!   by the follow-up tasks (TASK-69 TX-tag handler, TASK-70 broadcast path).
//! - Unit tests exercising `sync_round` against mock peers and validating the
//!   LRU dedup / eviction semantics.
//!
//! The skeleton intentionally does **not** yet:
//!
//! - Register a TX-tag handler on the gossip node (TASK-69).
//! - Broadcast local transactions on pool acceptance (TASK-70).
//! - Negotiate the bloom-filter wire protocol that Go's HTTP `TxSync` uses.
//!   The `pending` argument is passed to the peer client as a plain slice;
//!   the wire format is an implementation detail of the peer client and
//!   lands with the TX-tag work.
//!
//! [go-src]: https://github.com/algorand/go-algorand/blob/rel/stable/rpcs/txSyncer.go
//! [PLAN-33 · P2P & Gossip Completion]: #

use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{select, task::JoinHandle, time};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use algo_types::{Digest, SignedTransaction};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the transaction synchronizer.
///
/// Defaults mirror `go-algorand/config/local_defaults.go`:
/// `TxSyncIntervalSeconds = 60`, `TxSyncTimeoutSeconds = 30`,
/// `TxSyncServeResponseSize = 1_000_000`.
#[derive(Debug, Clone)]
pub struct TxSyncerConfig {
    /// Interval between sync rounds.
    pub sync_interval: Duration,
    /// Per-round request timeout.
    pub sync_timeout: Duration,
    /// Capacity of the recently-seen txid LRU.
    pub seen_cache_size: usize,
    /// Interval at which the recently-seen txid cache rotates its
    /// generations in the background, bounding how long a stale entry
    /// can survive when traffic is too low to ever hit `seen_cache_size`.
    ///
    /// Mirrors go's `txSaltedCache.Start(ctx, 60*time.Second)`
    /// (`data/txHandler.go`), which hardcodes a 60-second refresh for its
    /// salted dup-detection cache rather than exposing it in
    /// `config.json` — kept the same way here rather than as a new
    /// `algo_config::NodeConfig` field. See [`SeenTxCache::rotate`].
    pub seen_cache_rotate_interval: Duration,
    /// Server-side cap on response size (bytes). Surfaced here so the
    /// skeleton owns the full configuration surface; enforced by the
    /// tx-service endpoint when it lands.
    pub server_response_size: usize,
    /// Total concurrent `POST .../txsync` requests this node will service
    /// across all peers before applying fairness-preserving backpressure.
    ///
    /// This is **not** a go-algorand config.json field — go has no
    /// equivalent because its tx-sync path is push-based (see
    /// `crate::tx_sync_service::TxSyncPeerLimiter`'s doc comment for the
    /// full design rationale from issues #821/#860); this is an
    /// algod-rust-only pull-side servicing-fairness knob, deliberately
    /// kept out of `algo_config::NodeConfig` so it never shows up in a
    /// go-parity config-field audit as a spurious extra field.
    pub server_max_concurrent_requests: usize,
    /// Guaranteed concurrent `POST .../txsync` requests reserved per
    /// requesting peer (by source IP) out of
    /// `server_max_concurrent_requests`, so a single peer issuing many
    /// pull requests cannot starve another peer's already-reserved share
    /// of this node's servicing capacity. See
    /// `crate::tx_sync_service::TxSyncPeerLimiter`.
    pub server_capacity_per_peer: usize,
}

impl Default for TxSyncerConfig {
    fn default() -> Self {
        Self {
            sync_interval: Duration::from_secs(60),
            sync_timeout: Duration::from_secs(30),
            seen_cache_size: 100_000,
            seen_cache_rotate_interval: Duration::from_secs(60),
            server_response_size: 1_000_000,
            server_max_concurrent_requests: 64,
            server_capacity_per_peer: 4,
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors raised during a sync round.
#[derive(Debug, thiserror::Error)]
pub enum TxSyncError {
    /// The peer returned an error.
    #[error("peer {peer} sync failed: {message}")]
    Peer {
        /// Remote address of the peer (for logs).
        peer: String,
        /// Underlying error message.
        message: String,
    },

    /// The peer did not respond before `sync_timeout` elapsed.
    #[error("peer {peer} sync timed out after {elapsed:?}")]
    Timeout {
        /// Remote address of the peer.
        peer: String,
        /// The configured timeout that elapsed.
        elapsed: Duration,
    },

    /// The [`SolicitedTxHandler`] rejected a transaction group.
    #[error("handler rejected transaction group: {0}")]
    Handler(String),

    /// The peer returned a transaction group in which every txid was
    /// already present in the pending set we told it (via the request's
    /// Bloom filter) that we held.
    ///
    /// Mirrors go's `TxSyncer.syncFromClient` defense
    /// (`rpcs/txSyncer.go`): a well-behaved peer never echoes back a
    /// group we explicitly said we already have, so a group that's
    /// *entirely* covered by our own pending set indicates the peer is
    /// either misbehaving or adversarial (wastefully or maliciously
    /// re-sending known transactions). go closes the connection and
    /// aborts the round with an error; algod-rust has no persistent
    /// per-peer connection to close (a fresh [`HttpSync`] client is built
    /// per round — see `tx_sync_client`'s module doc), so surfacing this
    /// as an error here achieves the same "stop trusting this peer for
    /// the round" effect: the round aborts without forwarding the
    /// offending group (or any group after it in the same response) to
    /// the handler, while the syncer loop's existing
    /// log-and-continue-next-tick handling (see [`TxSyncer::start`])
    /// keeps the loop itself alive.
    ///
    /// [`HttpSync`]: crate::tx_sync_client::HttpTxSyncClient
    #[error("peer {peer} sent a transaction group that was entirely included in the bloom filter")]
    AlreadyKnownGroup {
        /// Remote address of the offending peer (for logs).
        peer: String,
    },
}

// ---------------------------------------------------------------------------
// Peer abstraction
// ---------------------------------------------------------------------------

/// A peer-level client for fetching missing transactions.
///
/// Mirrors Go's `TxSyncClient` interface. One method fetches transaction
/// groups that the peer believes we are missing; the `pending` argument
/// describes what we already hold.
#[async_trait]
pub trait TxSyncPeerClient: Send + Sync {
    /// Remote address, used only for logging / error reporting.
    fn address(&self) -> String;

    /// Ask the peer for transaction groups missing from `pending`.
    ///
    /// The production implementation will encode `pending` as a bloom
    /// filter on the wire (see `go-algorand/rpcs/txService.go`). The
    /// skeleton hands through the slice as-is; the peer client is
    /// responsible for framing.
    ///
    /// Must respect `timeout` — implementations that can't honour the
    /// deadline must return [`TxSyncError::Timeout`].
    async fn sync(
        &self,
        pending: &[Digest],
        timeout: Duration,
    ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError>;
}

/// A source of peers that can participate in a sync round.
///
/// Production implementations wrap `GossipNode::get_peers(PeersConnectedOut)`
/// and randomly sample one peer per round (matching Go's
/// `TxSyncer.syncFromClient` selection).
pub trait PeerSource: Send + Sync {
    /// Return a peer client to sync against, or `None` if no peers are ready.
    ///
    /// Returning `None` causes the round to be a no-op — the next tick will
    /// try again.
    fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>>;
}

// ---------------------------------------------------------------------------
// Pool / handler abstractions
// ---------------------------------------------------------------------------

/// Read-only view of the pool's current pending txids.
///
/// Mirrors Go's `PendingTxAggregate` interface. Kept narrow on purpose so
/// the syncer does not pull the concrete `TransactionPool` as a generic
/// parameter — tests can supply a trivial fake.
pub trait PendingTxAggregate: Send + Sync {
    /// Snapshot of every pending txid currently held by the pool.
    fn pending_tx_ids(&self) -> Vec<Digest>;
}

/// Handler invoked for each transaction group accepted from a peer.
///
/// Production wiring (TASK-69) funnels groups into
/// `algo-pool::TransactionPool::remember`. The default
/// [`NoOpSolicitedTxHandler`] exists to let TASK-68 land without dragging
/// that wiring along — callers not yet on TASK-69 use it to keep the
/// compile-time type parameter satisfied.
#[async_trait]
pub trait SolicitedTxHandler: Send + Sync {
    /// Handle one transaction group returned by a peer.
    ///
    /// Errors are logged and do not propagate up the sync loop — they
    /// affect only the current round.
    async fn handle(&self, txgroup: Vec<SignedTransaction>) -> Result<(), TxSyncError>;
}

/// Default handler that drops every group. Replaced by TASK-69.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpSolicitedTxHandler;

#[async_trait]
impl SolicitedTxHandler for NoOpSolicitedTxHandler {
    async fn handle(&self, _txgroup: Vec<SignedTransaction>) -> Result<(), TxSyncError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Seen-hash LRU
// ---------------------------------------------------------------------------

/// Bounded, generation-rotating cache of recently-seen incoming txids.
///
/// Used by the follow-up TX-tag handler (TASK-69) and local-broadcast
/// path (TASK-70) to reject duplicate txids cheaply without round-tripping
/// to the pool. Clonable via `Arc` — every caller sees the same cache.
///
/// Mirrors the two-generation design of go's `digestCache`/`txSaltedCache`
/// (`data/txDupCache.go`): a `cur` generation that new entries are
/// inserted into and a `prev` generation that is only ever read from.
/// Reaching `capacity` in `cur` rotates `cur` into `prev` (dropping the
/// previous `prev` outright) and starts a fresh, empty `cur` — so an
/// entry is guaranteed visible for at least one full generation and
/// guaranteed gone after two, i.e. the cache holds between `capacity` and
/// `2 * capacity` entries at any moment. This is a deliberate looser bound
/// than the old strict "exactly the `capacity` most recent" FIFO: it is
/// what lets [`rotate`](Self::rotate) be called on a fixed wall-clock
/// schedule (see [`TxSyncer::start`]) *independently* of insertion volume
/// and still bound worst-case memory the same way go's does, instead of
/// depending entirely on traffic to trigger eviction.
///
/// algod-rust keys this cache by the transaction's own [`Digest`]
/// directly rather than go's `blake2b(msg || salt)` scheme — go hashes
/// arbitrary-length raw gossip bytes down to a fixed-size digest and
/// rotates the salt so a peer can't precompute colliding inputs across
/// node restarts/long uptimes; algod-rust never hashes raw bytes here; a
/// txid is already a fixed-size, collision-resistant digest, so there is
/// no raw-bytes-to-hash step for a salt to protect. The rotation
/// (schedule + manual) is ported for its actual purpose per the issue
/// this addresses — bounding memory growth and stale-entry lifetime over
/// long uptimes — without a salt this cache has no use for.
pub struct SeenTxCache {
    capacity: usize,
    inner: Mutex<SeenTxCacheInner>,
}

struct SeenTxCacheInner {
    /// Generation new entries are inserted into.
    cur: HashSet<Digest>,
    /// Previous generation — read-only until the next rotation drops it.
    prev: HashSet<Digest>,
}

impl SeenTxCache {
    /// Create a cache that retains between `capacity` and `2 * capacity`
    /// txids.
    ///
    /// `capacity == 0` is treated as `1` — a zero-capacity cache would be a
    /// silent footgun for callers who pass an unset config value.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            inner: Mutex::new(SeenTxCacheInner {
                cur: HashSet::with_capacity(capacity),
                prev: HashSet::new(),
            }),
        }
    }

    /// Record `txid` as seen.
    ///
    /// Returns `true` if this is the first time we've seen the txid since
    /// it was last evicted, or `false` if it was already present.
    pub fn insert(&self, txid: Digest) -> bool {
        let mut g = self.inner.lock().expect("SeenTxCache mutex poisoned");
        if g.cur.contains(&txid) || g.prev.contains(&txid) {
            return false;
        }
        if g.cur.len() >= self.capacity {
            Self::rotate_locked(&mut g, self.capacity);
        }
        g.cur.insert(txid);
        true
    }

    /// Returns `true` if `txid` is currently in the cache.
    #[must_use]
    pub fn contains(&self, txid: &Digest) -> bool {
        let g = self.inner.lock().expect("SeenTxCache mutex poisoned");
        g.cur.contains(txid) || g.prev.contains(txid)
    }

    /// Remove `txid` from the cache, from either generation, if present.
    ///
    /// Mirrors go-algorand's `TxHandler.deleteFromCaches` (`data/txHandler.go`):
    /// used to roll back an eagerly-inserted entry when a later admission
    /// step drops the message anyway (e.g. a full backlog queue — issue
    /// #1096), so a legitimately-dropped message isn't permanently
    /// poisoned as "seen" and can be resubmitted once there's room.
    pub fn remove(&self, txid: &Digest) {
        let mut g = self.inner.lock().expect("SeenTxCache mutex poisoned");
        g.cur.remove(txid);
        g.prev.remove(txid);
    }

    /// Current number of entries across both generations.
    #[must_use]
    pub fn len(&self) -> usize {
        let g = self.inner.lock().expect("SeenTxCache mutex poisoned");
        g.cur.len() + g.prev.len()
    }

    /// Returns `true` if the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured per-generation capacity. The cache as a whole retains up
    /// to `2 * capacity()` entries between rotations.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Rotate generations now: `prev` is discarded, `cur` becomes the new
    /// `prev`, and a fresh empty `cur` is installed.
    ///
    /// This is the manual counterpart to the scheduled rotation
    /// [`TxSyncer::start`] runs on `TxSyncerConfig::seen_cache_rotate_interval`
    /// — mirrors go's `txSaltedCache.Remix` (`data/txHandler.go`'s
    /// on-demand rotation call), which the same production code path also
    /// invokes on a fixed schedule via `salter`.
    pub fn rotate(&self) {
        let mut g = self.inner.lock().expect("SeenTxCache mutex poisoned");
        Self::rotate_locked(&mut g, self.capacity);
    }

    /// Locked rotation step shared by capacity-triggered and manual/
    /// scheduled rotation. Caller holds `self.inner`'s lock.
    fn rotate_locked(g: &mut SeenTxCacheInner, capacity: usize) {
        g.prev = std::mem::replace(&mut g.cur, HashSet::with_capacity(capacity));
    }
}

impl fmt::Debug for SeenTxCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeenTxCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TxSyncer
// ---------------------------------------------------------------------------

/// Background transaction synchronizer.
///
/// Call [`TxSyncer::start`] to spawn the sync loop; [`TxSyncer::stop`] to
/// cancel it. `start`/`stop` are idempotent — calling twice is a no-op.
///
/// The struct holds [`Arc`] references to its collaborators so the spawned
/// Tokio task can own its own copies independently of the caller.
/// Lifecycle state held under a single mutex.
///
/// `cancel` and `task` must be kept in sync — the token inside `cancel` is
/// always the one wired into the task in `task`. Updating them atomically
/// prevents `start`/`stop` interleavings from handing one call a cancelled
/// token while another call holds the fresh task handle.
struct TxSyncerLifecycle {
    /// Cancellation token for the currently-running task (or a stale token
    /// left over from the last `stop()` — `start()` replaces it before
    /// spawning).
    cancel: CancellationToken,
    /// Join handle for the currently-running task, if any.
    task: Option<JoinHandle<()>>,
}

pub struct TxSyncer {
    config: TxSyncerConfig,
    pool: Arc<dyn PendingTxAggregate>,
    peer_source: Arc<dyn PeerSource>,
    handler: Arc<dyn SolicitedTxHandler>,
    seen: Arc<SeenTxCache>,
    /// Combined lifecycle state: cancellation token + running task handle.
    ///
    /// A single mutex is used (rather than separate locks for `cancel` and
    /// `task`) so that any `start`/`stop` pair observes them atomically —
    /// otherwise two concurrent `stop()` calls bracketing a `start()` can
    /// take the handle of a freshly-spawned task while leaving its token
    /// un-cancelled, which hangs the caller that awaits it.
    lifecycle: Mutex<TxSyncerLifecycle>,
}

impl fmt::Debug for TxSyncer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let running = self
            .lifecycle
            .lock()
            .map(|g| g.task.is_some())
            .unwrap_or(false);
        f.debug_struct("TxSyncer")
            .field("config", &self.config)
            .field("seen_cache", &*self.seen)
            .field("running", &running)
            .finish()
    }
}

impl TxSyncer {
    /// Build a new syncer. The loop is not running until [`start`](Self::start)
    /// is called.
    #[must_use]
    pub fn new(
        config: TxSyncerConfig,
        pool: Arc<dyn PendingTxAggregate>,
        peer_source: Arc<dyn PeerSource>,
        handler: Arc<dyn SolicitedTxHandler>,
    ) -> Self {
        let seen = Arc::new(SeenTxCache::new(config.seen_cache_size));
        Self {
            config,
            pool,
            peer_source,
            handler,
            seen,
            lifecycle: Mutex::new(TxSyncerLifecycle {
                cancel: CancellationToken::new(),
                task: None,
            }),
        }
    }

    /// Shared seen-hash cache.
    ///
    /// The TX-tag handler (TASK-69) and the local-broadcast path (TASK-70)
    /// clone this `Arc` to dedupe their hot paths without re-walking the
    /// pool.
    #[must_use]
    pub fn seen_cache(&self) -> Arc<SeenTxCache> {
        self.seen.clone()
    }

    /// Snapshot of the active configuration.
    #[must_use]
    pub fn config(&self) -> &TxSyncerConfig {
        &self.config
    }

    /// Start the background sync loop.
    ///
    /// Idempotent: calling `start()` while already running is a no-op and
    /// does not double-spawn the task.
    ///
    /// If the previous token has been cancelled (typical after a
    /// `stop()`), install a fresh one so the new task is not born
    /// already-cancelled.
    pub fn start(&self) {
        self.start_after(std::future::ready(()));
    }

    /// [`Self::start`], but no sync round runs before `can_start` completes:
    /// go's `TxSyncer.Start(canStart)` (`rpcs/txSyncer.go:73-95`), which the
    /// node calls with the catchup service's `InitialSyncDone`
    /// (`node/node.go:425`, issue #2732). The first round runs one
    /// `sync_interval` after that. The seen-cache rotation is not gated: in go
    /// it belongs to the transaction handler.
    pub fn start_after<F>(&self, can_start: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut state = self
            .lifecycle
            .lock()
            .expect("TxSyncer.lifecycle mutex poisoned");
        if state.task.is_some() {
            return;
        }

        // Replace a stale (cancelled) token so the new task is not born
        // already-cancelled.
        if state.cancel.is_cancelled() {
            state.cancel = CancellationToken::new();
        }
        let cancel = state.cancel.clone();

        let config = self.config.clone();
        let pool = self.pool.clone();
        let peer_source = self.peer_source.clone();
        let handler = self.handler.clone();
        let seen = self.seen.clone();

        // Defensive clamp: `tokio::time::interval` panics on a zero
        // duration. A bad config should degrade to "effectively busy"
        // rather than crash the sync loop on startup.
        let tick_interval = config.sync_interval.max(MIN_TICK_INTERVAL);
        let rotate_interval = config.seen_cache_rotate_interval.max(MIN_TICK_INTERVAL);

        let task = tokio::spawn(async move {
            debug!(
                interval = ?tick_interval,
                timeout = ?config.sync_timeout,
                rotate_interval = ?rotate_interval,
                "TxSyncer loop started",
            );
            let mut ticker = time::interval(tick_interval);
            // Match Go's `time.After` semantics: wait a full interval before
            // the first sync round.
            ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
            // The first `tick()` from `interval` fires immediately; consume
            // it so our first *real* round waits the full `sync_interval`.
            ticker.tick().await;

            // Scheduled seen-cache rotation — mirrors go's `txSaltedCache`
            // `salter` goroutine (`data/txHandler.go`), which rotates the
            // dup-detection cache on a fixed wall-clock schedule
            // independently of the (unrelated) sync-round ticker above.
            let mut rotate_ticker = time::interval(rotate_interval);
            rotate_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
            rotate_ticker.tick().await;

            // go: `select { case <-ctx.Done(): return; case <-canStart: }`
            // before the sync loop (`rpcs/txSyncer.go:79-83`).
            let mut can_start = std::pin::pin!(can_start);
            let mut started = false;

            loop {
                select! {
                    biased;
                    () = cancel.cancelled() => {
                        debug!("TxSyncer loop cancelled");
                        return;
                    }
                    () = &mut can_start, if !started => {
                        started = true;
                        // The first round waits a full interval from here.
                        ticker.reset();
                    }
                    _ = rotate_ticker.tick() => {
                        seen.rotate();
                        debug!("TxSyncer seen-cache rotated (scheduled)");
                    }
                    _ = ticker.tick(), if started => {
                        // Race the sync round against cancellation too.
                        // Otherwise `stop()` can stall up to the peer's
                        // full `sync_timeout` (30 s by default) waiting
                        // for an in-flight `peer.sync(...)` to return,
                        // or even longer for a misbehaving peer.
                        //
                        // Dropping the round's future cancels any
                        // in-flight peer I/O via standard Tokio future
                        // cancellation semantics.
                        select! {
                            biased;
                            () = cancel.cancelled() => {
                                debug!("TxSyncer loop cancelled mid-round");
                                return;
                            }
                            res = sync_round(
                                &config,
                                pool.as_ref(),
                                peer_source.as_ref(),
                                handler.as_ref(),
                            ) => {
                                if let Err(e) = res {
                                    warn!(error = %e, "TxSyncer sync round failed");
                                }
                            }
                        }
                        // go waits `time.After(syncInterval)` from the end of
                        // the round (`rpcs/txSyncer.go:84-92`, issue #2735).
                        ticker.reset();
                    }
                }
            }
        });
        state.task = Some(task);
    }

    /// Stop the background sync loop and await its termination.
    ///
    /// Idempotent. The cancel-signal and handle-extraction happen under a
    /// single lock so a concurrent `start()` cannot swap the handle out
    /// from under us after we cancel — which would otherwise leave us
    /// awaiting a *new* task whose token we never signalled.
    ///
    /// The cancelled token is left in place; the next call to
    /// [`start`](Self::start) will replace it with a fresh one, so syncing
    /// can be resumed.
    pub async fn stop(&self) {
        let handle = {
            let mut state = self
                .lifecycle
                .lock()
                .expect("TxSyncer.lifecycle mutex poisoned");
            state.cancel.cancel();
            state.task.take()
        };
        if let Some(h) = handle {
            let _ = h.await;
        }
    }

    /// Is the background task currently running?
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.lifecycle
            .lock()
            .map(|g| g.task.is_some())
            .unwrap_or(false)
    }
}

/// Floor for the sync-loop tick interval.
///
/// `tokio::time::interval` panics on a zero duration; clamping to 1 ms
/// turns a misconfigured `TxSyncerConfig::sync_interval == 0` into a
/// "tight-ish loop" instead of a startup crash. Matches the defensive
/// posture of [`SeenTxCache::new`] for `seen_cache_size == 0`.
const MIN_TICK_INTERVAL: Duration = Duration::from_millis(1);

/// One cycle of the sync loop.
///
/// Sample a peer, ask it for groups missing from `pool`, and feed each
/// returned group to `handler`. Exposed at module scope so tests can
/// exercise the round without involving timers or spawning tasks.
///
/// Returns `Ok(())` both when a round completes successfully and when no
/// peer was available — the latter is the typical state on a freshly
/// connected node and should not be surfaced as an error.
pub async fn sync_round(
    config: &TxSyncerConfig,
    pool: &dyn PendingTxAggregate,
    peer_source: &dyn PeerSource,
    handler: &dyn SolicitedTxHandler,
) -> Result<(), TxSyncError> {
    let Some(peer) = peer_source.sample_peer() else {
        debug!("TxSyncer.sync_round: no peer available");
        return Ok(());
    };

    let pending = pool.pending_tx_ids();
    debug!(
        peer = %peer.address(),
        pending = pending.len(),
        "TxSyncer.sync_round",
    );

    let groups = peer.sync(&pending, config.sync_timeout).await?;

    // Misbehaving/malicious-peer defense, ported from go's
    // `TxSyncer.syncFromClient` (`rpcs/txSyncer.go`, see issue #801).
    //
    // go re-tests every returned txid against the very Bloom filter it
    // sent the peer, then (only on a filter hit, to avoid building the
    // map on the common all-miss path) confirms membership against the
    // exact pending-id set to rule out an honest false positive; a group
    // rejects only when *every* txid in it is confirmed pending.
    //
    // A Bloom filter has no false negatives for the elements it was
    // built from (`Filter::set`/`Filter::test` use the same hash
    // functions), so `filter.test(x)` is guaranteed `true` for every
    // `x` actually in `pending`, and for any `x` not in `pending` the
    // subsequent exact-map check always excludes it regardless of
    // whether the filter test was a hit or a false positive. The net
    // effect go's two-step check computes is therefore exactly "is this
    // txid in our own pending set" — the filter step is a performance
    // optimization (skip the hashmap build unless the cheap probabilistic
    // test already suggests a hit), not a source of additional true
    // positives. `sync_round` already holds the exact `pending` list (the
    // same one passed into `peer.sync` to build the wire-format filter),
    // so checking membership against it directly is behaviorally
    // identical to go's filter-then-confirm sequence without needing the
    // peer client's transient, randomly-keyed `Filter` instance to leak
    // out of the `TxSyncPeerClient` trait (which is deliberately kept
    // free of wire-format specifics — see this module's doc comment).
    let pending_set: HashSet<Digest> = pending.into_iter().collect();

    for group in groups {
        let entirely_known = group
            .iter()
            .all(|txn| pending_set.contains(&algo_codec::compute_txn_id(&txn.txn)));
        if entirely_known {
            warn!(
                peer = %peer.address(),
                "TxSyncer.sync_round: peer sent a transaction group entirely covered by our own pending set",
            );
            return Err(TxSyncError::AlreadyKnownGroup {
                peer: peer.address(),
            });
        }
        handler.handle(group).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    // ── Test helpers ─────────────────────────────────────────────

    /// Build a deterministic 32-byte digest from a single byte, for tests.
    fn d(b: u8) -> Digest {
        Digest([b; 32])
    }

    /// Build a distinct, realistic pending/returned transaction. Real
    /// transactions always have a non-zero type and sender (see the
    /// identical comment in `tx_sync_client`'s test helper) — `fee`
    /// varies the encoding so each call yields a distinct computed txid.
    fn make_txn(fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = algo_types::TxnType::Pay;
        stx.txn.sender = algo_types::Address([1u8; 32]);
        stx.txn.fee = fee;
        stx
    }

    struct FakePeer {
        addr: String,
        calls: Arc<StdMutex<Vec<Vec<Digest>>>>,
        canned: Vec<Vec<SignedTransaction>>,
    }

    #[async_trait]
    impl TxSyncPeerClient for FakePeer {
        fn address(&self) -> String {
            self.addr.clone()
        }

        async fn sync(
            &self,
            pending: &[Digest],
            _timeout: Duration,
        ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
            self.calls
                .lock()
                .expect("calls mutex poisoned")
                .push(pending.to_vec());
            Ok(self.canned.clone())
        }
    }

    struct FakePeerSource {
        peer: Arc<FakePeer>,
    }

    impl PeerSource for FakePeerSource {
        fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
            Some(self.peer.clone())
        }
    }

    struct EmptyPeerSource;
    impl PeerSource for EmptyPeerSource {
        fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
            None
        }
    }

    struct FakePool(Vec<Digest>);
    impl PendingTxAggregate for FakePool {
        fn pending_tx_ids(&self) -> Vec<Digest> {
            self.0.clone()
        }
    }

    struct CountingHandler {
        calls: Arc<StdMutex<u32>>,
    }
    #[async_trait]
    impl SolicitedTxHandler for CountingHandler {
        async fn handle(&self, _txgroup: Vec<SignedTransaction>) -> Result<(), TxSyncError> {
            *self.calls.lock().expect("handler mutex poisoned") += 1;
            Ok(())
        }
    }

    // ── sync_round ──────────────────────────────────────────────

    #[tokio::test]
    async fn sync_round_forwards_pending_and_dispatches_groups() {
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let handler_calls = Arc::new(StdMutex::new(0));
        let peer = Arc::new(FakePeer {
            addr: "peer-a".into(),
            calls: calls.clone(),
            // Two groups of genuinely new (not already-pending) transactions
            // -- realistic responses, and none of them trip the #801
            // already-known-group defense since none of their computed
            // txids are in the pool's pending set below.
            canned: vec![vec![make_txn(101)], vec![make_txn(102)]],
        });
        let cfg = TxSyncerConfig::default();
        let pool = FakePool(vec![d(1), d(2), d(3)]);
        let source = FakePeerSource { peer };
        let handler = CountingHandler {
            calls: handler_calls.clone(),
        };

        sync_round(&cfg, &pool, &source, &handler)
            .await
            .expect("sync_round should succeed");

        // Peer was asked exactly once, with our pending set.
        let recorded = calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "peer called exactly once per round");
        assert_eq!(recorded[0], vec![d(1), d(2), d(3)]);

        // Handler fired once per returned group.
        assert_eq!(*handler_calls.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn sync_round_is_noop_when_no_peer_available() {
        let cfg = TxSyncerConfig::default();
        let pool = FakePool(vec![d(1)]);
        let source = EmptyPeerSource;
        let handler = NoOpSolicitedTxHandler;
        sync_round(&cfg, &pool, &source, &handler)
            .await
            .expect("no-peer round should succeed");
    }

    #[tokio::test]
    async fn sync_round_propagates_peer_error() {
        struct FailingPeer;
        #[async_trait]
        impl TxSyncPeerClient for FailingPeer {
            fn address(&self) -> String {
                "failing".into()
            }
            async fn sync(
                &self,
                _pending: &[Digest],
                _timeout: Duration,
            ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
                Err(TxSyncError::Peer {
                    peer: "failing".into(),
                    message: "boom".into(),
                })
            }
        }
        struct Src(Arc<FailingPeer>);
        impl PeerSource for Src {
            fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
                Some(self.0.clone())
            }
        }

        let cfg = TxSyncerConfig::default();
        let pool = FakePool(vec![]);
        let src = Src(Arc::new(FailingPeer));
        let handler = NoOpSolicitedTxHandler;
        let err = sync_round(&cfg, &pool, &src, &handler).await.unwrap_err();
        assert!(matches!(err, TxSyncError::Peer { .. }));
    }

    /// Port of `TestSyncFromClientAndTimeout` (`rpcs/txSyncer_test.go`):
    /// go's test configures a zero `syncTimeout` and asserts
    /// `syncFromClient` returns an error (its RPC layer maps a
    /// deadline-exceeded context to an error) with the handler never
    /// invoked -- distinct from `sync_round_propagates_peer_error`'s
    /// generic `TxSyncError::Peer`, this pins the dedicated
    /// `TxSyncError::Timeout` variant specifically.
    #[tokio::test]
    async fn sync_round_propagates_timeout_error() {
        struct TimingOutPeer;
        #[async_trait]
        impl TxSyncPeerClient for TimingOutPeer {
            fn address(&self) -> String {
                "timing-out".into()
            }
            async fn sync(
                &self,
                _pending: &[Digest],
                timeout: Duration,
            ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
                // Mirrors the real `HttpTxSyncClient`: a zero (or already
                // elapsed) deadline is reported as `TxSyncError::Timeout`,
                // not silently treated as "no time budget, but proceed
                // anyway".
                Err(TxSyncError::Timeout {
                    peer: "timing-out".into(),
                    elapsed: timeout,
                })
            }
        }
        struct Src(Arc<TimingOutPeer>);
        impl PeerSource for Src {
            fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
                Some(self.0.clone())
            }
        }

        let handler_calls = Arc::new(StdMutex::new(0));
        let cfg = TxSyncerConfig {
            sync_timeout: Duration::ZERO,
            ..TxSyncerConfig::default()
        };
        let pool = FakePool(vec![]);
        let src = Src(Arc::new(TimingOutPeer));
        let handler = CountingHandler {
            calls: handler_calls.clone(),
        };
        let err = sync_round(&cfg, &pool, &src, &handler).await.unwrap_err();
        assert!(
            matches!(err, TxSyncError::Timeout { elapsed, .. } if elapsed == Duration::ZERO),
            "expected TxSyncError::Timeout with the zero configured timeout, got {err:?}",
        );
        assert_eq!(
            *handler_calls.lock().unwrap(),
            0,
            "a timed-out round must never reach the handler",
        );
    }

    /// Issue #801: a peer that returns a group in which *every* txid is
    /// already in our own pending set (i.e., a group we told it, via the
    /// request's Bloom filter, that we already have in full) must be
    /// rejected -- not silently forwarded to the handler -- exactly like
    /// go's `TxSyncer.syncFromClient` (`rpcs/txSyncer.go`).
    ///
    /// This must fail against the *old* code (which forwarded every
    /// returned group unconditionally): before the fix, this test would
    /// see the handler invoked and `sync_round` return `Ok(())`.
    #[tokio::test]
    async fn sync_round_rejects_group_entirely_covered_by_pending_set() {
        let handler_calls = Arc::new(StdMutex::new(0));
        let known = make_txn(7);
        // The pool's pending set already contains `known`'s computed txid --
        // a well-behaved peer would never echo this back to us.
        let known_id = algo_codec::compute_txn_id(&known.txn);
        let peer = Arc::new(FakePeer {
            addr: "misbehaving-peer".into(),
            calls: Arc::new(StdMutex::new(Vec::new())),
            canned: vec![vec![known]],
        });
        let cfg = TxSyncerConfig::default();
        let pool = FakePool(vec![known_id, d(9)]);
        let source = FakePeerSource { peer };
        let handler = CountingHandler {
            calls: handler_calls.clone(),
        };

        let err = sync_round(&cfg, &pool, &source, &handler)
            .await
            .expect_err("entirely-known group must be rejected");
        assert!(
            matches!(err, TxSyncError::AlreadyKnownGroup { ref peer } if peer == "misbehaving-peer"),
            "expected AlreadyKnownGroup, got {err:?}",
        );
        assert_eq!(
            *handler_calls.lock().unwrap(),
            0,
            "the entirely-known group must never reach the handler",
        );
    }

    /// Control case: a group where only *some* txids are already pending
    /// (a partial match -- or, equivalently, what an honest Bloom-filter
    /// false positive on a single unrelated txid would look like from the
    /// requester's perspective) must still be forwarded normally. Only a
    /// group that is *entirely* covered trips the defense.
    #[tokio::test]
    async fn sync_round_forwards_group_with_partial_pending_overlap() {
        let handler_calls = Arc::new(StdMutex::new(0));
        let already_known = make_txn(7);
        let genuinely_new = make_txn(8);
        let known_id = algo_codec::compute_txn_id(&already_known.txn);
        let peer = Arc::new(FakePeer {
            addr: "honest-peer".into(),
            calls: Arc::new(StdMutex::new(Vec::new())),
            canned: vec![vec![already_known, genuinely_new]],
        });
        let cfg = TxSyncerConfig::default();
        // Only one of the two txids in the returned group is actually
        // pending -- the group as a whole is not entirely covered.
        let pool = FakePool(vec![known_id]);
        let source = FakePeerSource { peer };
        let handler = CountingHandler {
            calls: handler_calls.clone(),
        };

        sync_round(&cfg, &pool, &source, &handler)
            .await
            .expect("partial-overlap group must be forwarded, not rejected");
        assert_eq!(
            *handler_calls.lock().unwrap(),
            1,
            "partially-known group must still reach the handler",
        );
    }

    // ── Seen-hash LRU ───────────────────────────────────────────

    #[test]
    fn seen_cache_inserts_new_and_dedupes_repeats() {
        let c = SeenTxCache::new(3);
        assert!(c.insert(d(1)));
        assert!(c.insert(d(2)));
        assert!(!c.insert(d(1)), "repeat insert returns false");
        assert!(c.contains(&d(1)));
        assert!(c.contains(&d(2)));
        assert!(!c.contains(&d(9)));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn seen_cache_rotates_generation_past_capacity() {
        // Two-generation contract (mirrors go's `digestCache`/
        // `txSaltedCache`): reaching `capacity` in the current generation
        // rotates it into `prev` rather than evicting a single oldest
        // entry — an item survives at least one full generation and is
        // only guaranteed gone after two.
        let c = SeenTxCache::new(3);
        assert!(c.insert(d(1)));
        assert!(c.insert(d(2)));
        assert!(c.insert(d(3)));
        assert_eq!(c.len(), 3);

        // Past capacity: rotates cur -> prev, d(1..3) remain visible.
        assert!(c.insert(d(4)));
        assert!(c.contains(&d(1)), "first generation still live in `prev`");
        assert!(c.contains(&d(2)));
        assert!(c.contains(&d(3)));
        assert!(c.contains(&d(4)));
        assert_eq!(c.len(), 4);

        // Fill the second generation to capacity too.
        assert!(c.insert(d(5)));
        assert!(c.insert(d(6)));
        assert_eq!(c.len(), 6);

        // One more insert rotates again: the first generation is now gone.
        assert!(c.insert(d(7)));
        assert!(!c.contains(&d(1)));
        assert!(!c.contains(&d(2)));
        assert!(!c.contains(&d(3)));
        assert!(c.contains(&d(4)));
        assert!(c.contains(&d(5)));
        assert!(c.contains(&d(6)));
        assert!(c.contains(&d(7)));
        assert_eq!(c.len(), 4);
    }

    #[test]
    fn seen_cache_zero_capacity_is_treated_as_one() {
        let c = SeenTxCache::new(0);
        assert_eq!(c.capacity(), 1);
        assert!(c.insert(d(1)));
        // Rotates: d(1) moves into `prev` and is still visible there.
        assert!(c.insert(d(2)));
        assert!(
            c.contains(&d(1)),
            "still visible in the previous generation"
        );
        assert!(c.contains(&d(2)));
        // Second rotation: d(1)'s generation is now dropped.
        assert!(c.insert(d(3)));
        assert!(!c.contains(&d(1)));
        assert!(c.contains(&d(2)));
        assert!(c.contains(&d(3)));
    }

    #[test]
    fn seen_cache_manual_rotate_moves_current_to_previous() {
        // Mirrors go's `TestTxHandlerSaltedCacheManual`
        // (`data/txDupCache_test.go`): `rotate()` on demand ages the
        // current generation into `prev` without waiting for capacity.
        let c = SeenTxCache::new(20);
        assert!(c.insert(d(1)));
        assert!(c.insert(d(2)));
        assert_eq!(c.len(), 2);

        c.rotate();
        assert!(c.contains(&d(1)), "rotated entries still visible in `prev`");
        assert!(c.contains(&d(2)));

        assert!(c.insert(d(3)));
        assert_eq!(c.len(), 3);

        // A second rotate drops the pre-rotate generation entirely.
        c.rotate();
        assert!(!c.contains(&d(1)));
        assert!(!c.contains(&d(2)));
        assert!(
            c.contains(&d(3)),
            "still in the generation rotated into `prev`"
        );
        assert_eq!(c.len(), 1);
    }

    // ── TxSyncer lifecycle ──────────────────────────────────────

    /// Counts the rounds that asked for a peer.
    struct CountingPeerSource {
        rounds: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PeerSource for CountingPeerSource {
        fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
            self.rounds
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            None
        }
    }

    /// Issue #2732: go's `TxSyncer.Start(canStart)` runs no sync before
    /// `canStart` closes (`rpcs/txSyncer.go:79-83`); the node passes the
    /// catchup service's `InitialSyncDone` (`node/node.go:425`).
    #[tokio::test]
    async fn txsyncer_runs_no_round_before_it_may_start() {
        let rounds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let syncer = TxSyncer::new(
            TxSyncerConfig {
                sync_interval: Duration::from_millis(20),
                ..TxSyncerConfig::default()
            },
            Arc::new(FakePool(Vec::new())),
            Arc::new(CountingPeerSource {
                rounds: rounds.clone(),
            }),
            Arc::new(NoOpSolicitedTxHandler),
        );
        let (may_start, can_start) = tokio::sync::oneshot::channel::<()>();
        syncer.start_after(async move {
            let _ = can_start.await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            rounds.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no round before the initial sync is done"
        );
        may_start.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(rounds.load(std::sync::atomic::Ordering::SeqCst) > 0);
        syncer.stop().await;
    }

    /// Issue #2735: go waits `time.After(syncInterval)` after each round
    /// returns (`rpcs/txSyncer.go:84-92`), so a round slower than the
    /// interval is followed by a full interval, not at once.
    #[tokio::test(start_paused = true)]
    async fn txsyncer_waits_a_full_interval_after_each_round() {
        struct SlowPeer {
            starts: Arc<StdMutex<Vec<tokio::time::Instant>>>,
        }
        #[async_trait]
        impl TxSyncPeerClient for SlowPeer {
            fn address(&self) -> String {
                "slow".into()
            }
            async fn sync(
                &self,
                _pending: &[Digest],
                _timeout: Duration,
            ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
                self.starts
                    .lock()
                    .unwrap()
                    .push(tokio::time::Instant::now());
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(Vec::new())
            }
        }
        struct Src(Arc<SlowPeer>);
        impl PeerSource for Src {
            fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
                Some(self.0.clone())
            }
        }
        let starts = Arc::new(StdMutex::new(Vec::new()));
        let syncer = TxSyncer::new(
            TxSyncerConfig {
                sync_interval: Duration::from_millis(200),
                sync_timeout: Duration::from_secs(5),
                ..TxSyncerConfig::default()
            },
            Arc::new(FakePool(Vec::new())),
            Arc::new(Src(Arc::new(SlowPeer {
                starts: starts.clone(),
            }))),
            Arc::new(NoOpSolicitedTxHandler),
        );
        syncer.start();
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        syncer.stop().await;
        let starts = starts.lock().unwrap().clone();
        assert!(starts.len() >= 3, "rounds: {}", starts.len());
        for pair in starts.windows(2) {
            assert!(
                pair[1] - pair[0] >= Duration::from_millis(500),
                "round + interval between round starts, got {:?}",
                pair[1] - pair[0]
            );
        }
    }

    #[tokio::test]
    async fn txsyncer_start_stop_is_idempotent() {
        let peer = Arc::new(FakePeer {
            addr: "peer-a".into(),
            calls: Arc::new(StdMutex::new(Vec::new())),
            canned: Vec::new(),
        });
        let cfg = TxSyncerConfig {
            // Long enough that the first real tick never fires during this test.
            sync_interval: Duration::from_secs(60),
            ..TxSyncerConfig::default()
        };
        let syncer = TxSyncer::new(
            cfg,
            Arc::new(FakePool(Vec::new())),
            Arc::new(FakePeerSource { peer }),
            Arc::new(NoOpSolicitedTxHandler),
        );

        assert!(!syncer.is_running());
        syncer.start();
        assert!(syncer.is_running());
        // Second start is a no-op.
        syncer.start();
        assert!(syncer.is_running());

        syncer.stop().await;
        assert!(!syncer.is_running());
        // Second stop is a no-op.
        syncer.stop().await;
        assert!(!syncer.is_running());
    }

    #[tokio::test]
    async fn txsyncer_seen_cache_is_shared() {
        let syncer = TxSyncer::new(
            TxSyncerConfig::default(),
            Arc::new(FakePool(Vec::new())),
            Arc::new(EmptyPeerSource),
            Arc::new(NoOpSolicitedTxHandler),
        );
        let a = syncer.seen_cache();
        let b = syncer.seen_cache();
        a.insert(d(7));
        assert!(b.contains(&d(7)));
    }

    /// Mirrors go's `TestTxHandlerSaltedCacheScheduled`
    /// (`data/txDupCache_test.go`): with a short
    /// `seen_cache_rotate_interval`, the background loop rotates the seen
    /// cache on its own schedule — an entry inserted once must eventually
    /// disappear even though it is never re-inserted and capacity is
    /// never reached, because two scheduled rotations elapse.
    #[tokio::test]
    async fn txsyncer_scheduled_rotation_ages_out_seen_entries() {
        let cfg = TxSyncerConfig {
            // Long enough that no real sync round ever fires during this
            // test — only rotation is under test here.
            sync_interval: Duration::from_secs(60),
            seen_cache_rotate_interval: Duration::from_millis(20),
            ..TxSyncerConfig::default()
        };
        let syncer = TxSyncer::new(
            cfg,
            Arc::new(FakePool(Vec::new())),
            Arc::new(EmptyPeerSource),
            Arc::new(NoOpSolicitedTxHandler),
        );

        let seen = syncer.seen_cache();
        seen.insert(d(42));
        assert!(seen.contains(&d(42)));

        syncer.start();
        // Two rotation intervals: first moves cur -> prev (still visible),
        // second drops that generation for good. Pad generously against
        // scheduler jitter.
        tokio::time::sleep(Duration::from_millis(200)).await;
        syncer.stop().await;

        assert!(
            !seen.contains(&d(42)),
            "entry must be aged out after two scheduled rotations"
        );
    }

    /// Regression: `stop()` must not wait for an in-flight peer.sync to
    /// return. The sync loop races peer I/O against cancellation so
    /// shutdown cannot stall on a slow or hung peer.
    #[tokio::test]
    async fn txsyncer_stop_cancels_in_flight_peer_sync() {
        /// A peer whose `sync` holds for 5 seconds. If the loop were to
        /// `.await` this unconditionally, `stop()` would stall.
        struct SlowPeer;
        #[async_trait]
        impl TxSyncPeerClient for SlowPeer {
            fn address(&self) -> String {
                "slow".into()
            }
            async fn sync(
                &self,
                _pending: &[Digest],
                _timeout: Duration,
            ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(Vec::new())
            }
        }
        struct Src(Arc<SlowPeer>);
        impl PeerSource for Src {
            fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
                Some(self.0.clone())
            }
        }

        let cfg = TxSyncerConfig {
            // Tick immediately so we enter sync_round right away.
            sync_interval: Duration::from_millis(10),
            ..TxSyncerConfig::default()
        };
        let syncer = TxSyncer::new(
            cfg,
            Arc::new(FakePool(Vec::new())),
            Arc::new(Src(Arc::new(SlowPeer))),
            Arc::new(NoOpSolicitedTxHandler),
        );

        syncer.start();
        // Give the loop time to wake, tick, and enter peer.sync's 5 s sleep.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Stop. Must return well before the 5 s peer sleep completes.
        let started = std::time::Instant::now();
        syncer.stop().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "stop() stalled on in-flight peer.sync (took {elapsed:?})",
        );
        assert!(!syncer.is_running());
    }

    /// Regression: `start()` with `sync_interval == Duration::ZERO` must
    /// not panic. `tokio::time::interval(0)` panics, so `start()` clamps to
    /// `MIN_TICK_INTERVAL`.
    #[tokio::test]
    async fn txsyncer_zero_sync_interval_is_clamped() {
        let cfg = TxSyncerConfig {
            sync_interval: Duration::ZERO,
            ..TxSyncerConfig::default()
        };
        let syncer = TxSyncer::new(
            cfg,
            Arc::new(FakePool(Vec::new())),
            Arc::new(EmptyPeerSource),
            Arc::new(NoOpSolicitedTxHandler),
        );
        // No panic on start.
        syncer.start();
        // Give the spawned task a moment to reach its tick loop, to prove
        // the clamp took effect rather than the task panicking immediately.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(syncer.is_running());
        syncer.stop().await;
        assert!(!syncer.is_running());
    }

    /// Regression: a stopped syncer must be restartable.
    ///
    /// `CancellationToken::cancel()` is permanent — every clone observes
    /// "cancelled" forever. If `start()` were to reuse the same token
    /// after a prior `stop()`, the newly-spawned task's cancel branch
    /// would fire immediately and the loop would exit without ever
    /// running a sync round.
    #[tokio::test]
    async fn txsyncer_can_be_restarted_after_stop() {
        struct CountingPeer {
            calls: Arc<StdMutex<u32>>,
        }
        #[async_trait]
        impl TxSyncPeerClient for CountingPeer {
            fn address(&self) -> String {
                "counter".into()
            }
            async fn sync(
                &self,
                _pending: &[Digest],
                _timeout: Duration,
            ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
                *self.calls.lock().expect("counter mutex poisoned") += 1;
                Ok(vec![])
            }
        }
        struct Src(Arc<CountingPeer>);
        impl PeerSource for Src {
            fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
                Some(self.0.clone())
            }
        }

        let calls = Arc::new(StdMutex::new(0));
        let peer = Arc::new(CountingPeer {
            calls: calls.clone(),
        });
        // Short interval so we see at least one real tick in each phase.
        let cfg = TxSyncerConfig {
            sync_interval: Duration::from_millis(30),
            ..TxSyncerConfig::default()
        };
        let syncer = TxSyncer::new(
            cfg,
            Arc::new(FakePool(Vec::new())),
            Arc::new(Src(peer)),
            Arc::new(NoOpSolicitedTxHandler),
        );

        // Phase 1: run, wait for a tick, stop.
        syncer.start();
        tokio::time::sleep(Duration::from_millis(150)).await;
        syncer.stop().await;
        let after_first = *calls.lock().unwrap();
        assert!(
            after_first > 0,
            "first run should tick at least once (got {after_first})",
        );

        // Phase 2: restart. With a stale cancellation token this would
        // exit immediately; with the fix a fresh token is installed and
        // the loop ticks again.
        syncer.start();
        tokio::time::sleep(Duration::from_millis(150)).await;
        syncer.stop().await;
        let after_second = *calls.lock().unwrap();
        assert!(
            after_second > after_first,
            "restart should tick again (first={after_first}, second={after_second})",
        );
    }
}
