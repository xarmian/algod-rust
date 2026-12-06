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

//! The P2P mesh pass schedule (issue #2742): when go's `baseMesher` runs
//! `P2PNetwork.meshThreadInner`, and which phonebook peers a pass dials.
//!
//! go dials its phonebook relays, and closes connections that never set up a
//! gossip stream (`closeWithoutStream`), only in a mesh pass:
//!
//! * `baseMesher.meshThread` (`network/mesh.go`) runs a pass on a ticker of
//!   `meshThreadInterval` (1 min) and on every `meshUpdateRequests` entry
//!   (`P2PNetwork.Start` sends one, so the first pass runs at once;
//!   `RequestConnectOutgoing` sends one). After a pass the ticker is reset: to
//!   the interval when the pass ended with an outgoing peer (and the backoff is
//!   reset), otherwise to the next delay of the decorrelated-jitter backoff
//!   (`withMeshExpJitterBackoff`: 2 s .. 1 min, base 3).
//! * `serviceImpl.DialPeersUntilTargetCount` (`network/p2p/p2p.go`) picks up to
//!   `GossipFanout` relays from the phonebook (`GetAddresses`, a random
//!   selection), skips the peers `closeWithoutStream` closed in this pass and
//!   the peers it is already connected to, and dials the rest one by one until
//!   it has `GossipFanout` outgoing connections. go's dial blocks (up to
//!   `dialTimeout`, 30 s); the pass, and so the ticker reset, waits for it.
//! * A connection that closes triggers no dial (`removePeer`,
//!   `peerRemoteClose`): the peer is dialed again by the next pass.
//!
//! The Rust swarm dials asynchronously, so [`MeshSchedule`] keeps a pass open
//! until each of its dials has resolved (or [`MESH_DIAL_TIMEOUT`] passed) and
//! only then resets the timer, as go's blocking pass does.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// go `meshThreadInterval` (`network/mesh.go`).
pub const MESH_THREAD_INTERVAL: Duration = Duration::from_secs(60);

/// go `withMeshExpJitterBackoff`: `NewExponentialDecorrelatedJitter(2*time.Second,
/// meshThreadInterval, 3.0, ...)`.
pub const MESH_BACKOFF_MIN: Duration = Duration::from_secs(2);
/// The backoff's base (see [`MESH_BACKOFF_MIN`]).
pub const MESH_BACKOFF_BASE: f64 = 3.0;

/// go `dialTimeout` (`network/p2p/p2p.go`): how long a pass waits on a dial.
pub const MESH_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// A small deterministic generator for the backoff and the phonebook
/// selection (go uses `math/rand`; any uniform source will do).
#[derive(Debug, Clone)]
pub struct MeshRng(u64);

impl MeshRng {
    /// A generator seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// A generator seeded from the clock.
    pub fn from_clock() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Self(nanos ^ 0x9e37_79b9_7f4a_7c15)
    }

    fn next_u64(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, n)`; `n` must be positive (go `Int63n`).
    pub fn below(&mut self, n: u64) -> u64 {
        debug_assert!(n > 0);
        self.next_u64() % n
    }
}

/// go-libp2p `exponentialDecorrelatedJitter`
/// (`p2p/discovery/backoff/backoff.go`).
#[derive(Debug, Clone)]
pub struct DecorrelatedJitter {
    min: Duration,
    max: Duration,
    base: f64,
    last: Duration,
    rng: MeshRng,
}

impl DecorrelatedJitter {
    /// go `NewExponentialDecorrelatedJitter(min, max, base, rng)`.
    pub fn new(min: Duration, max: Duration, base: f64, rng: MeshRng) -> Self {
        Self {
            min,
            max,
            base,
            last: Duration::ZERO,
            rng,
        }
    }

    /// go `Delay`: `min` first, then uniform in `[min, last*base)`, bounded to
    /// `[min, max]`.
    pub fn delay(&mut self) -> Duration {
        if self.last < self.min {
            self.last = self.min;
            return self.last;
        }
        let next_max = (self.last.as_nanos() as f64 * self.base) as u64;
        let min = self.min.as_nanos() as u64;
        let span = next_max.saturating_sub(min).max(1);
        let d = Duration::from_nanos(self.rng.below(span) + min);
        self.last = d.clamp(self.min, self.max);
        self.last
    }

    /// go `Reset`.
    pub fn reset(&mut self) {
        self.last = Duration::ZERO;
    }
}

/// What the mesh timer asks for when it fires (see [`MeshSchedule::wake_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshWake {
    /// Run a mesh pass.
    Pass,
    /// The running pass has waited [`MESH_DIAL_TIMEOUT`] on its dials: end it.
    EndPass,
}

/// go `baseMesher`'s timer and backoff around `meshThreadInner`.
#[derive(Debug, Clone)]
pub struct MeshSchedule {
    interval: Duration,
    backoff: DecorrelatedJitter,
    /// When the next pass runs; `None` while a pass is running.
    next: Option<Instant>,
    /// The running pass: when it started and the dials it waits on.
    running: Option<(Instant, HashSet<PeerId>)>,
    /// `RequestConnectOutgoing` while a pass was running: go's request waits
    /// on the channel and is served by a pass right after it.
    requested: bool,
}

impl MeshSchedule {
    /// go `P2PNetwork.Start`: `meshUpdateRequests <- meshRequest{}` before
    /// `mesher.start()`, so the first pass runs at once.
    pub fn new(now: Instant, interval: Duration, rng: MeshRng) -> Self {
        Self {
            interval,
            backoff: DecorrelatedJitter::new(MESH_BACKOFF_MIN, interval, MESH_BACKOFF_BASE, rng),
            next: Some(now),
            running: None,
            requested: false,
        }
    }

    /// When the timer fires next and what for.
    pub fn wake_at(&self) -> (Instant, MeshWake) {
        match (&self.running, self.next) {
            (Some((started, _)), _) => (*started + MESH_DIAL_TIMEOUT, MeshWake::EndPass),
            (None, Some(next)) => (next, MeshWake::Pass),
            (None, None) => unreachable!("a mesh schedule is either running or scheduled"),
        }
    }

    /// Whether a pass is running (waiting on its dials).
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// go `RequestConnectOutgoing`: a pass now, or right after the running one.
    pub fn request(&mut self, now: Instant) {
        if self.running.is_some() {
            self.requested = true;
        } else {
            self.next = Some(now);
        }
    }

    /// A pass started at `now` and issued `dials`. Returns whether it already
    /// ended (no dial to wait on): the caller then calls [`Self::pass_ended`].
    pub fn pass_started(&mut self, now: Instant, dials: impl IntoIterator<Item = PeerId>) -> bool {
        let dials: HashSet<PeerId> = dials.into_iter().collect();
        let done = dials.is_empty();
        self.next = None;
        self.running = Some((now, dials));
        done
    }

    /// Whether the running pass waits on a dial to `peer`.
    pub fn awaits(&self, peer: &PeerId) -> bool {
        self.running
            .as_ref()
            .is_some_and(|(_, dials)| dials.contains(peer))
    }

    /// A dial to `peer` connected or failed. Returns whether that was the
    /// last dial the running pass waited on: the caller then calls
    /// [`Self::pass_ended`].
    pub fn dial_resolved(&mut self, peer: &PeerId) -> bool {
        match &mut self.running {
            Some((_, dials)) => dials.remove(peer) && dials.is_empty(),
            None => false,
        }
    }

    /// go `meshThread` after `netMeshFn`: with an outgoing peer the timer is
    /// reset to the interval and the backoff reset, without one the timer is
    /// reset to the backoff's next delay.
    pub fn pass_ended(&mut self, now: Instant, num_outgoing: usize) {
        self.running = None;
        let next = if num_outgoing > 0 {
            self.backoff.reset();
            now + self.interval
        } else {
            now + self.backoff.delay()
        };
        self.next = Some(if std::mem::take(&mut self.requested) {
            now
        } else {
            next
        });
    }
}

/// go `GetAddresses(n, RelayRole)`'s `shuffleSelect`: up to `n` of `set`, in a
/// random order.
pub fn shuffle_select(set: &[PeerId], n: usize, rng: &mut MeshRng) -> Vec<PeerId> {
    let mut out = set.to_vec();
    let take = n.min(out.len());
    for i in 0..take {
        let j = i + rng.below((out.len() - i) as u64) as usize;
        out.swap(i, j);
    }
    out.truncate(take);
    out
}

/// go `DialPeersUntilTargetCount`'s dial loop: of `selected` (the phonebook
/// relays `GetAddresses` picked), the peers to dial so that the node reaches
/// `target` outgoing connections, given `num_outgoing` it already has (its
/// protected outbound connections not closed in this pass, plus the stream
/// attempts re-triggered). Peers `closed` in this pass, peers it is connected
/// to in either direction, and the node itself are skipped.
pub fn peers_to_dial(
    selected: &[PeerId],
    target: usize,
    mut num_outgoing: usize,
    closed: &[PeerId],
    connected: &[PeerId],
    local: PeerId,
) -> Vec<PeerId> {
    let mut out = Vec::new();
    for peer in selected {
        if num_outgoing >= target {
            break;
        }
        if closed.contains(peer) || connected.contains(peer) || *peer == local {
            continue;
        }
        out.push(*peer);
        num_outgoing += 1;
    }
    out
}

/// go `numArchivalPeersToFind` (`network/p2pNetwork.go`).
pub const NUM_ARCHIVAL_PEERS_TO_FIND: usize = 4;

/// The DHT part of go's P2P phonebook (issue #2761): the peers
/// `refreshPeerStoreAddresses` found advertising `Gossip` (`RelayRole`) and
/// `Archival` (`ArchivalRole`). Each mesh pass looks them up again; go's
/// `ReplacePeerList` replaces a role's non-persistent entries with a
/// non-empty result and keeps them on an empty one. The configured bootstrap
/// peers are persistent relays and are not kept here.
#[derive(Debug, Clone, Default)]
pub struct DhtPhonebook {
    relays: Vec<PeerId>,
    archival: Vec<PeerId>,
    found_relays: Vec<PeerId>,
    found_archival: Vec<PeerId>,
}

impl DhtPhonebook {
    /// A mesh pass starts new lookups: what they find replaces the lists.
    pub fn begin_pass(&mut self) {
        self.found_relays.clear();
        self.found_archival.clear();
    }

    /// This pass's lookup found `peer` advertising `Gossip`
    /// (`PeersForCapability(p2p.Gossip, limit)`, `limit` = `GossipFanout`).
    pub fn found_relay(&mut self, peer: PeerId, limit: usize) {
        if Self::add(&mut self.found_relays, peer, limit) {
            self.relays = self.found_relays.clone();
        }
    }

    /// This pass's lookup found `peer` advertising `Archival`
    /// (`PeersForCapability(p2p.Archival, numArchivalPeersToFind)`).
    pub fn found_archival(&mut self, peer: PeerId) {
        if Self::add(&mut self.found_archival, peer, NUM_ARCHIVAL_PEERS_TO_FIND) {
            self.archival = self.found_archival.clone();
        }
    }

    fn add(found: &mut Vec<PeerId>, peer: PeerId, limit: usize) -> bool {
        if found.contains(&peer) || found.len() >= limit {
            return false;
        }
        found.push(peer);
        true
    }

    /// The DHT relays (`RelayRole`, non-persistent).
    pub fn relays(&self) -> &[PeerId] {
        &self.relays
    }

    /// The DHT archival nodes (`ArchivalRole`).
    pub fn archival(&self) -> &[PeerId] {
        &self.archival
    }
}

/// go `GetAddresses(n, RelayRole)` over the persistent bootstrap relays and
/// the DHT relays: every relay once, `local` excluded (go's `GetPeers` skips
/// itself), up to `n`.
pub fn phonebook_relays(
    bootstrap: &[PeerId],
    dht: &[PeerId],
    local: PeerId,
    n: usize,
) -> Vec<PeerId> {
    let mut out: Vec<PeerId> = Vec::new();
    for peer in bootstrap.iter().chain(dht) {
        if *peer != local && !out.contains(peer) {
            out.push(*peer);
        }
    }
    out.truncate(n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        PeerId::random()
    }

    #[test]
    fn the_first_pass_runs_at_once() {
        let t0 = Instant::now();
        let s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        assert_eq!(s.wake_at(), (t0, MeshWake::Pass));
    }

    #[test]
    fn a_pass_with_an_outgoing_peer_schedules_the_next_one_a_minute_later() {
        let t0 = Instant::now();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        assert!(s.pass_started(t0, []));
        s.pass_ended(t0, 1);
        assert_eq!(s.wake_at(), (t0 + MESH_THREAD_INTERVAL, MeshWake::Pass));
    }

    #[test]
    fn a_pass_with_no_outgoing_peer_schedules_the_next_one_within_the_jitter_backoff() {
        let t0 = Instant::now();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(7));
        let mut now = t0;
        let mut last = Duration::ZERO;
        for i in 0..40 {
            assert!(s.pass_started(now, []));
            s.pass_ended(now, 0);
            let (at, wake) = s.wake_at();
            assert_eq!(wake, MeshWake::Pass);
            let d = at - now;
            if i == 0 {
                // go-libp2p: the first delay is the minimum
                assert_eq!(d, MESH_BACKOFF_MIN);
            } else {
                assert!(d >= MESH_BACKOFF_MIN && d <= MESH_THREAD_INTERVAL, "{d:?}");
                assert!(
                    d.as_secs_f64() < last.as_secs_f64() * MESH_BACKOFF_BASE + 1e-9,
                    "{d:?} after {last:?}"
                );
            }
            last = d;
            now = at;
        }
        // an outgoing peer resets the backoff: the next empty pass starts over
        assert!(s.pass_started(now, []));
        s.pass_ended(now, 2);
        assert_eq!(s.wake_at().0, now + MESH_THREAD_INTERVAL);
        let now = now + MESH_THREAD_INTERVAL;
        assert!(s.pass_started(now, []));
        s.pass_ended(now, 0);
        assert_eq!(s.wake_at().0, now + MESH_BACKOFF_MIN);
    }

    #[test]
    fn request_connect_outgoing_runs_a_pass_now() {
        let t0 = Instant::now();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        assert!(s.pass_started(t0, []));
        s.pass_ended(t0, 1);
        let t1 = t0 + Duration::from_secs(5);
        s.request(t1);
        assert_eq!(s.wake_at(), (t1, MeshWake::Pass));
    }

    #[test]
    fn a_request_during_a_pass_runs_the_next_pass_when_it_ends() {
        let t0 = Instant::now();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        let p = peer();
        assert!(!s.pass_started(t0, [p]));
        s.request(t0 + Duration::from_secs(1));
        assert!(s.is_running());
        let t1 = t0 + Duration::from_secs(2);
        assert!(s.dial_resolved(&p));
        s.pass_ended(t1, 1);
        assert_eq!(s.wake_at(), (t1, MeshWake::Pass));
    }

    #[test]
    fn a_pass_waits_on_its_dials_before_resetting_the_timer() {
        let t0 = Instant::now();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        let (a, b) = (peer(), peer());
        assert!(!s.pass_started(t0, [a, b]));
        assert_eq!(s.wake_at(), (t0 + MESH_DIAL_TIMEOUT, MeshWake::EndPass));
        assert!(!s.dial_resolved(&peer()), "a dial of another pass");
        assert!(!s.dial_resolved(&a));
        let t1 = t0 + Duration::from_millis(300);
        assert!(s.dial_resolved(&b));
        s.pass_ended(t1, 2);
        assert_eq!(s.wake_at(), (t1 + MESH_THREAD_INTERVAL, MeshWake::Pass));
        assert!(!s.dial_resolved(&a), "no pass is running");
    }

    /// A bootstrap peer whose connection closed between passes is dialed by
    /// the next pass, not at once: nothing schedules a pass on a close, and
    /// the next pass dials it because it is no longer connected.
    #[test]
    fn a_closed_bootstrap_peer_is_redialed_at_the_next_pass() {
        let t0 = Instant::now();
        let local = peer();
        let relay = peer();
        let mut s = MeshSchedule::new(t0, MESH_THREAD_INTERVAL, MeshRng::new(1));
        let dials = peers_to_dial(&[relay], 4, 0, &[], &[], local);
        assert_eq!(dials, vec![relay]);
        assert!(!s.pass_started(t0, dials));
        assert!(s.dial_resolved(&relay));
        s.pass_ended(t0 + Duration::from_millis(5), 1);
        // the connection closes 10 s later: the timer is untouched
        let next = s.wake_at();
        assert_eq!(
            next,
            (
                t0 + Duration::from_millis(5) + MESH_THREAD_INTERVAL,
                MeshWake::Pass
            )
        );
        // the next pass dials it again
        assert_eq!(peers_to_dial(&[relay], 4, 0, &[], &[], local), vec![relay]);
    }

    #[test]
    fn a_peer_closed_without_a_stream_is_not_redialed_in_the_same_pass() {
        let local = peer();
        let (hostile, other) = (peer(), peer());
        // the pass closed `hostile` (closeWithoutStream): it is disconnected
        // now, but this pass skips it and dials the other relay
        assert_eq!(
            peers_to_dial(&[hostile, other], 4, 0, &[hostile], &[], local),
            vec![other]
        );
        // the next pass (it is no longer in `closed`) dials it
        assert_eq!(
            peers_to_dial(&[hostile], 4, 0, &[], &[], local),
            vec![hostile]
        );
    }

    #[test]
    fn dials_stop_at_the_target_and_skip_connected_peers_and_self() {
        let local = peer();
        let (a, b, c, d) = (peer(), peer(), peer(), peer());
        assert_eq!(
            peers_to_dial(&[a, local, b, c, d], 3, 1, &[], &[b], local),
            vec![a, c]
        );
        assert!(peers_to_dial(&[a, b], 2, 2, &[], &[], local).is_empty());
    }

    #[test]
    fn shuffle_select_picks_up_to_n_distinct_peers() {
        let set: Vec<PeerId> = (0..6).map(|_| peer()).collect();
        let mut rng = MeshRng::new(3);
        let two = shuffle_select(&set, 2, &mut rng);
        assert_eq!(two.len(), 2);
        assert_ne!(two[0], two[1]);
        assert!(two.iter().all(|p| set.contains(p)));
        let all = shuffle_select(&set, 10, &mut rng);
        let mut sorted_all = all.clone();
        sorted_all.sort();
        let mut sorted_set = set.clone();
        sorted_set.sort();
        assert_eq!(sorted_all, sorted_set);
    }

    #[test]
    fn a_pass_that_finds_dht_peers_replaces_the_list_and_an_empty_pass_keeps_it() {
        let mut pb = DhtPhonebook::default();
        let (a, b, c) = (peer(), peer(), peer());
        pb.begin_pass();
        pb.found_relay(a, 4);
        pb.found_relay(b, 4);
        pb.found_archival(c);
        assert_eq!(pb.relays(), &[a, b]);
        assert_eq!(pb.archival(), &[c]);
        // a pass that finds nothing keeps the lists (go: `len(peers) > 0`)
        pb.begin_pass();
        assert_eq!(pb.relays(), &[a, b]);
        assert_eq!(pb.archival(), &[c]);
        // a pass that finds one relay replaces the relay list only
        pb.found_relay(c, 4);
        assert_eq!(pb.relays(), &[c]);
        assert_eq!(pb.archival(), &[c]);
    }

    #[test]
    fn dht_lookups_keep_go_limits() {
        let mut pb = DhtPhonebook::default();
        pb.begin_pass();
        let peers: Vec<PeerId> = (0..6).map(|_| peer()).collect();
        for p in &peers {
            pb.found_relay(*p, 2);
            pb.found_archival(*p);
        }
        pb.found_relay(peers[0], 2);
        assert_eq!(pb.relays(), &peers[..2]);
        assert_eq!(pb.archival(), &peers[..NUM_ARCHIVAL_PEERS_TO_FIND]);
    }

    #[test]
    fn phonebook_relays_are_the_bootstrap_peers_and_the_dht_relays() {
        let (local, b1, b2, d1) = (peer(), peer(), peer(), peer());
        assert_eq!(
            phonebook_relays(&[b1, local, b2], &[b2, d1], local, 100),
            vec![b1, b2, d1]
        );
        assert_eq!(phonebook_relays(&[b1, b2], &[d1], local, 2), vec![b1, b2]);
    }
}
