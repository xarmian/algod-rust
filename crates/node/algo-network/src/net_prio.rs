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

//! `NetPrio`: the priority challenge/response of go-algorand's WebSocket
//! network.
//!
//! A node that has a [`NetPrioScheme`] sends a random challenge to every peer
//! that connects to it, in the `X-Algorand-PriorityChallenge` header of the
//! handshake response. The peer may answer with an `NP` message
//! (`Tag::NetPrioResponse`): the challenge signed with the participation key of
//! its account with the most stake ([`NetPrioResponseSigned`]). The stake of a
//! verified account is the peer's weight, and broadcasts go to the peers with
//! the highest weight first, which decides who is served when
//! `BroadcastConnectionsLimit` is smaller than the number of peers.
//!
//! Ports `network/netprio.go` (scheme, handler, tracker) and the wire types of
//! `node/netprio.go`. The scheme itself needs the ledger and the participation
//! keys and lives in the node (`commands/net_prio_scheme.rs`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use algo_agreement::codec::{encode_one_time_signature, one_time_signature_into, ots_is_zero};
use algo_consensus_crypto::OneTimeSignature;
use algo_error::AlgoError;
use algo_types::{go_msgp, Address, Round};

use crate::metrics::NetworkTagMetrics;

/// The handshake response header that carries the challenge (go
/// `PriorityChallengeHeader`).
pub const PRIORITY_CHALLENGE_HEADER: &str = "x-algorand-prioritychallenge";

/// Bytes of randomness in a challenge (go `netPrioChallengeSize`).
pub const NET_PRIO_CHALLENGE_SIZE: usize = 32;

/// Length of a base64 challenge, the `allocbound` of
/// [`NetPrioResponse::nonce`] (go `netPrioChallengeSizeBase64Encoded`).
pub const NET_PRIO_CHALLENGE_SIZE_BASE64: usize = 44;

/// Domain separator of the signed response (go `protocol.NetPrioResponse`).
const HASH_ID: &[u8] = b"NPR";

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// The signed part of a response (go `node.netPrioResponse`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetPrioResponse {
    /// The challenge being answered.
    pub nonce: String,
}

impl NetPrioResponse {
    /// go `protocol.Encode`: the field is left out when empty.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        if self.nonce.is_empty() {
            out.push(0x80);
        } else {
            out.push(0x81);
            write_str(&mut out, "Nonce");
            write_str(&mut out, &self.nonce);
        }
        out
    }

    /// The bytes that are signed (go `crypto.HashRep`).
    pub fn signed_bytes(&self) -> Vec<u8> {
        [HASH_ID, &self.encode()].concat()
    }

    /// go `protocol.Decode`. Bytes behind the value are ignored, as in go.
    pub fn decode(mut data: &[u8]) -> Result<Self, AlgoError> {
        let mut response = Self::default();
        response.decode_from(&mut data)?;
        Ok(response)
    }

    fn decode_from(&mut self, rd: &mut &[u8]) -> Result<(), AlgoError> {
        let mut keys = go_msgp::struct_keys(rd, self, "node.netPrioResponse")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"Nonce" => {
                    self.nonce = go_msgp::read_bounded_string(rd, NET_PRIO_CHALLENGE_SIZE_BASE64)?
                }
                key => return Err(go_msgp::no_matching_field_error(key)),
            }
        }
        Ok(())
    }
}

/// The payload of an `NP` message (go `node.netPrioResponseSigned`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPrioResponseSigned {
    pub response: NetPrioResponse,
    /// The round whose voting key signed: the sender's latest round + 2.
    pub round: Round,
    /// The account the voting key belongs to.
    pub sender: Address,
    /// Signature over [`NetPrioResponse::signed_bytes`].
    pub sig: OneTimeSignature,
}

impl Default for NetPrioResponseSigned {
    fn default() -> Self {
        Self {
            response: NetPrioResponse::default(),
            round: Round(0),
            sender: Address([0; 32]),
            sig: OneTimeSignature {
                sig: [0; 64],
                pk: [0; 32],
                pk_sig_old: [0; 64],
                pk2: [0; 32],
                pk1_sig: [0; 64],
                pk2_sig: [0; 64],
            },
        }
    }
}

impl NetPrioResponseSigned {
    /// go `protocol.Encode`: zero fields are left out.
    pub fn encode(&self) -> Vec<u8> {
        let has_response = !self.response.nonce.is_empty();
        let has_round = self.round.0 != 0;
        let has_sender = !self.sender.is_zero();
        let has_sig = !ots_is_zero(&self.sig);
        let fields = [has_response, has_round, has_sender, has_sig];

        let mut out = Vec::with_capacity(512);
        out.push(0x80 | fields.iter().filter(|present| **present).count() as u8);
        if has_response {
            write_str(&mut out, "Response");
            out.extend(self.response.encode());
        }
        if has_round {
            write_str(&mut out, "Round");
            rmp::encode::write_uint(&mut out, self.round.0).expect("write to a Vec");
        }
        if has_sender {
            write_str(&mut out, "Sender");
            rmp::encode::write_bin(&mut out, &self.sender.0).expect("write to a Vec");
        }
        if has_sig {
            write_str(&mut out, "Sig");
            out.extend(encode_one_time_signature(&self.sig));
        }
        out
    }

    /// go `protocol.Decode`. Bytes behind the value are ignored, as in go.
    pub fn decode(mut data: &[u8]) -> Result<Self, AlgoError> {
        let rd = &mut data;
        let mut signed = Self::default();
        let mut keys = go_msgp::struct_keys(rd, &mut signed, "node.netPrioResponseSigned")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"Response" => signed.response.decode_from(rd)?,
                b"Round" => signed.round = Round(go_msgp::read_u64(rd)?),
                b"Sender" => go_msgp::read_fixed_bytes_into_go_compat(rd, &mut signed.sender.0)?,
                b"Sig" => one_time_signature_into(rd, &mut signed.sig)?,
                key => return Err(go_msgp::no_matching_field_error(key)),
            }
        }
        Ok(signed)
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    rmp::encode::write_str(out, s).expect("write to a Vec");
}

// ---------------------------------------------------------------------------
// Scheme
// ---------------------------------------------------------------------------

/// How a node challenges its peers and answers their challenges (go
/// `network.NetPrioScheme`). The calls may read the ledger and verify
/// signatures, so the network makes them on blocking threads.
pub trait NetPrioScheme: Send + Sync {
    /// A fresh challenge for one incoming connection.
    fn new_prio_challenge(&self) -> String;
    /// The payload answering `challenge`, or `None` to send nothing.
    fn make_prio_response(&self, challenge: &str) -> Option<Vec<u8>>;
    /// The account that signed `response`, if it answers `challenge`.
    fn verify_prio_response(&self, challenge: &str, response: &[u8]) -> Result<Address, String>;
    /// The weight of a peer whose account is `addr`.
    fn get_prio_weight(&self, addr: &Address) -> u64;
}

// ---------------------------------------------------------------------------
// Tracker
// ---------------------------------------------------------------------------

/// The priority state of one connection (go `wsPeer.prioChallenge`,
/// `prioResponded`, `prioAddress` and `prioWeight`).
pub(crate) struct PeerPrio {
    /// Empty for a connection we dialed, or when we have no scheme.
    challenge: String,
    responded: AtomicBool,
    /// The verified account. Changed only while the tracker's lock is held.
    address: Mutex<Address>,
    /// Changed only while the tracker's lock is held.
    weight: AtomicU64,
}

impl PeerPrio {
    pub(crate) fn new(challenge: String) -> Self {
        Self {
            challenge,
            responded: AtomicBool::new(false),
            address: Mutex::new(Address([0; 32])),
            weight: AtomicU64::new(0),
        }
    }

    pub(crate) fn weight(&self) -> u64 {
        self.weight.load(Ordering::Relaxed)
    }

    fn address(&self) -> Address {
        *self.address.lock().expect("prio address lock poisoned")
    }

    fn set(&self, address: Address, weight: u64) {
        *self.address.lock().expect("prio address lock poisoned") = address;
        self.weight.store(weight, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct TrackedPeers {
    /// The registered connections (go `wn.peers`).
    peers: Vec<Arc<PeerPrio>>,
    /// The one connection per account that has its weight.
    by_address: HashMap<Address, Arc<PeerPrio>>,
}

/// Gives each registered connection its weight, and an account's weight to one
/// connection only: the one that proved the account last (go `prioTracker`,
/// together with `wn.prioScheme`).
pub(crate) struct PrioTracker {
    scheme: Mutex<Option<Arc<dyn NetPrioScheme>>>,
    tracked: Mutex<TrackedPeers>,
    metrics: Arc<NetworkTagMetrics>,
}

impl PrioTracker {
    pub(crate) fn new(metrics: Arc<NetworkTagMetrics>) -> Self {
        Self {
            scheme: Mutex::new(None),
            tracked: Mutex::default(),
            metrics,
        }
    }

    pub(crate) fn set_scheme(&self, scheme: Arc<dyn NetPrioScheme>) {
        *self.scheme.lock().expect("prio scheme lock poisoned") = Some(scheme);
    }

    pub(crate) fn scheme(&self) -> Option<Arc<dyn NetPrioScheme>> {
        self.scheme
            .lock()
            .expect("prio scheme lock poisoned")
            .clone()
    }

    /// Track a connection from its registration until the returned value is
    /// dropped (go `addPeer` / `prioTracker.removePeer`).
    pub(crate) fn register(self: &Arc<Self>, prio: Arc<PeerPrio>) -> PrioRegistration {
        self.lock_tracked().peers.push(Arc::clone(&prio));
        PrioRegistration {
            tracker: Arc::clone(self),
            prio,
        }
    }

    /// The scheme to verify a response with, if it is the first one of a
    /// connection that was challenged (the start of go `prioResponseHandler`).
    /// Every other response is ignored without looking at it: one signature
    /// check per connection, however many copies the peer sends.
    pub(crate) fn accept_first_response(&self, prio: &PeerPrio) -> Option<Arc<dyn NetPrioScheme>> {
        let scheme = self.scheme()?;
        if prio.challenge.is_empty() {
            return None;
        }
        if prio.responded.swap(true, Ordering::SeqCst) {
            self.metrics.record_prio_response_repeated();
            return None;
        }
        Some(scheme)
    }

    /// Verify a response and give the connection its account's weight (the
    /// rest of go `prioResponseHandler`). `peer` is only logged.
    pub(crate) fn verify_response(
        &self,
        scheme: &dyn NetPrioScheme,
        prio: &Arc<PeerPrio>,
        peer: &str,
        response: &[u8],
    ) {
        match scheme.verify_prio_response(&prio.challenge, response) {
            Ok(address) => {
                let weight = scheme.get_prio_weight(&address);
                self.set_priority(prio, address, weight);
                tracing::debug!(addr = %peer, account = %address, weight, "peer priority verified");
            }
            Err(error) => {
                tracing::warn!(addr = %peer, %error, "prioScheme.VerifyPrioResponse failed");
            }
        }
    }

    /// Look the weights of all connections up again (one turn of go
    /// `prioWeightRefresh`).
    pub(crate) fn refresh_weights(&self) {
        let Some(scheme) = self.scheme() else {
            return;
        };
        let peers = self.lock_tracked().peers.clone();
        for prio in peers {
            let (address, weight) = {
                let _tracked = self.lock_tracked();
                (prio.address(), prio.weight())
            };
            let new_weight = scheme.get_prio_weight(&address);
            if new_weight != weight {
                self.set_priority(&prio, address, new_weight);
            }
        }
    }

    /// go `prioTracker.setPriority`.
    fn set_priority(&self, prio: &Arc<PeerPrio>, address: Address, weight: u64) {
        let mut tracked = self.lock_tracked();
        if !tracked.peers.iter().any(|peer| Arc::ptr_eq(peer, prio)) {
            // not registered: it must not take the weight from another one
            prio.set(address, weight);
            return;
        }
        if let Some(old) = tracked.by_address.get(&address) {
            if !Arc::ptr_eq(old, prio) && old.address() == address {
                old.set(address, 0);
            }
        }
        let former = prio.address();
        if former != address {
            tracked.release_address(&former, prio);
        }
        tracked.by_address.insert(address, Arc::clone(prio));
        prio.set(address, weight);
    }

    fn lock_tracked(&self) -> std::sync::MutexGuard<'_, TrackedPeers> {
        self.tracked.lock().expect("prio tracker lock poisoned")
    }
}

impl TrackedPeers {
    fn release_address(&mut self, address: &Address, prio: &Arc<PeerPrio>) {
        if self
            .by_address
            .get(address)
            .is_some_and(|peer| Arc::ptr_eq(peer, prio))
        {
            self.by_address.remove(address);
        }
    }
}

/// Keeps one connection in its [`PrioTracker`]. Dropped with the peer's entry,
/// whichever way the peer is removed.
pub(crate) struct PrioRegistration {
    tracker: Arc<PrioTracker>,
    prio: Arc<PeerPrio>,
}

impl PrioRegistration {
    pub(crate) fn weight(&self) -> u64 {
        self.prio.weight()
    }
}

impl Drop for PrioRegistration {
    fn drop(&mut self) {
        let mut tracked = self.tracker.lock_tracked();
        tracked.peers.retain(|peer| !Arc::ptr_eq(peer, &self.prio));
        let address = self.prio.address();
        tracked.release_address(&address, &self.prio);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// go's `netPrioStub` and `countingPrioScheme`: a response names its account
    /// and weight, and calls of `verify_prio_response` are counted.
    pub(crate) struct StubScheme {
        addr: Address,
        prio: u64,
        weights: Mutex<HashMap<Address, u64>>,
        pub(crate) verified: AtomicUsize,
        next: AtomicUsize,
    }

    impl StubScheme {
        pub(crate) fn new(addr: u8, prio: u64) -> Arc<Self> {
            Arc::new(Self {
                addr: Address([addr; 32]),
                prio,
                weights: Mutex::default(),
                verified: AtomicUsize::new(0),
                next: AtomicUsize::new(0),
            })
        }

        pub(crate) fn set_weight(&self, addr: u8, weight: u64) {
            let mut weights = self.weights.lock().unwrap();
            weights.insert(Address([addr; 32]), weight);
        }
    }

    impl NetPrioScheme for StubScheme {
        fn new_prio_challenge(&self) -> String {
            let n = self.next.fetch_add(1, Ordering::SeqCst);
            format!("challenge-{n}")
        }

        fn make_prio_response(&self, challenge: &str) -> Option<Vec<u8>> {
            Some(format!("{challenge}|{}|{}", self.addr.0[0], self.prio).into_bytes())
        }

        fn verify_prio_response(
            &self,
            challenge: &str,
            response: &[u8],
        ) -> Result<Address, String> {
            self.verified.fetch_add(1, Ordering::SeqCst);
            let text = String::from_utf8_lossy(response).into_owned();
            let parts: Vec<&str> = text.split('|').collect();
            if parts[0] != challenge {
                return Err("nonce mismatch".to_string());
            }
            let addr = parts[1].parse().unwrap();
            self.set_weight(addr, parts[2].parse().unwrap());
            Ok(Address([addr; 32]))
        }

        fn get_prio_weight(&self, addr: &Address) -> u64 {
            *self.weights.lock().unwrap().get(addr).unwrap_or(&0)
        }
    }

    fn tracker(scheme: &Arc<StubScheme>) -> Arc<PrioTracker> {
        let tracker = Arc::new(PrioTracker::new(Arc::default()));
        tracker.set_scheme(scheme.clone());
        tracker
    }

    fn handle(tracker: &PrioTracker, prio: &Arc<PeerPrio>, response: &[u8]) {
        if let Some(scheme) = tracker.accept_first_response(prio) {
            tracker.verify_response(&*scheme, prio, "peer", response);
        }
    }

    fn peer(challenge: &str) -> Arc<PeerPrio> {
        Arc::new(PeerPrio::new(challenge.to_string()))
    }

    /// Ports go `TestPrioResponseHandlerFirstResponseOnly`.
    #[test]
    fn only_the_first_response_of_a_challenged_peer_is_verified() {
        let scheme = StubScheme::new(7, 100);
        let tracker = tracker(&scheme);
        let verified = || scheme.verified.load(Ordering::SeqCst);
        let answer = |challenge: &str| scheme.make_prio_response(challenge).unwrap();

        // An outgoing connection has no challenge: its responses are ignored.
        let outgoing = peer("");
        handle(&tracker, &outgoing, &answer(""));
        handle(&tracker, &outgoing, &answer(""));
        assert_eq!(verified(), 0);
        assert_eq!(tracker.metrics.prio_responses_repeated(), 0);

        // The first response is verified and applied, another one is ignored.
        let first = peer("c1");
        handle(&tracker, &first, &answer("c1"));
        assert_eq!(verified(), 1);
        assert_eq!(first.address(), Address([7; 32]));
        assert_eq!(first.weight(), 100);
        handle(&tracker, &first, &answer("c1"));
        assert_eq!(verified(), 1);
        assert_eq!(tracker.metrics.prio_responses_repeated(), 1);

        // A first response that fails is still the only one verified.
        let failing = peer("c2");
        handle(&tracker, &failing, &answer("not the challenge"));
        assert_eq!(verified(), 2);
        assert_eq!(failing.weight(), 0);
        handle(&tracker, &failing, &answer("c2"));
        assert_eq!(verified(), 2);
        assert_eq!(failing.weight(), 0);

        // So is one of several handled at the same time.
        let concurrent = peer("c3");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| handle(&tracker, &concurrent, &answer("c3")));
            }
        });
        assert_eq!(verified(), 3);
        assert_eq!(concurrent.weight(), 100);
        assert_eq!(tracker.metrics.prio_responses_repeated(), 9);
    }

    #[test]
    fn a_response_is_ignored_without_a_scheme() {
        let tracker = PrioTracker::new(Arc::default());
        assert!(tracker.accept_first_response(&peer("c")).is_none());
        tracker.refresh_weights();
    }

    /// go `prioTracker`: one connection per account has the weight.
    #[test]
    fn an_account_gives_its_weight_to_one_connection() {
        let scheme = StubScheme::new(7, 100);
        let tracker = tracker(&scheme);
        let (a, b) = (peer("a"), peer("b"));
        let a_registered = tracker.register(a.clone());
        let b_registered = tracker.register(b.clone());

        handle(&tracker, &a, b"a|7|100");
        assert_eq!((a.weight(), b.weight()), (100, 0));
        handle(&tracker, &b, b"b|7|100");
        assert_eq!((a.weight(), b.weight()), (0, 100));

        // A connection that is not registered takes nothing away.
        let gone = peer("gone");
        handle(&tracker, &gone, b"gone|7|100");
        assert_eq!((gone.weight(), b.weight()), (100, 100));

        // The connection that has no weight does not free the account's place.
        drop(a_registered);
        assert!(tracker
            .lock_tracked()
            .by_address
            .contains_key(&Address([7; 32])));
        drop(b_registered);
        let tracked = tracker.lock_tracked();
        assert!(tracked.by_address.is_empty() && tracked.peers.is_empty());
    }

    /// go `prioWeightRefresh`.
    #[test]
    fn refresh_follows_the_stake() {
        let scheme = StubScheme::new(7, 100);
        let tracker = tracker(&scheme);
        let (a, b) = (peer("a"), peer("b"));
        let _a = tracker.register(a.clone());
        let _b = tracker.register(b.clone());
        handle(&tracker, &a, b"a|7|100");
        handle(&tracker, &b, b"b|8|50");

        tracker.refresh_weights();
        assert_eq!((a.weight(), b.weight()), (100, 50));
        scheme.set_weight(7, 5);
        scheme.set_weight(8, 0);
        tracker.refresh_weights();
        assert_eq!((a.weight(), b.weight()), (5, 0));
    }

    /// Two connections of one account: go's refresh finds the evicted one's
    /// weight changed and gives it back, evicting the other in turn.
    #[test]
    fn refresh_leaves_one_connection_per_account_with_the_weight() {
        let scheme = StubScheme::new(7, 100);
        let tracker = tracker(&scheme);
        let (a, b) = (peer("a"), peer("b"));
        let _a = tracker.register(a.clone());
        let _b = tracker.register(b.clone());
        handle(&tracker, &a, b"a|7|100");
        handle(&tracker, &b, b"b|7|100");
        tracker.refresh_weights();
        let mut weights = [a.weight(), b.weight()];
        weights.sort();
        assert_eq!(weights, [0, 100]);
    }
}
