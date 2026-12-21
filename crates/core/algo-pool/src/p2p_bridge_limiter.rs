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

//! Port of go-algorand's `data/txP2PBridgeLimiter.go` (`p2pBridgeLimiter`, go
//! v5.1.2): a hybrid relay counts the transaction groups with an application
//! call that it relays from P2P peers outside its relay list, per sender and
//! per application and routing address, on top of the sliding window of
//! [`AppRateLimiter`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use algo_types::SignedTransaction;

use crate::app_rate_limiter::{txgroup_to_sender_keys, AppRateLimiter, NUM_BUCKETS};

/// The sliding window over which the rates are counted.
pub const P2P_BRIDGE_WINDOW: Duration = Duration::from_secs(10);
/// The number of groups per second calling one application that a relay relays
/// from the P2P peers at one routing address.
pub const P2P_BRIDGE_APP_ADDRESS_RATE: u64 = 50;
/// The number of groups per second from one sender that a relay relays from P2P
/// peers.
pub const P2P_BRIDGE_SENDER_RATE: u64 = 40;
/// Bounds the number of keys each limit keeps.
pub const P2P_BRIDGE_MAX_KEYS: usize = 1 << 16;

/// The outcome of [`P2pBridgeLimiter::check_at`] (go `p2pBridgeResult`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pBridgeResult {
    /// The group has no application call.
    NotCounted,
    Allowed,
    AppAddressLimited,
    SenderLimited,
}

/// go `p2pBridgeLimiter`.
pub struct P2pBridgeLimiter {
    apps: AppRateLimiter,
    senders: AppRateLimiter,
}

impl Default for P2pBridgeLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl P2pBridgeLimiter {
    /// go `makeP2PBridgeLimiter`.
    #[must_use]
    pub fn new() -> Self {
        let limiter = |rate| AppRateLimiter::new(P2P_BRIDGE_MAX_KEYS, rate, P2P_BRIDGE_WINDOW);
        Self {
            apps: limiter(P2P_BRIDGE_APP_ADDRESS_RATE),
            senders: limiter(P2P_BRIDGE_SENDER_RATE),
        }
    }

    /// [`Self::check_at`] at the current time.
    pub fn check(&self, txgroup: &[SignedTransaction], origin: &[u8]) -> P2pBridgeResult {
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as i64);
        self.check_at(txgroup, origin, now_nanos)
    }

    /// Count `txgroup`, received from a P2P peer at routing address `origin`,
    /// against the sender limit and then the application limit, and report the
    /// first limit it is over (go `check`). The sender limit comes first so that
    /// a group over it is not counted for the applications it names, which other
    /// senders' groups name too.
    pub fn check_at(
        &self,
        txgroup: &[SignedTransaction],
        origin: &[u8],
        now_nanos: i64,
    ) -> P2pBridgeResult {
        let (seed, salt) = self.senders.hash_params();
        let Some(keys) = txgroup_to_sender_keys(txgroup, seed, salt, NUM_BUCKETS) else {
            return P2pBridgeResult::NotCounted;
        };
        if self.senders.should_drop_keys(&keys, now_nanos) {
            return P2pBridgeResult::SenderLimited;
        }
        if self.apps.should_drop_at(txgroup, origin, now_nanos) {
            return P2pBridgeResult::AppAddressLimited;
        }
        P2pBridgeResult::Allowed
    }

    /// The numbers of applications (per routing address) and senders tracked.
    #[must_use]
    pub fn tracked(&self) -> (usize, usize) {
        (self.apps.len(), self.senders.len())
    }
}

#[cfg(test)]
mod tests {
    use algo_types::{Address, TxnType};

    use super::*;

    fn txn(txn_type: TxnType, sender: u8, app: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = txn_type;
        stx.txn.sender.0[0] = sender;
        stx.txn.application_id = app;
        stx
    }

    fn app_call(sender: u8, app: u64) -> SignedTransaction {
        txn(TxnType::Appl, sender, app)
    }

    fn payment(sender: u8) -> SignedTransaction {
        txn(TxnType::Pay, sender, 0)
    }

    /// go `TestTxgroupToSenderKeys`.
    #[test]
    fn sender_keys_are_one_per_distinct_sender_and_salted() {
        let mut salt = [0u8; 16];
        salt[0] = 9;
        let keys =
            |group: &[SignedTransaction], salt| txgroup_to_sender_keys(group, 1, salt, NUM_BUCKETS);

        // a group without an application call has no keys
        assert_eq!(keys(&[payment(1), payment(2)], salt), None);

        // one key per distinct sender, in order of first appearance
        let kb = keys(&[app_call(1, 1), payment(2), app_call(1, 2)], salt).unwrap();
        assert_eq!(kb.len(), 2);
        assert_ne!(kb[0].1, kb[1].1);
        assert!(kb.iter().all(|(bucket, _)| *bucket < NUM_BUCKETS));

        // the key of a sender does not depend on the rest of the group
        assert_eq!(keys(&[app_call(1, 3)], salt).unwrap(), vec![kb[0]]);

        // a different salt gives a different key
        salt[0] = 10;
        assert_ne!(keys(&[app_call(1, 3)], salt).unwrap()[0].1, kb[0].1);
    }

    /// The key is go's: `blake2b256(salt || sender)[:8]`, bucket
    /// `memhash64(LE(sender[:8]), seed) % numBuckets`. The expected values come
    /// from go v5.1.2's `txgroupToSenderKeys` with these inputs.
    #[test]
    fn sender_key_matches_go() {
        let salt: [u8; 16] = std::array::from_fn(|i| i as u8);
        let mut stx = app_call(0, 1);
        stx.txn.sender = Address(std::array::from_fn(|i| 0xA0 + i as u8));
        let kb = txgroup_to_sender_keys(&[stx], 7, salt, NUM_BUCKETS).unwrap();
        assert_eq!(kb[0].0, GO_BUCKET);
        assert_eq!(kb[0].1.to_bytes(), GO_KEY);
    }
    const GO_BUCKET: usize = 105;
    const GO_KEY: [u8; 8] = [0x5c, 0xbf, 0x66, 0xe2, 0xa7, 0x59, 0xd0, 0xce];

    /// go `TestP2PBridgeLimiterSenderFirst`: a sender far over its limit leaves
    /// room for other senders calling the same application from the same address.
    #[test]
    fn a_group_over_the_sender_limit_is_not_counted_for_its_applications() {
        let window = P2P_BRIDGE_WINDOW.as_secs();
        let app_limit = P2P_BRIDGE_APP_ADDRESS_RATE * window;
        let sender_limit = P2P_BRIDGE_SENDER_RATE * window;
        assert!(sender_limit < app_limit);

        let limiter = P2pBridgeLimiter::new();
        let origin = [1, 2, 3, 4];
        let now = 1_700_000_000_000_000_000;

        assert_eq!(
            limiter.check_at(&[payment(7)], &origin, now),
            P2pBridgeResult::NotCounted
        );

        // one sender sends twice the application limit: it is cut at the sender
        // limit every time after that
        let flood = [app_call(7, 5)];
        let mut allowed = 0;
        for _ in 0..2 * app_limit {
            match limiter.check_at(&flood, &origin, now) {
                P2pBridgeResult::Allowed => allowed += 1,
                P2pBridgeResult::SenderLimited => {}
                other => panic!("unexpected result {other:?}"),
            }
        }
        assert_eq!(allowed, sender_limit);

        assert_eq!(
            limiter.check_at(&[app_call(8, 5)], &origin, now),
            P2pBridgeResult::Allowed
        );

        // many senders together reach the limit of the application at the
        // address, which is not that of another address
        let mut results = Vec::new();
        for i in 0..app_limit {
            results.push(limiter.check_at(&[app_call(9 + (i % 100) as u8, 5)], &origin, now));
        }
        assert_eq!(
            results.last(),
            Some(&P2pBridgeResult::AppAddressLimited),
            "{} groups are over the application limit",
            sender_limit + 1 + app_limit
        );
        assert_eq!(
            limiter.check_at(&[app_call(200, 5)], &[4, 3, 2, 1], now),
            P2pBridgeResult::Allowed
        );
    }
}
