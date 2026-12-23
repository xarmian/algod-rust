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

//! What the pseudonode makes for ten accounts with real keys: the port of the
//! single requests of go's `TestPseudonode`. Issue #2928.

#![deny(unsafe_code)]

#[allow(dead_code, unused_imports)]
mod simulate;

use std::collections::HashSet;

use algo_agreement::codec::encode_vote;
use algo_agreement::events::{EventType, MessageEvent};
use algo_agreement::pseudonode::{AsyncPseudonode, Pseudonode};
use algo_agreement::{ParticipationAction, Period, ProposalValue, BOTTOM, CERT, NEXT, SOFT};
use algo_types::{Address, Digest, Round};

use crate::simulate::test_account::generate_n_accounts;
use crate::simulate::test_factory::{signing_keys_from_accounts, AutoBlockFactory, TestKeyManager};
use crate::simulate::test_ledger::TestLedger;

const ROUND: Round = Round(1);

fn senders(events: &[MessageEvent]) -> HashSet<Address> {
    let votes = events.iter().filter_map(|e| e.input.vote.as_ref());
    votes.map(|v| v.raw_vote.sender).collect()
}

#[test]
fn every_selected_account_proposes_and_votes() {
    let params =
        algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41).unwrap();
    let accounts = generate_n_accounts(10, Round(0), Round(1000), 10_000, 0x2928);
    let stake = 1_000_000_000_000;
    let version = algo_types::CONSENSUS_V41.to_string();
    let ledger = TestLedger::new(&accounts, stake, params, version);
    let keys = TestKeyManager::new(&accounts);
    let log = keys.log();
    let (signing_keys, addresses) = signing_keys_from_accounts(accounts);
    let known: HashSet<_> = addresses.into_iter().collect();
    let mut node = AsyncPseudonode::new(AutoBlockFactory, keys, ledger);
    for (address, keys) in signing_keys {
        node.register_signing_keys(address, keys);
    }
    let logged = |action| {
        let entries = std::mem::take(&mut log.lock().unwrap().entries);
        assert!(entries.iter().all(|e| (e.1, e.2) == (ROUND, action)));
        entries.into_iter().map(|e| e.0).collect::<HashSet<_>>()
    };

    // a vote and then its payload, for each proposer
    for period in [0, 3].map(Period) {
        let events = node.make_proposals(ROUND, period).unwrap();
        assert!((4..=20).contains(&events.len()), "{}", events.len());
        for pair in events.chunks(2) {
            let types = [pair[0].t, pair[1].t];
            assert_eq!(types, [EventType::VoteVerified, EventType::PayloadVerified]);
            let vote = pair[0].input.vote.as_ref().unwrap();
            assert_eq!(
                encode_vote(&vote.to_unauthenticated()),
                encode_vote(&pair[0].input.unauthenticated_vote)
            );
            assert_eq!((vote.raw_vote.round, vote.raw_vote.period), (ROUND, period));
            assert_eq!(vote.raw_vote.step.0, 0);
            let payload = pair[1].input.proposal.as_ref().unwrap();
            let payload = &payload.unauthenticated_proposal;
            assert_eq!(payload.value(), vote.raw_vote.proposal);
            assert_eq!(payload.original_proposer, vote.raw_vote.sender);
            assert_eq!(payload.original_period, period);
        }
        assert_eq!(senders(&events).len() * 2, events.len());
        assert_eq!(logged(ParticipationAction::Proposed), senders(&events));
    }

    // votes only, all of them for the value
    let value = ProposalValue {
        original_proposer: *known.iter().next().unwrap(),
        block_digest: Digest([1; 32]),
        encoding_digest: Digest([2; 32]),
        ..BOTTOM
    };
    for (step, proposal) in [(SOFT, value), (CERT, value), (NEXT, BOTTOM)] {
        for period in [0, 1].map(Period) {
            let events = node
                .make_votes(ROUND, period, step, proposal, None)
                .unwrap();
            assert!((5..=10).contains(&events.len()), "{}", events.len());
            for e in &events {
                assert_eq!(e.t, EventType::VoteVerified);
                let vote = e.input.vote.as_ref().unwrap();
                let raw = &vote.raw_vote;
                assert_eq!((raw.round, raw.period, raw.step), (ROUND, period, step));
                assert_eq!(raw.proposal, proposal);
                assert!(vote.cred.weight > 0);
            }
            assert_eq!(senders(&events).len(), events.len());
            assert!(senders(&events).is_subset(&known));
            assert_eq!(logged(ParticipationAction::Voted), senders(&events));
        }
    }

    // the state could not be persisted: no votes, and nothing is recorded
    let (done, wait) = crossbeam_channel::bounded(1);
    done.send(Err("disk full".to_string())).unwrap();
    let events = node.make_votes(ROUND, Period(0), SOFT, value, Some(wait));
    assert!(events.unwrap().is_empty());
    assert!(logged(ParticipationAction::Voted).is_empty());
}
