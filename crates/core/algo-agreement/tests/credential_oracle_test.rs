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
//! What each account of go's `testingenv` weighs in every committee that
//! `data/committee/credential_test.go` pins, under every protocol go knows
//! (`tools/credential-oracle`), against `UnauthenticatedCredential::verify`.
//! Issue #2928.

use std::collections::HashMap;

use algo_agreement::*;
use algo_consensus_crypto::vrf::VrfKeypair;
use algo_types::{consensus_params_for_version, Address, Round};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest as _, Sha512_256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Account {
    addr: String,
    vrf_seed: String,
    money: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    proto: String,
    seed: String,
    round: u64,
    step: u64,
    total: u64,
    money: u64,
    weights: Vec<u64>,
    lowest: String,
}

#[derive(Deserialize)]
struct Fixture {
    accounts: Vec<Account>,
    cases: Vec<Case>,
}

fn bytes32(hex: &str) -> [u8; 32] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

#[test]
fn accounts_weigh_what_they_do_in_go() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/credential_go.json.gz"
    );
    let fixture: Fixture =
        serde_json::from_reader(GzDecoder::new(std::fs::File::open(file).unwrap())).unwrap();
    let accounts: Vec<_> = fixture
        .accounts
        .iter()
        .map(|a| {
            let keys = VrfKeypair::from_seed(bytes32(&a.vrf_seed));
            (Address(bytes32(&a.addr)), keys, a.money)
        })
        .collect();

    let next = std::sync::atomic::AtomicUsize::new(0);
    let check = || {
        // The credential of an account is the same under every protocol.
        let mut proofs = HashMap::new();
        while let Some(case) = fixture
            .cases
            .get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        {
            let params = consensus_params_for_version(&case.proto).expect("a protocol of go");
            let selector = Selector {
                seed: Seed(bytes32(&case.seed)),
                round: Round(case.round),
                period: Period(0),
                step: Step(case.step),
            };
            let (mut weights, mut lowest) = (Vec::new(), Sha512_256::new());
            for (i, (address, keys, own)) in accounts[..case.weights.len()].iter().enumerate() {
                let credential = proofs
                    .entry((i, case.seed.clone(), case.step))
                    .or_insert_with(|| {
                        let (proof, _) = keys.sk.prove(&hash_rep(&selector)).unwrap();
                        UnauthenticatedCredential::new(*proof.as_bytes())
                    });
                let membership = Membership {
                    address: *address,
                    selection_id: *keys.pk.as_bytes(),
                    balance: if case.money == 0 { *own } else { case.money },
                    total_money: case.total,
                    selector,
                };
                weights.push(match credential.verify(&params, &membership) {
                    Ok(c) => {
                        let output = c.lowest_output().to_bytes_be();
                        lowest.update(vec![0u8; 32 - output.len()]);
                        lowest.update(output);
                        c.weight
                    }
                    Err(CredentialError::ZeroWeight) => 0,
                    Err(e) => panic!("{} {} account {i}: {e}", case.name, case.proto),
                });
            }
            assert_eq!(weights, case.weights, "{} {}", case.name, case.proto);
            assert_eq!(
                hex::encode(lowest.finalize()),
                case.lowest,
                "{} {}",
                case.name,
                case.proto
            );
        }
    };
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(check);
        }
    });

    // The sizes go pins for the current protocol.
    let sizes = |name: &str| -> Vec<u64> {
        let cases = fixture.cases.iter();
        cases
            .filter(|c| c.name == name && c.proto == algo_types::CONSENSUS_CURRENT_VERSION)
            .map(|c| c.weights.iter().sum())
            .collect()
    };
    assert_eq!(sizes("TestAccountSelected"), [17, 2918]);
    assert_eq!(sizes("TestRichAccountSelected"), [6, 735]);
    assert_eq!(sizes("TestPoorAccountSelectedLeaders"), [18, 20]);
    assert_eq!(sizes("TestPoorAccountSelectedCommittee"), [1513]);
    assert!(sizes("TestLeadersSelected")[0] > 0);
    assert!(sizes("TestCommitteeSelected")[0] > 0);
}
