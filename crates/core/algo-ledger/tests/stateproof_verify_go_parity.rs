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

//! go's `verify.ValidateStateProof` against [`validate_state_proof`] (issue
//! #2802): the verdict and the exact error text for a genuine state proof and
//! for proofs damaged in one or two places. The doubly damaged rows pin the
//! order of the checks: go v5.1.2 compares the reveals with the participants'
//! commitment before it looks at any signature.
//!
//! The fixture is written by go, `tools/stateproof-verify-oracle`.

use algo_codec::StateProofVerificationContext;
use algo_error::AlgoError;
use algo_ledger::apply_stateproof::{acceptable_state_proof_weight, validate_state_proof};

const FIXTURE: &str = include_str!("fixtures/stateproof_verify_go.jsonl");

#[derive(serde::Deserialize)]
struct Row {
    name: String,
    stxn: String,
    voters: String,
    weight: u64,
    last: u64,
    version: String,
    at_round: u64,
    err: String,
}

fn validate(row: &Row) -> String {
    let stxn = hex::decode(&row.stxn).unwrap();
    let txns = algo_codec::decode_signed_txn_stream(&stxn).expect(&row.name);
    let txn = &txns[0].txn;
    let context = StateProofVerificationContext {
        last_attested_round: row.last,
        voters_commitment: hex::decode(&row.voters).unwrap(),
        online_total_weight: row.weight,
        version: row.version.clone(),
    };
    match validate_state_proof(
        &context,
        &txn.state_proof.clone().unwrap_or_default(),
        row.at_round,
        txn.state_proof_message.as_ref().unwrap(),
    ) {
        Ok(()) => String::new(),
        Err(AlgoError::Ledger { message }) => message,
        Err(e) => panic!("{}: unexpected error kind {e:?}", row.name),
    }
}

/// The backend the child process of [`c_backend_matches_go`] must use; the
/// choice is write-once per process.
const BACKEND_ENV: &str = "STATEPROOF_VERIFY_TEST_BACKEND";

#[test]
fn validate_state_proof_matches_go() {
    if let Ok(name) = std::env::var(BACKEND_ENV) {
        algo_falcon::set_falcon_backend(name.parse().unwrap()).unwrap();
        assert_eq!(algo_falcon::falcon_backend().as_str(), name);
    }
    let mut differ = Vec::new();
    let mut rows = 0;
    for line in FIXTURE.lines() {
        let row: Row = serde_json::from_str(line).unwrap();
        let got = validate(&row);
        if got != row.err {
            differ.push(format!("{}:\n  go:   {}\n  rust: {got}", row.name, row.err));
        }
        rows += 1;
    }
    assert_eq!(rows, 47);
    assert!(
        differ.is_empty(),
        "{} differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

/// The vendored C Falcon (DIV-001) gives go's answers too, error codes
/// included.
#[test]
fn c_backend_matches_go() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "validate_state_proof_matches_go"])
        .env(BACKEND_ENV, "c")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("1 passed"), "{stdout}");
}

/// go's `verify.AcceptableStateProofWeight`: the weight a state proof needs to
/// enter a block falls from the full online weight to the proven weight over
/// the interval after the attested round (`stateproof-verify-oracle weights`).
#[test]
fn acceptable_state_proof_weight_matches_go() {
    let mut differ = Vec::new();
    let mut rows = 0;
    for line in include_str!("fixtures/stateproof_weights_go.jsonl").lines() {
        let (version, total, first_valid, want): (String, u64, u64, u64) =
            serde_json::from_str(line).unwrap();
        let tracking = rmpv::Value::Map(vec![("t".into(), total.into())]);
        let header = algo_types::BlockHeader {
            round: algo_types::Round(256),
            current_protocol: version,
            state_proof_tracking: Some(rmpv::Value::Map(vec![(0.into(), tracking)])),
            ..Default::default()
        };
        let got = acceptable_state_proof_weight(&header, first_valid);
        if got != want {
            differ.push(format!("{line}: rust {got}"));
        }
        rows += 1;
    }
    assert_eq!(rows, 892);
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
