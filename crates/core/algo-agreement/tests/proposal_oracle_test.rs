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
//! What go's `unauthenticatedProposal.validate` answered for 1,800 proposals
//! (`tools/proposal-oracle`), against the verifier the node runs. Issue #2875.

use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use algo_agreement::codec::decode_unauthenticated_proposal;
use algo_agreement::*;
use algo_types::{consensus_params_for_version, Address, ConsensusParams, Digest, Round};
use flate2::read::GzDecoder;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Row {
    name: String,
    current: u64,
    ver_a: String,
    ver_b: String,
    switch: u64,
    addr: String,
    sel: String,
    elig: bool,
    micro: u64,
    fail: String,
    payload: String,
    lookups: Vec<String>,
    err: String,
}

fn bytes32(hex: &str) -> [u8; 32] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

/// The oracle's ledger: the same answers, the same record of what was asked.
struct RowLedger {
    row: Arc<Row>,
    lookups: Mutex<Vec<String>>,
}

impl RowLedger {
    fn lookup(&self, what: &str, r: Round) -> Result<(), LedgerError> {
        self.lookups.lock().unwrap().push(format!("{what} {r}"));
        if self.row.fail == what {
            return Err(LedgerError::Other(format!("no {what}")));
        }
        Ok(())
    }
}

fn made_up(k: u64, r: Round) -> [u8; 32] {
    std::array::from_fn(|i| (k + 7 * r.0 + r.0 / 256 + 13 * i as u64) as u8)
}

impl LedgerReader for RowLedger {
    fn seed(&self, r: Round) -> Result<Seed, LedgerError> {
        self.lookup("seed", r).map(|()| Seed(made_up(1, r)))
    }
    fn lookup_agreement(&self, r: Round, a: &Address) -> Result<OnlineAccountData, LedgerError> {
        self.lookup("account", r)?;
        if a.0 != bytes32(&self.row.addr) {
            return Ok(OnlineAccountData::default());
        }
        Ok(OnlineAccountData {
            selection_id: bytes32(&self.row.sel),
            incentive_eligible: self.row.elig,
            micro_algos: self.row.micro,
            ..OnlineAccountData::default()
        })
    }
    fn lookup_digest(&self, r: Round) -> Result<Digest, LedgerError> {
        self.lookup("digest", r).map(|()| Digest(made_up(2, r)))
    }
    fn consensus_params(&self, r: Round) -> Result<ConsensusParams, LedgerError> {
        self.lookup("params", r)?;
        Ok(consensus_params_for_version(&self.consensus_version(r)?).expect("known version"))
    }
    fn consensus_version(&self, r: Round) -> Result<String, LedgerError> {
        let after = r.0 >= self.row.switch;
        Ok(if after {
            &self.row.ver_b
        } else {
            &self.row.ver_a
        }
        .clone())
    }
    fn circulation(&self, _: Round, _: Round) -> Result<u64, LedgerError> {
        unreachable!("a proposal needs no circulation")
    }
    fn next_round(&self) -> Round {
        Round(self.row.current)
    }
    fn wait_for_round(&self, _: Round) -> Result<(), LedgerError> {
        Ok(())
    }
    fn round_notify(&self, _: Round) -> crossbeam_channel::Receiver<Round> {
        crossbeam_channel::never()
    }
}

#[test]
fn proposals_are_validated_as_in_go() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/proposal_go.jsonl.gz"
    );
    let lines = BufReader::new(GzDecoder::new(std::fs::File::open(file).unwrap())).lines();
    let (mut rows, mut accepted, mut different) = (0, 0, Vec::new());
    for line in lines {
        let row: Row = serde_json::from_str(&line.unwrap()).unwrap();
        let row = Arc::new(row);
        let proposal =
            decode_unauthenticated_proposal(&hex::decode(&row.payload).unwrap()).unwrap();
        let ledger = Arc::new(RowLedger {
            row: Arc::clone(&row),
            lookups: Mutex::default(),
        });
        let verifier = AsyncCryptoVerifier::new_with_validator(
            Arc::clone(&ledger),
            Arc::new(StubBlockValidator::accepting()),
        );
        verifier.verify_proposal(CryptoProposalRequest {
            message: InternalMessage {
                unauthenticated_proposal: proposal,
                ..InternalMessage::default()
            },
            task_index: rows,
            round: Round(row.current),
            period: Period(0),
            pinned: false,
        });
        let result = verifier
            .verified("PP")
            .recv_timeout(Duration::from_secs(60))
            .expect("a result");
        verifier.quit();

        let want = match row.err.as_str() {
            "" => None,
            e => Some(format!("rejected invalid proposalPayload: {e}")),
        };
        let got = result.err.map(|e| e.to_string());
        let lookups = std::mem::take(&mut *ledger.lookups.lock().unwrap());
        if got != want
            || lookups != row.lookups
            || result.message.proposal.is_some() != want.is_none()
        {
            different.push(format!(
                "{rows} {}: go {want:?} {:?}\n  here {got:?} {lookups:?}",
                row.name, row.lookups
            ));
        }
        rows += 1;
        accepted += usize::from(row.err.is_empty());
    }
    assert!(
        different.is_empty(),
        "{} of {rows} differ:\n{}",
        different.len(),
        different[..different.len().min(12)].join("\n")
    );
    assert_eq!(rows, 1_800);
    assert!(accepted > 500, "{accepted} accepted");
}
