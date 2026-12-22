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
//! LogicSig programs against go-algorand's logic package.
//!
//! `tests/fixtures/program_oracle.jsonl` is written by
//! `tools/avm-program-oracle`: what `logic.CheckSignature` and
//! `logic.EvalSignatureProgram` say about each program (verdict, error text,
//! pc, cost, final stack). The programs read every field of every transaction
//! type, run every opcode over good and bad stacks, take the failure paths of
//! go's own `testPanics` tables, and chain random opcodes. Every row must match.

use std::collections::HashMap;

use algo_avm::check::{logicsig_static_check, CheckParams};
use algo_avm::logicsig_context::SigBlockSource;
use algo_avm::{
    run_logicsig_program, run_logicsig_program_with_tracer, AvmValue, EvalTracer, GroupBudget,
    LogicSigAvmContext,
};
use algo_error::AlgoError;
use algo_types::consensus::consensus_params_for_version;
use algo_types::{Block, BlockHeader, SignedTransaction};
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("fixtures/program_oracle.jsonl");

#[derive(Deserialize)]
struct Setup {
    groups: Vec<String>,
    headers: HashMap<u64, String>,
}

#[derive(Deserialize)]
struct Row {
    /// The program without its version byte.
    p: String,
    /// The first and last version with this outcome.
    v: Vec<u8>,
    #[serde(default = "future")]
    proto: String,
    #[serde(default)]
    g: usize,
    #[serde(default)]
    i: usize,
    #[serde(default)]
    a: Vec<String>,
    /// `CheckSignature`'s error.
    #[serde(default)]
    ck: String,
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    e: String,
    #[serde(default)]
    c: i64,
    #[serde(default)]
    s: Vec<String>,
}

fn future() -> String {
    "future".to_string()
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("base64")
}

struct Headers(HashMap<u64, BlockHeader>);

impl SigBlockSource for Headers {
    fn block_header(&self, round: u64) -> Result<BlockHeader, AlgoError> {
        self.0.get(&round).cloned().ok_or_else(|| AlgoError::Avm {
            message: format!("no header for round {round}"),
        })
    }
}

/// The header fields `block` can read.
fn header_of(b: Block) -> BlockHeader {
    BlockHeader {
        round: b.round,
        timestamp: b.timestamp,
        seed: b.seed,
        branch: b.branch,
        prev512: b.prev512,
        txn_commitment: b.txn_commitment,
        txn256: b.txn256,
        txn512: b.txn512,
        fee_sink: b.fee_sink,
        proposer: b.proposer,
        fees_collected: b.fees_collected,
        bonus: b.bonus,
        proposer_payout: b.proposer_payout,
        txn_counter: b.txn_counter,
        current_protocol: b.current_protocol,
        ..BlockHeader::default()
    }
}

/// Keeps the top of the stack the last opcode left; a program that succeeds
/// leaves nothing else.
#[derive(Default)]
struct LastTop(Option<AvmValue>);

impl EvalTracer for LastTop {
    fn after_opcode(
        &mut self,
        _pc: usize,
        _opcode: u8,
        stack: &[AvmValue],
        _scratch: &[AvmValue],
        _error: Option<&str>,
    ) {
        self.0 = stack.last().cloned();
    }
}

/// A stack value as the oracle renders it.
fn render(v: &AvmValue) -> String {
    match v {
        AvmValue::Uint64(u) => u.to_string(),
        AvmValue::Bytes(b) if b.len() > 64 => {
            format!("h{}:{}", b.len(), hex::encode(Sha256::digest(b)))
        }
        AvmValue::Bytes(b) => format!("x{}", hex::encode(b)),
    }
}

/// The error as go's `EvalError` prints it.
fn eval_error_text(e: &AlgoError) -> String {
    match e {
        AlgoError::AvmLogicSig { source, pc, .. } => {
            let source = source.downcast_ref::<AlgoError>();
            let message = match source {
                Some(AlgoError::Avm { message }) => message.clone(),
                other => format!("{other:?}"),
            };
            format!("rejected by logic err={message}. Details: pc={pc}")
        }
        other => format!("(unstructured) {other}"),
    }
}

#[test]
fn logicsig_programs_match_go() {
    let mut lines = FIXTURE.lines();
    let setup: Setup = serde_json::from_str(lines.next().expect("setup row")).expect("setup");
    let groups: Vec<Vec<SignedTransaction>> = setup
        .groups
        .iter()
        .map(|g| algo_codec::decode_signed_txn_stream(&b64(g)).expect("go's group decodes"))
        .collect();
    let headers = Headers(
        setup
            .headers
            .iter()
            .map(|(round, h)| {
                let block = algo_codec::decode_block(&b64(h)).expect("go's header decodes");
                (*round, header_of(block))
            })
            .collect(),
    );

    let mut runs = 0;
    let mut failures = Vec::new();
    for line in lines {
        let row: Row = serde_json::from_str(line).expect("row");
        let consensus = consensus_params_for_version(&row.proto).expect("known protocol");
        let args: Vec<Vec<u8>> = row.a.iter().map(|a| hex::decode(a).expect("hex")).collect();
        for &version in &row.v {
            runs += 1;
            let mut program = vec![version];
            program.extend(hex::decode(&row.p).expect("hex"));

            let params = CheckParams::logicsig(
                &groups[row.g],
                &consensus,
                GroupBudget::for_logicsig(groups[row.g].len()).remaining(),
            );
            let check = logicsig_static_check(&program, &params).unwrap_or_default();
            // A node runs only what passed the check.
            if !row.ck.is_empty() || !check.is_empty() {
                if row.ck != check {
                    failures.push(format!(
                        "v{version} {} group {}[{}]: check: go {:?} rust {check:?}",
                        row.p, row.g, row.i, row.ck
                    ));
                }
                continue;
            }

            let budget = || GroupBudget::for_logicsig(groups[row.g].len());
            let context = || {
                LogicSigAvmContext::new(
                    &groups[row.g],
                    row.i,
                    &program,
                    args.clone(),
                    consensus.clone(),
                )
                .with_sig_ledger(&headers)
            };
            let mut top = LastTop::default();
            let mut used = budget();
            let result =
                run_logicsig_program_with_tracer(&program, &mut context(), &mut used, &mut top);
            let cost = budget().remaining() - used.remaining();

            // Curve operations are slow in a debug build; once is enough there.
            if cost < 1000 {
                let mut plain_budget = budget();
                let plain = run_logicsig_program(&program, &mut context(), &mut plain_budget);
                assert_eq!(
                    (plain.map_err(|e| e.to_string()), plain_budget.remaining()),
                    (
                        result.as_ref().map(|p| *p).map_err(|e| e.to_string()),
                        used.remaining()
                    ),
                    "a tracer changes nothing"
                );
            }

            let (ok, error) = match &result {
                Ok(pass) => (*pass, String::new()),
                Err(e) => (false, eval_error_text(e)),
            };
            // go's last stack, unless an opcode failed.
            let stack = match top.0 {
                Some(top) if result.is_ok() || error.contains("stack finished with bytes") => {
                    render(&top)
                }
                _ => String::new(),
            };
            let mut diffs = Vec::new();
            let mut diff = |what: &str, go: String, rust: String| {
                if go != rust {
                    diffs.push(format!("{what}: go {go:?} rust {rust:?}"));
                }
            };
            diff("check", row.ck.clone(), check);
            diff("pass", row.ok.to_string(), ok.to_string());
            diff("error", row.e.clone(), error);
            diff("cost", row.c.to_string(), cost.to_string());
            diff("stack", row.s.join(" "), stack);
            if !diffs.is_empty() {
                failures.push(format!(
                    "v{version} {} group {}[{}]: {}",
                    row.p,
                    row.g,
                    row.i,
                    diffs.join("; ")
                ));
            }
        }
    }
    assert!(runs > 3000, "fixture has {runs} runs");
    assert!(
        failures.is_empty(),
        "{} of {runs} runs differ from go:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
