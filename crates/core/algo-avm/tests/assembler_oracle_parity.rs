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

//! The assembler and the disassembler against go-algorand (issue #2875).
//!
//! `tests/fixtures/assembler_oracle.jsonl` is written by
//! `tools/avm-assembler-oracle`: what `logic.AssembleString` says about a
//! source (program, errors, warnings), or `logic.Disassemble` about a program.

use algo_avm::assembler::{assemble_bytes_reported, go_source_error_string, AssembleFailure};
use algo_avm::disassembler::disassemble;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("fixtures/assembler_oracle.jsonl");

#[derive(Deserialize)]
#[serde(untagged)]
enum Row {
    Assemble {
        /// "; " stands for a line break.
        s: String,
        /// The first and the last version with this outcome.
        v: Vec<u8>,
        /// The program without its version; `#` and its SHA-256 when long.
        #[serde(default)]
        b: String,
        #[serde(default)]
        e: Vec<String>,
        #[serde(default)]
        w: Vec<String>,
    },
    Disassemble {
        #[serde(default)]
        d: String,
        #[serde(default)]
        t: String,
        #[serde(default)]
        f: String,
    },
}

type Assembled = (String, Vec<String>, Vec<String>);

fn assemble(source: &str, version: u8) -> Assembled {
    let source = source.replace("; ", "\n");
    let text = format!("#pragma version {version}\n{source}\n");
    let (program, errors, warnings) = match assemble_bytes_reported(text.as_bytes()) {
        Ok(ops) => (ops.program, vec![], ops.warnings),
        Err((AssembleFailure::Errors(errors), warnings)) => (vec![], errors, warnings),
        Err((AssembleFailure::Panic(message), _)) => return (message, vec![], vec![]),
    };
    let code = program.get(1..).unwrap_or_default();
    let code = if program.len() > 500 {
        format!("#{}", hex::encode(Sha256::digest(code)))
    } else {
        hex::encode(code)
    };
    let errors = errors
        .iter()
        .map(|e| go_source_error_string(e.line, e.col, &e.message))
        .collect();
    let warnings = warnings
        .iter()
        .map(|w| go_source_error_string(w.line, w.col, &w.message))
        .collect();
    (code, errors, warnings)
}

#[test]
fn assembler_and_disassembler_match_go() {
    let mut failures = Vec::new();
    for line in FIXTURE.lines() {
        match serde_json::from_str(line).expect("row") {
            Row::Assemble { s, v, b, e, w } => {
                let go = (b, e, w);
                for version in v {
                    let rust = assemble(&s, version);
                    if rust != go {
                        failures.push(format!("v{version} {s}\n  go:   {go:?}\n  rust: {rust:?}"));
                    }
                }
            }
            Row::Disassemble { d, t, f } => {
                let go = if f.is_empty() { Ok(t) } else { Err(f) };
                let rust = disassemble(&hex::decode(&d).expect("hex"));
                if rust != go {
                    failures.push(format!("{d}\n  go:   {go:?}\n  rust: {rust:?}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
