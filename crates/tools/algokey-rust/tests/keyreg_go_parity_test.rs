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

//! `algokey part keyreg` against what go's `algokey` did with the same
//! arguments and participation key (`tools/algokey-keyreg-oracle/gen.py`, #2992).

use std::process::Command;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keyreg");

/// go lists the networks in map order, which changes from run to run.
fn sorted_networks(stderr: &str) -> String {
    match stderr.split_once("Supported networks: ") {
        Some((head, list)) => {
            let mut names: Vec<&str> = list.trim_end().split(", ").collect();
            names.sort_unstable();
            format!("{head}{}", names.join(", "))
        }
        None => stderr.to_string(),
    }
}

#[test]
fn keyreg_matches_go() {
    let cases = std::fs::read_to_string(format!("{FIXTURES}/cases.jsonl")).unwrap();
    let mut failures = Vec::new();
    for line in cases.lines() {
        let case: serde_json::Value = serde_json::from_str(line).unwrap();
        let name = case["name"].as_str().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            format!("{FIXTURES}/part.partkey"),
            dir.path().join("part.partkey"),
        )
        .unwrap();
        std::fs::write(dir.path().join("junk"), "junk").unwrap();
        let args = case["args"].as_array().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_algokey-rust"))
            .args(["part", "keyreg"])
            .args(args.iter().map(|a| a.as_str().unwrap()))
            .current_dir(dir.path())
            .env_remove("ALGOKEY_GENESIS_HASH")
            .output()
            .unwrap();

        let got = (
            output.status.code().map(i64::from),
            hex::encode(&output.stdout),
            sorted_networks(&String::from_utf8_lossy(&output.stderr)),
        );
        let want = (
            case["exit"].as_i64(),
            case["stdout_hex"].as_str().unwrap().to_string(),
            sorted_networks(case["stderr"].as_str().unwrap()),
        );
        if got != want {
            failures.push(format!("{name}: {got:?}\n  go: {want:?}"));
        }
        for (file, bytes) in case["files"].as_object().unwrap() {
            let got = std::fs::read(dir.path().join(file)).map(hex::encode).ok();
            if got.as_deref() != bytes.as_str() {
                failures.push(format!("{name}: {file} differs from go's"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
