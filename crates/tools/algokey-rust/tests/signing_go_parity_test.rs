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

//
//! `algokey sign`, `multisig` and `multisig append-auth-addr` against what
//! go's `algokey` did with the same files (`tools/algokey-keyreg-oracle/
//! sign_gen.py`, #2984).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/signing");

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn signing_commands_match_go() {
    let cases = std::fs::read_to_string(format!("{FIXTURES}/cases.jsonl")).unwrap();
    let mut inputs = files(Path::new(FIXTURES));
    inputs.remove("cases.jsonl");
    let mut failures = Vec::new();
    for line in cases.lines() {
        let case: serde_json::Value = serde_json::from_str(line).unwrap();
        let name = case["name"].as_str().unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (file, data) in &inputs {
            std::fs::write(dir.path().join(file), data).unwrap();
        }
        let args = case["args"].as_array().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_algokey-rust"))
            .args(args.iter().map(|a| a.as_str().unwrap()))
            .current_dir(dir.path())
            .output()
            .unwrap();

        let got = (
            output.status.code().map(i64::from),
            hex::encode(&output.stdout),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        );
        let want = (
            case["exit"].as_i64(),
            case["stdout_hex"].as_str().unwrap().to_string(),
            case["stderr"].as_str().unwrap().to_string(),
        );
        if got != want {
            failures.push(format!("{name}: {got:?}\n  go: {want:?}"));
        }
        let changed: BTreeMap<String, String> = files(dir.path())
            .into_iter()
            .filter(|(file, data)| inputs.get(file) != Some(data))
            .map(|(file, data)| (file, hex::encode(data)))
            .collect();
        let want_changed: BTreeMap<String, String> =
            serde_json::from_value(case["files"].clone()).unwrap();
        if changed != want_changed {
            failures.push(format!(
                "{name}: wrote {:?}, go wrote {:?}",
                changed.keys().collect::<Vec<_>>(),
                want_changed.keys().collect::<Vec<_>>()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
