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

//! `bench replay-corpus` end to end (issue #2984): the exit status and the
//! report when the replayed state is not the one the corpus records.

use std::process::Command;

#[test]
fn a_final_state_that_differs_from_the_corpus_exits_3() {
    let prefix = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/corpus/testnet-prefix50");
    let tmp = tempfile::tempdir().unwrap();
    let corpus = tmp.path().join("corpus");
    std::fs::create_dir(&corpus).unwrap();
    for entry in std::fs::read_dir(prefix).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), corpus.join(entry.file_name())).unwrap();
    }
    let manifest = corpus.join("corpus.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    meta["final_state"]["total_money"] = 1.into();
    std::fs::write(&manifest, serde_json::to_vec(&meta).unwrap()).unwrap();

    let report = tmp.path().join("out/report.json");
    let run = Command::new(env!("CARGO_BIN_EXE_algod-rust"))
        .args(["bench", "replay-corpus", "--corpus"])
        .arg(&corpus)
        .arg("--data-dir")
        .arg(tmp.path().join("node"))
        .arg("--output")
        .arg(&report)
        .output()
        .expect("run algod-rust");

    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("final state differs from corpus.json: total_money"),
        "{stderr}"
    );
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(written["corpus_match"], false);
}
