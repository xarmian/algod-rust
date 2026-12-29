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

//! What the node and participation-key commands say when algod is not there
//! (issue #2984). Every expected text is what go v5.1.2 `goal` printed for the
//! same command against the same data directory.

use std::process::Command;

/// Exit status, stdout and stderr of `goal-rust args -d dir`.
fn goal(args: &[&str], dir: &std::path::Path) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_goal-rust"))
        .args(args)
        .arg("-d")
        .arg(dir)
        .env_remove("ALGORAND_DATA")
        .output()
        .expect("run goal-rust");
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("utf-8");
    (
        out.status.code().expect("exit code"),
        text(out.stdout),
        text(out.stderr),
    )
}

#[test]
fn an_unreachable_algod_is_reported_as_goal_reports_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // nothing listens on port 1
    std::fs::write(dir.join("algod.net"), "127.0.0.1:1\n").unwrap();
    std::fs::write(dir.join("algod.token"), "0".repeat(64)).unwrap();
    let part = dir.join("part.bin");
    std::fs::write(&part, "x").unwrap();
    let absent = dir.join("absent");
    let refused =
        |request: &str| format!("{request}: dial tcp 127.0.0.1:1: connect: connection refused\n");
    let node = |request: &str| format!("Cannot contact Algorand node: {}", refused(request));
    let command = |request: &str| format!("Error processing command: {}", refused(request));
    let versions = r#"Get "http://127.0.0.1:1/versions""#;
    let address = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ";

    let fails = |args: &[&str], stderr: String| {
        assert_eq!(goal(args, dir), (1, String::new(), stderr), "{args:?}");
    };
    fails(&["node", "catchup"], node(versions));
    fails(&["node", "catchup", "--force"], node(versions));
    fails(
        &["node", "catchup", "1#AAAA"],
        node(r#"Post "http://127.0.0.1:1/v2/catchup/1%23AAAA?min=0""#),
    );
    let install = |file: &std::path::Path, stderr: String| {
        let file = file.to_str().expect("utf-8 path");
        fails(
            &[
                "account",
                "installpartkey",
                "--partkey",
                file,
                "--delete-input",
            ],
            stderr,
        );
    };
    install(
        &absent,
        format!(
            "Error processing command: open {}: no such file or directory\n",
            absent.display()
        ),
    );
    install(
        &part,
        command(r#"Post "http://127.0.0.1:1/v2/participation""#),
    );
    assert!(
        part.exists(),
        "the key file is kept when it was not installed"
    );
    fails(
        &[
            "account",
            "renewpartkey",
            "-a",
            address,
            "--roundLastValid",
            "1000",
        ],
        command(r#"Get "http://127.0.0.1:1/v2/status""#),
    );
    // renewing everything reports the failure per directory and exits 0
    assert_eq!(
        goal(
            &["account", "renewallpartkeys", "--roundLastValid", "1000"],
            dir
        ),
        (
            0,
            format!("Renewing participation keys in {}...\n", dir.display()),
            format!(
                "  Error: {}",
                command(r#"Get "http://127.0.0.1:1/v2/participation""#)
            ),
        )
    );
}

/// `goal` looks for the daemons beside itself only (go `util.ExeDir`): with
/// none there, `node start` and `kmd start` fail however `PATH` is set.
#[cfg(unix)]
#[test]
fn a_daemon_missing_beside_goal_is_not_looked_for_on_path() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let tmp = tempfile::tempdir().unwrap();
    let (bin, on_path) = (tmp.path().join("bin"), tmp.path().join("path"));
    let (data, kmd) = (tmp.path().join("data"), tmp.path().join("kmd"));
    for dir in [&bin, &on_path, &data, &kmd] {
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    // daemons that PATH would find
    for name in ["algod", "algod-rust", "kmd", "kmd-rust"] {
        let file = on_path.join(name);
        std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(data.join("genesis.json"), "{}").unwrap();
    let goal = bin.join("goal");
    std::fs::copy(env!("CARGO_BIN_EXE_goal-rust"), &goal).unwrap();

    let run = |args: &[&str]| {
        let out = Command::new(&goal)
            .args(args)
            .arg("-d")
            .arg(&data)
            .env("PATH", &on_path)
            .env_remove("ALGORAND_DATA")
            .output()
            .expect("run goal");
        (
            out.status.code(),
            String::from_utf8(out.stderr).expect("utf-8"),
        )
    };
    let missing = |what: &str, daemon: &str| {
        let path = bin.canonicalize().unwrap().join(daemon);
        (
            Some(1),
            format!(
                "{what}: fork/exec {}: no such file or directory\n",
                path.display()
            ),
        )
    };
    assert_eq!(
        run(&["node", "start"]),
        missing("Algorand node failed to start", "algod")
    );
    assert_eq!(
        run(&["kmd", "start", "-k", kmd.to_str().expect("utf-8")]),
        missing("Failed to start kmd", "kmd")
    );
}
