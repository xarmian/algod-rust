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

//! Whole sessions of `goal wallet` and `goal account`, issue #2965: what go
//! v5.1.2-stable's `goal` prints at each step (exit code, stdout, stderr), and
//! its `accountList.json` after it, with a real kmd.
//!
//! The wallets are recovered from a known mnemonic, so the generated addresses
//! are the same in every run; wallet IDs and new backup phrases are masked.
//! goal-rust (with kmd-rust) must give the same rows as
//! `fixtures/goal_wallets.jsonl.gz`; a `MIXED_CLUSTER=1` run checks that file
//! against go's `goal` and `kmd` (`GOAL_GO` / `KMD_GO` name prebuilt ones), and
//! `REGEN_GOAL_WALLETS_FIXTURE=1` rewrites it:
//!
//! ```bash
//! MIXED_CLUSTER=1 REGEN_GOAL_WALLETS_FIXTURE=1 cargo test -p goal-rust \
//!   --test goal_wallets_e2e goal_wallets_fixture_matches_go_goal
//! ```
//!
//! CI runs the check in `.github/workflows/teal-corpus-drivers.yml`.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

mod common;
use common::pty::{run_env, Stdin, PASSWORD_PROMPT};

const GOAL_RUST_BIN: &str = env!("CARGO_BIN_EXE_goal-rust");

const FIXTURE: &str = "tests/fixtures/goal_wallets.jsonl.gz";

const GENESIS: &str = r#"{"id":"v1","network":"testnet","proto":"future","alloc":[],"rwd":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I","fees":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I"}"#;

/// The zero address, which is in no wallet.
const ZERO: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ";

/// The all-zero key's mnemonic.
const ZERO_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invest";

/// The mnemonic of the wallets' master key, bytes 1 to 32. (kmd takes the
/// all-zero key for none and makes a random one.)
const WALLET_MNEMONIC: &str = "dizzy army link gate asthma dragon expect arch pave deal always baby category age post bid actual good minimum script demand shy abstract ability move";

/// Printable and other characters, a line break among them.
const ODD: &str = "<b>&\"\\ \u{e9}\u{2028}\u{1f600}\t\u{1}\n\u{7f}\u{fffd}%s{}";

const LIST: &str = "testnet-v1/accountList.json";

enum Do {
    /// goal with these arguments; `<A0>`, `<A1>`, ... in them is the n-th
    /// address the session's steps printed.
    Goal(Vec<String>, Input),
    /// Write a file of the data dir, `<DD>` in it replaced.
    Write(&'static str, String),
    /// Remove a file or directory of the data dir.
    Remove(&'static str),
    Mode(&'static str, u32),
    StopKmd,
    /// Write `testnet-v1/<name>.rootkey`, the key of a seed of these bytes.
    RootKey(&'static str, u8),
    /// Copy every wallet file of kmd to another name.
    CopyWallets,
}

enum Input {
    Null,
    Pipe(String),
    Pty(Vec<(String, String)>),
}

fn goal(args: &[&str]) -> Do {
    Do::Goal(args.iter().map(|a| a.to_string()).collect(), Input::Null)
}

fn piped(args: &[&str], input: &str) -> Do {
    let args = args.iter().map(|a| a.to_string()).collect();
    Do::Goal(args, Input::Pipe(input.to_string()))
}

fn typed(args: &[&str], answers: &[(&str, &str)]) -> Do {
    let args = args.iter().map(|a| a.to_string()).collect();
    let own = |(p, l): &(&str, &str)| (p.to_string(), l.to_string());
    Do::Goal(args, Input::Pty(answers.iter().map(own).collect()))
}

/// `wallet new <name> --recover --unencrypted` of the known mnemonic.
fn recover(name: &str) -> Do {
    piped(
        &["wallet", "new", name, "--recover", "--unencrypted"],
        &format!("{WALLET_MNEMONIC}\n"),
    )
}

fn sessions() -> Vec<(&'static str, Vec<Do>)> {
    let recovering = ["wallet", "new", "w", "--recover", "--unencrypted"];
    let plain = |name| ["wallet", "new", name, "--unencrypted"];
    let list = |body: &str| Do::Write(LIST, body.to_string());
    let choose = |name: &str| format!("Please choose a password for wallet '{name}': ");
    let confirm = "Please confirm the password: ";
    let backup = "Would you like to see it now? (Y/n): ";
    let mut all = vec![
        (
            "no wallet",
            vec![
                goal(&["wallet", "list"]),
                goal(&["account", "list"]),
                goal(&["account", "new"]),
                goal(&["account", "new", "-w", "x"]),
                goal(&["wallet", "-f", "x"]),
                goal(&["wallet", "rename", "x", "y"]),
                goal(&["wallet", "rename", "x", "x"]),
                goal(&["account", "delete", "-a", ZERO]),
            ],
        ),
        (
            "recover",
            vec![
                piped(&recovering, ""),
                piped(&recovering, ZERO_MNEMONIC),
                piped(&recovering, "\n"),
                piped(&recovering, "abandon\n"),
                piped(&recovering, "nosuchword\n"),
                piped(
                    &recovering,
                    &format!("{}\n", ZERO_MNEMONIC.replace("invest", "abandon")),
                ),
                piped(
                    &recovering,
                    &format!("{}\n", ZERO_MNEMONIC.replace("invest", "nosuchword")),
                ),
                piped(&recovering, &format!("{}\n", ZERO_MNEMONIC.to_uppercase())),
                piped(&recovering, &format!("{ZERO_MNEMONIC} abandon\n")),
                goal(&["wallet", "list"]),
                piped(&recovering, &format!("  {ZERO_MNEMONIC}\t \r\n")),
                goal(&["wallet", "list"]),
                recover("w"),
                piped(
                    &["wallet", "new", "", "--unencrypted", "--no-display-seed"],
                    "",
                ),
                goal(&["wallet", "list"]),
            ],
        ),
        (
            "accounts",
            vec![
                recover("w"),
                goal(&["account", "list"]),
                goal(&["account", "new"]),
                goal(&["account", "new", "alice", "-f"]),
                goal(&["account", "new", "alice"]),
                goal(&["account", "new", ZERO]),
                goal(&["account", "new", ""]),
                goal(&["account", "new", ""]),
                goal(&[
                    "account",
                    "new",
                    "<b>&\"\\ \u{e9}\u{2028}\u{1f600}\t\u{1}\u{7f}",
                ]),
                goal(&["account", "new"]),
                goal(&["account", "list"]),
                goal(&["account", "rename", "alice", "bob"]),
                goal(&["account", "rename", "alice", "carol"]),
                goal(&["account", "rename", "bob", "Unnamed-0"]),
                goal(&["account", "rename", "bob", "bob"]),
                goal(&["account", "rename", "bob", ZERO]),
                goal(&["account", "rename", "nosuch", ZERO]),
                goal(&["account", "-f", "bob"]),
                goal(&["account", "-f", "nosuch"]),
                goal(&["account", "delete", "-a", "<A0>"]),
                goal(&["account", "delete", "-a", "<A0>"]),
                goal(&["account", "delete", "-a", ZERO]),
                goal(&["account", "delete", "-a", "nonsense"]),
                goal(&["account", "delete", "-a", "bob"]),
                goal(&["account", "delete", "-a", "<A1>"]),
                goal(&["account", "list"]),
                goal(&["account", "new"]),
            ],
        ),
        (
            "import and export",
            vec![
                recover("w"),
                goal(&["account", "import", "--mnemonic", ZERO_MNEMONIC]),
                goal(&["account", "import", "--mnemonic", ZERO_MNEMONIC]),
                goal(&[
                    "account",
                    "import",
                    "zero",
                    "-f",
                    "--mnemonic",
                    ZERO_MNEMONIC,
                ]),
                goal(&["account", "import", ZERO, "--mnemonic", ZERO_MNEMONIC]),
                goal(&["account", "import", "x", "--mnemonic", "abandon"]),
                goal(&["account", "import", "x", "--mnemonic", ""]),
                piped(&["account", "import", "x"], ""),
                piped(&["account", "import", "x"], "abandon\n"),
                piped(&["account", "import", "x"], ZERO_MNEMONIC),
                piped(&["account", "import", "x"], &format!("{ZERO_MNEMONIC}\n")),
                goal(&["account", "list"]),
                goal(&["account", "export", "-a", "<A0>"]),
                goal(&["account", "export", "-a", ZERO]),
                goal(&["account", "export", "-a", "nonsense"]),
                goal(&["account", "export", "-a", "zero"]),
            ],
        ),
        (
            "multisig",
            vec![
                recover("w"),
                goal(&["account", "new"]),
                goal(&["account", "new"]),
                goal(&["account", "multisig", "new", "<A0>", "<A1>", "-T", "2"]),
                goal(&["account", "multisig", "new", "<A0>", "<A1>", "-T", "2"]),
                goal(&["account", "multisig", "new", "<A0>", "<A0>", "-T", "1"]),
                goal(&["account", "multisig", "new", "<A0>", "<A1>", "-T", "0"]),
                goal(&["account", "multisig", "new", "<A0>", "<A1>", "-T", "3"]),
                goal(&["account", "multisig", "new", "<A0>", "nonsense", "-T", "1"]),
                goal(&["account", "multisig", "new", "<A0>", "Unnamed-1", "-T", "1"]),
                goal(&["account", "multisig", "info", "-a", "<A2>"]),
                goal(&["account", "multisig", "info", "-a", "<A0>"]),
                goal(&["account", "multisig", "info", "-a", "nonsense"]),
                goal(&["account", "list"]),
                goal(&["account", "delete", "-a", "<A2>"]),
                goal(&["account", "multisig", "delete", "-a", "<A0>"]),
                goal(&["account", "multisig", "delete", "-a", "nonsense"]),
                goal(&["account", "multisig", "delete", "-a", "<A2>"]),
                goal(&["account", "multisig", "delete", "-a", "<A2>"]),
                goal(&["account", "list"]),
            ],
        ),
        (
            "backup phrase",
            vec![
                piped(&plain("a"), ""),
                piped(&plain("b"), "n"),
                piped(&plain("c"), "n\n"),
                piped(&plain("d"), " N \n"),
                piped(&plain("e"), "\n"),
                piped(&plain("f"), "no\n"),
                piped(
                    &["wallet", "new", "g", "--unencrypted", "--no-display-seed"],
                    "",
                ),
                goal(&["wallet", "list"]),
                goal(&["account", "new"]),
                goal(&["wallet", "-f", "nosuch"]),
                goal(&["wallet", "-f", "c"]),
                goal(&["wallet", "list"]),
                goal(&["wallet", "-f", "d", "list"]),
                goal(&["account", "new", "-w", "nosuch"]),
                goal(&["wallet", "rename", "a", "b"]),
                goal(&["wallet", "rename", "a", "a"]),
                goal(&["wallet", "rename", "a", "z"]),
                goal(&["wallet", "rename", "a", "y"]),
                goal(&["wallet", "rename", "z", ""]),
                goal(&["wallet", "list"]),
            ],
        ),
        (
            "password",
            vec![
                typed(
                    &["wallet", "new", "w", "--recover"],
                    &[
                        ("recovery mnemonic", WALLET_MNEMONIC),
                        (&choose("w"), "secret"),
                        (confirm, "other"),
                    ],
                ),
                typed(
                    &["wallet", "new", "w", "--recover"],
                    &[
                        ("recovery mnemonic", WALLET_MNEMONIC),
                        (&choose("w"), "secret"),
                        (confirm, "secret"),
                    ],
                ),
                goal(&["account", "new"]),
                typed(&["account", "new"], &[(PASSWORD_PROMPT, "wrong")]),
                typed(&["account", "new"], &[(PASSWORD_PROMPT, "")]),
                typed(&["account", "new"], &[(PASSWORD_PROMPT, "secret")]),
                goal(&["account", "new"]),
                goal(&["account", "delete", "-a", "<A0>"]),
                typed(
                    &["account", "delete", "-a", "<A0>"],
                    &[(PASSWORD_PROMPT, "wrong")],
                ),
                typed(
                    &["account", "delete", "-a", "<A0>"],
                    &[(PASSWORD_PROMPT, "secret")],
                ),
                typed(
                    &["account", "export", "-a", "<A1>"],
                    &[(PASSWORD_PROMPT, "secret")],
                ),
                goal(&["wallet", "rename", "w", "v"]),
                typed(
                    &["wallet", "rename", "w", "v"],
                    &[(PASSWORD_PROMPT, "wrong")],
                ),
                typed(
                    &["wallet", "rename", "w", "v"],
                    &[(PASSWORD_PROMPT, "secret")],
                ),
                goal(&["wallet", "list"]),
                typed(
                    &["wallet", "new", "x"],
                    &[(&choose("x"), "p"), (confirm, "p"), (backup, "")],
                ),
                Do::StopKmd,
                goal(&["account", "new"]),
                typed(&["account", "new"], &[(PASSWORD_PROMPT, "secret")]),
                goal(&["account", "list"]),
            ],
        ),
        (
            "default wallet",
            vec![
                recover("w"),
                list("{}"),
                goal(&["account", "new"]),
                goal(&["wallet", "new", "v", "--unencrypted", "--no-display-seed"]),
                list("{}"),
                goal(&["account", "new"]),
                goal(&["account", "list"]),
                goal(&["account", "delete", "-a", ZERO]),
                goal(&["account", "new", "-w", "w"]),
                list(r#"{"DefaultWalletID":"0123"}"#),
                goal(&["account", "new"]),
                goal(&["wallet", "list"]),
                goal(&["account", "new", "-w", "w"]),
            ],
        ),
        (
            "nowhere to write",
            vec![
                Do::Remove("testnet-v1"),
                recover("w"),
                goal(&["account", "new", "alice", "-f"]),
                goal(&["account", "list"]),
                goal(&["wallet", "-f", "w"]),
                goal(&["account", "delete", "-a", "<A0>"]),
            ],
        ),
        (
            "read-only list",
            vec![
                list(r#"{"Accounts":{"A":"a","B":"b"}}"#),
                Do::Mode(LIST, 0o444),
                goal(&["account", "rename", "a", "c"]),
                goal(&["account", "-f", "a"]),
                Do::Mode(LIST, 0o000),
                goal(&["account", "rename", "a", "c"]),
                goal(&["account", "-f", "a"]),
            ],
        ),
        (
            "root keys",
            vec![
                goal(&["account", "importrootkey"]),
                Do::RootKey("beta", 2),
                Do::RootKey("alpha", 1),
                Do::Write("testnet-v1/broken.rootkey", "no database".to_string()),
                Do::Write("testnet-v1/.rootkey", String::new()),
                goal(&["account", "importrootkey"]),
                goal(&["account", "importrootkey", "-u"]),
                goal(&["account", "importrootkey", "-u"]),
                goal(&["account", "importrootkey"]),
                goal(&["account", "list"]),
                recover("w"),
                Do::RootKey("gamma", 3),
                goal(&["account", "importrootkey"]),
                goal(&["account", "importrootkey", "-w", "w"]),
                goal(&["account", "importrootkey", "-w", "nosuch"]),
                goal(&["account", "list", "-w", "w"]),
                Do::Remove("testnet-v1"),
                goal(&["account", "importrootkey"]),
            ],
        ),
        (
            "odd names",
            vec![
                piped(
                    &["wallet", "new", ODD, "--recover", "--unencrypted"],
                    &format!("{WALLET_MNEMONIC}\n"),
                ),
                goal(&["wallet", "list"]),
                goal(&["wallet", "-f", ODD]),
                goal(&["wallet", "-f", "\t\u{1}\nx"]),
                goal(&["account", "new", ODD]),
                goal(&["account", "new", ODD]),
                goal(&["account", "list"]),
                goal(&["account", "-f", ODD]),
                goal(&["account", "-f", "\t\u{1}\nx"]),
                goal(&["account", "new", "-w", "\t\u{1}\nx"]),
                goal(&["account", "rename", ODD, "\u{200b}y"]),
                goal(&["account", "export", "-a", ODD]),
                goal(&["account", "delete", "-a", ODD]),
                goal(&["account", "multisig", "new", ODD, "-T", "1"]),
                goal(&["wallet", "rename", ODD, "\u{200b}y"]),
                goal(&["wallet", "rename", ODD, "z"]),
                goal(&["wallet", "list"]),
            ],
        ),
        (
            "copied wallet",
            vec![
                recover("w"),
                Do::CopyWallets,
                goal(&["wallet", "list"]),
                goal(&["account", "new"]),
                goal(&["account", "new", "-w", "w"]),
                goal(&["wallet", "-f", "w"]),
                goal(&["wallet", "rename", "w", "v"]),
            ],
        ),
        (
            "data dir of the environment",
            vec![
                recover("w"),
                list(r#"{"DataDir":"","Accounts":{"A":"a"}}"#),
                goal(&["account", "rename", "a", "b"]),
                goal(&["account", "new"]),
                goal(&["account", "list"]),
            ],
        ),
        (
            "no accounts map",
            vec![
                recover("w"),
                list(r#"{"Accounts":null}"#),
                goal(&["account", "delete", "-a", ZERO]),
                goal(&["wallet", "-f", "w"]),
                goal(&["account", "list"]),
                goal(&["account", "new"]),
                goal(&["account", "list"]),
            ],
        ),
    ];
    // what go's `encoding/json` makes of a list, and writes back
    let bodies = [
        "",
        "nonsense",
        "null",
        "[]",
        "{",
        r#"{"Accounts":{"A":"a"},"DefaultAccount":"A","DefaultWalletID":"i","DataDir":"/elsewhere"}"#,
        r#"{"accounts":{"A":"a"},"DEFAULTACCOUNT":"A","defaultwalletid":"i"}"#,
        r#"{"Accounts":{"A":"a"},"DataDir":""}"#,
        r#"{"Accounts":{"A":"a"},"More":[1,{"x":null}]}"#,
        r#"{"Accounts":{"A":"a"},"Accounts":{"B":"b"}}"#,
        r#"{"Accounts":{"A":"b","A":"a"}}"#,
        r#"{"Accounts":null,"DefaultAccount":null}"#,
        r#"{"Accounts":{"A":"a","B":1,"C":"c"},"DefaultAccount":"C"}"#,
        r#"{"DefaultAccount":7,"Accounts":{"A":"a"},"DefaultWalletID":"i"}"#,
        r#"{"Accounts":[],"DefaultWalletID":"i"}"#,
        r#"{"Accounts":{"A":"a"}} trailing"#,
        r#"{"Accounts":{"A":"a"},}"#,
        r#"{"Accounts":{"A":"a","B":"\ud800","C":"<\u0026>"},"DefaultWalletID":"\u0000\u001f"}"#,
        r#"{"Accounts":{"A":"a","A":1,"B":null}}"#,
        r#"{"Accounts":{"A":"a"},"Accounts":null,"DataDir":null}"#,
        r#"{"Accounts":{"A":"a"},"Accounts":7}"#,
        r#"{"Accounts":null,"Accounts":{"A":"a"},"DefaultWalletID":["\u0041",{"\"":[]}]}"#,
        r#"{"Accounts":{"A":"a"},"accounts":{"B":"b"},"\u0041ccounts":{"C":"\uD83D\uDE00\b\f\/"}}"#,
        r#"{"Accounts":{"A":"a"},"DefaultAccount":"A" "DataDir":""}"#,
        " \n\t{ \"Accounts\" : { \"A\" : \"a\" , \"B\" : \"\" } , \"DefaultAccount\" : \"B\" } \r\n",
        "{\"Accounts\":{\"b\":\"B\",\"a\":\"a\",\"\u{e9}\":\"e\",\"Z\":\"z\"}}",
        "\u{feff}{\"Accounts\":{\"A\":\"a\"}}",
    ];
    let mut lists = Vec::new();
    for body in bodies {
        lists.push(list(body));
        lists.push(goal(&["account", "-f", "a"]));
        lists.push(list(body));
        lists.push(goal(&["account", "rename", "a", "c"]));
    }
    all.push(("lists", lists));
    // no kmd is reachable: what is checked before it is needed
    all.push((
        "without kmd",
        vec![
            list(r#"{"Accounts":{"A":"alice"}}"#),
            goal(&["account", "new", ZERO]),
            goal(&["account", "new", "alice"]),
            goal(&["account", "new", "bob"]),
            goal(&["account", "import", ZERO, "--mnemonic", ZERO_MNEMONIC]),
            goal(&["account", "import", "alice", "--mnemonic", ZERO_MNEMONIC]),
            goal(&["account", "import", "bob", "--mnemonic", "abandon"]),
            goal(&["account", "rename", "alice", "bob"]),
            goal(&["wallet", "rename", "x", "x"]),
            goal(&["account", "multisig", "new", ZERO, ZERO, "-T", "1"]),
        ],
    ));
    all
}
fn mixed_cluster_enabled() -> bool {
    matches!(std::env::var("MIXED_CLUSTER").as_deref(), Ok(v) if !v.is_empty() && v != "0")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root resolves")
}

/// `<env>` names a prebuilt Go binary; otherwise build
/// `../go-algorand/cmd/<name>`.
fn try_ensure_go_binary(env: &str, name: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env) {
        return Some(PathBuf::from(p));
    }
    let target_dir = workspace_root().join("target/algod-interop");
    std::fs::create_dir_all(&target_dir).expect("mkdir algod-interop");
    let bin = target_dir.join(name);
    let goalg = workspace_root().join("../go-algorand");
    if !goalg.join("cmd").join(name).exists() {
        eprintln!("Go-parity SKIPPED: ../go-algorand/cmd/{name} not found");
        return None;
    }
    match Command::new("go")
        .args(["build", "-o"])
        .arg(&bin)
        .arg(format!("./cmd/{name}"))
        .current_dir(&goalg)
        .status()
    {
        Ok(s) if s.success() => Some(bin),
        _ => {
            eprintln!("Go-parity SKIPPED: `go build ./cmd/{name}` failed");
            None
        }
    }
}

fn kmd_rust_binary() -> PathBuf {
    let root = workspace_root();
    let status = Command::new("cargo")
        .args(["build", "-p", "kmd-rust"])
        .current_dir(&root)
        .status()
        .expect("cargo build kmd-rust");
    assert!(status.success());
    for c in ["debug/kmd-rust", "release/kmd-rust"] {
        let p = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("target"))
            .join(c);
        if p.exists() {
            return p;
        }
    }
    panic!("kmd-rust binary not found");
}

/// Stop the kmd of a data dir (its pid in `kmd-v0.5/kmd.pid`).
fn stop_kmd(dd: &Path) {
    let Ok(pid) = std::fs::read_to_string(dd.join("kmd-v0.5/kmd.pid")) else {
        return;
    };
    let pid = pid.trim();
    let _ = Command::new("kill").args(["-TERM", pid]).status();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !alive {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = Command::new("kill").args(["-KILL", pid]).status();
}

/// The runs of at least `len` characters of `text` that `ok` holds for.
fn runs(text: &str, len: usize, ok: fn(char) -> bool) -> Vec<String> {
    text.split(|c| !ok(c))
        .filter(|r| r.len() == len)
        .map(str::to_string)
        .collect()
}

/// What a session made that a new run makes anew: wallet IDs and phrases.
#[derive(Default)]
struct Masks {
    ids: Vec<String>,
    addresses: Vec<String>,
}

impl Masks {
    fn mask(&mut self, raw: &str, places: &[(&str, &str)]) -> String {
        let mut text = raw.to_string();
        for (path, name) in places {
            text = text.replace(path, name);
        }
        for id in runs(&text, 32, |c| matches!(c, '0'..='9' | 'a'..='f')) {
            if !self.ids.contains(&id) {
                self.ids.push(id);
            }
        }
        for id in &self.ids {
            // not numbered: kmd lists wallets in the order of their random IDs
            text = text.replace(id, "<ID>");
        }
        let words = |line: &str| {
            line != ZERO_MNEMONIC
                && line != WALLET_MNEMONIC
                && line.split(' ').count() == 25
                && line.chars().all(|c| c == ' ' || c.is_ascii_lowercase())
        };
        let lines = text
            .split('\n')
            .map(|l| if words(l) { "<PHRASE>" } else { l });
        sort_wallets(&lines.collect::<Vec<_>>().join("\n"))
    }
}

/// go's log lines (`log.Error` prints a goroutine stack, then the message with
/// its time and source line) reduced to the level and the message.
fn plain_log(text: &str) -> String {
    // the stack of a go panic
    let text = match text.split_once("\n\ngoroutine ") {
        Some((before, _)) => format!("{before}\n"),
        None => text.to_string(),
    };
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        let Some((_, rest)) = line
            .split_once("level=")
            .filter(|_| line.starts_with("time="))
        else {
            out.push_str(line);
            continue;
        };
        if rest.contains("msg=\"[Stack] ") {
            continue;
        }
        out.push_str("level=");
        out.push_str(rest.split(" file=").next().unwrap().trim_end());
        out.push('\n');
    }
    out
}

/// The wallets of `wallet list` by name.
fn sort_wallets(text: &str) -> String {
    let rule = "#".repeat(50) + "\n";
    let blocks: Vec<&str> = text.split(&rule).collect();
    if blocks.len() < 4 {
        return text.to_string();
    }
    let mut wallets = blocks[1..blocks.len() - 1].to_vec();
    wallets.sort_unstable();
    let mut out = vec![blocks[0]];
    out.extend(wallets);
    out.push(blocks[blocks.len() - 1]);
    out.join(&rule)
}

/// A `.rootkey` file as go's `account.Root` keeps it: the msgpack of
/// `crypto.SignatureSecrets` in a sqlite table.
fn write_root_key(path: &Path, seed: u8) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut blob = Vec::new();
    rmp::encode::write_map_len(&mut blob, 2).unwrap();
    rmp::encode::write_str(&mut blob, "SK").unwrap();
    rmp::encode::write_bin(&mut blob, &key.to_keypair_bytes()).unwrap();
    rmp::encode::write_str(&mut blob, "SignatureVerifier").unwrap();
    rmp::encode::write_bin(&mut blob, key.verifying_key().as_bytes()).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE RootAccount (data BLOB)")
        .unwrap();
    db.execute("INSERT INTO RootAccount VALUES (?1)", [&blob])
        .unwrap();
}

fn session(bin_dir: &Path, name: &str, steps: &[Do]) -> Vec<serde_json::Value> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dd = tmp.path().canonicalize().unwrap();
    std::fs::write(dd.join("genesis.json"), GENESIS).unwrap();
    std::fs::create_dir(dd.join("testnet-v1")).unwrap();
    // cheap scrypt parameters, and the kmd dir must be private
    let kmd_dir = dd.join("kmd-v0.5");
    std::fs::create_dir(&kmd_dir).unwrap();
    std::fs::set_permissions(&kmd_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = serde_json::json!({
        "drivers": {
            "sqlite": {"scrypt": {"scrypt_n": 1024, "scrypt_r": 1, "scrypt_p": 1},
                       "allow_unsafe_scrypt": true},
        },
        "session_lifetime_secs": 60,
    });
    std::fs::write(kmd_dir.join("kmd_config.json"), cfg.to_string()).unwrap();

    let places = [
        (dd.to_str().unwrap().to_string(), "<DD>"),
        (bin_dir.to_str().unwrap().to_string(), "<BIN>"),
    ];
    let places: Vec<(&str, &str)> = places.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    let mut masks = Masks::default();
    let mut rows = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let (args, input) = match step {
            Do::Goal(args, input) => (args, input),
            Do::Write(file, body) => {
                let _ = std::fs::remove_file(dd.join(file));
                std::fs::write(dd.join(file), body).unwrap();
                continue;
            }
            Do::Remove(file) => {
                std::fs::remove_dir_all(dd.join(file)).unwrap();
                continue;
            }
            Do::Mode(file, mode) => {
                let mode = std::fs::Permissions::from_mode(*mode);
                std::fs::set_permissions(dd.join(file), mode).unwrap();
                continue;
            }
            Do::StopKmd => {
                stop_kmd(&dd);
                continue;
            }
            Do::RootKey(name, seed) => {
                write_root_key(&dd.join(format!("testnet-v1/{name}.rootkey")), *seed);
                continue;
            }
            Do::CopyWallets => {
                let wallets = kmd_dir.join("sqlite_wallets");
                for file in std::fs::read_dir(&wallets).unwrap() {
                    let file = file.unwrap();
                    let copy = format!("copy.{}", file.file_name().to_str().unwrap());
                    std::fs::copy(file.path(), wallets.join(copy)).unwrap();
                }
                continue;
            }
        };
        let real: Vec<String> = args
            .iter()
            .map(|a| {
                let n = a.strip_prefix("<A").and_then(|a| a.strip_suffix('>'));
                match n.and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) => masks.addresses.get(n).cloned().unwrap_or_else(|| a.clone()),
                    None => a.clone(),
                }
            })
            .collect();
        let real: Vec<&str> = real.iter().map(String::as_str).collect();
        let answers: Vec<(&str, &str)>;
        let stdin = match input {
            Input::Null => Stdin::Null,
            Input::Pipe(text) => Stdin::Pipe(text),
            Input::Pty(pairs) => {
                answers = pairs
                    .iter()
                    .map(|(p, l)| (p.as_str(), l.as_str()))
                    .collect();
                Stdin::PtyAnswers(&answers)
            }
        };
        let home = dd.to_str().unwrap();
        let mut path = vec![("PATH", "/usr/bin:/bin"), ("HOME", home)];
        if name == "data dir of the environment" {
            path.push(("ALGORAND_DATA", home));
        }
        let ran = run_env(&bin_dir.join("goal"), &dd, &real, stdin, &path);
        let out = String::from_utf8_lossy(&ran.stdout).into_owned();
        for a in runs(&out, 58, |c| matches!(c, 'A'..='Z' | '2'..='7')) {
            if a != ZERO && !masks.addresses.contains(&a) {
                masks.addresses.push(a);
            }
        }
        let list = std::fs::read(dd.join(LIST));
        let mut row = BTreeMap::new();
        row.insert(
            "name",
            serde_json::json!(format!("{name} {i}: {}", args.join(" "))),
        );
        row.insert("code", serde_json::json!(ran.code));
        row.insert("stdout", serde_json::json!(masks.mask(&out, &places)));
        let err = String::from_utf8_lossy(&ran.stderr).into_owned();
        row.insert(
            "stderr",
            serde_json::json!(plain_log(&masks.mask(&err, &places))),
        );
        let list = list
            .ok()
            .map(|l| masks.mask(&String::from_utf8_lossy(&l), &places));
        row.insert("list", serde_json::json!(list));
        rows.push(serde_json::json!(row));
    }
    stop_kmd(&dd);
    rows
}

/// Every session, goal run from a copy next to the kmd it starts.
fn all_sessions(goal: &Path, kmd: (&Path, &str)) -> Vec<serde_json::Value> {
    let with = tempfile::tempdir().expect("tempdir");
    let without = tempfile::tempdir().expect("tempdir");
    for dir in [&with, &without] {
        std::fs::copy(goal, dir.path().join("goal")).expect("copy the goal binary");
    }
    std::fs::copy(kmd.0, with.path().join(kmd.1)).expect("copy the kmd binary");
    let sessions = sessions();
    let mut rows = Vec::new();
    std::thread::scope(|scope| {
        let running: Vec<_> = sessions
            .iter()
            .map(|(name, steps)| {
                let dir = if *name == "without kmd" {
                    &without
                } else {
                    &with
                };
                let dir = dir.path().canonicalize().unwrap();
                scope.spawn(move || session(&dir, name, steps))
            })
            .collect();
        for r in running {
            rows.extend(r.join().expect("a session"));
        }
    });
    rows
}

fn read_fixture() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let file = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut text = String::new();
    flate2::read::GzDecoder::new(file)
        .read_to_string(&mut text)
        .expect("the fixture is gzip");
    text
}

/// The rows that differ, `a` and `b` naming the two sides.
fn differences(want: &[serde_json::Value], got: &[serde_json::Value], b: &str) -> Vec<String> {
    let mut out = Vec::new();
    if want.len() != got.len() {
        out.push(format!("{} rows, {b} {}", want.len(), got.len()));
    }
    for (w, g) in want.iter().zip(got) {
        let keys = ["name", "code", "stdout", "stderr", "list"];
        for key in keys.into_iter().filter(|k| w[k] != g[k]) {
            out.push(format!(
                "{} [{key}]\n  fixture: {}\n  {b}: {}",
                w["name"], w[key], g[key]
            ));
        }
    }
    out
}

fn parse(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .map(|l| serde_json::from_str(l).expect("a JSON row"))
        .collect()
}

#[test]
fn goal_wallets_fixture_matches_goal_rust() {
    let want = parse(&read_fixture());
    let kmd = kmd_rust_binary();
    let got = all_sessions(Path::new(GOAL_RUST_BIN), (&kmd, "kmd-rust"));
    let wrong = differences(&want, &got, "rust");
    assert!(
        wrong.is_empty(),
        "{} fields differ from go:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn goal_wallets_fixture_matches_go_goal() {
    if !mixed_cluster_enabled() {
        eprintln!("Go-parity SKIPPED: set MIXED_CLUSTER=1");
        return;
    }
    let Some(go_goal) = try_ensure_go_binary("GOAL_GO", "goal") else {
        return;
    };
    let Some(go_kmd) = try_ensure_go_binary("KMD_GO", "kmd") else {
        return;
    };
    let got = all_sessions(&go_goal, (&go_kmd, "kmd"));
    if std::env::var("REGEN_GOAL_WALLETS_FIXTURE").is_ok_and(|v| !v.is_empty() && v != "0") {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
        let file = std::fs::File::create(&path).expect("write the fixture");
        let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::best());
        for row in &got {
            writeln!(gz, "{row}").unwrap();
        }
        gz.finish().unwrap();
        return;
    }
    let wrong = differences(&parse(&read_fixture()), &got, "go");
    assert!(
        wrong.is_empty(),
        "{FIXTURE} differs from go's output, regenerate it with REGEN_GOAL_WALLETS_FIXTURE=1:\n{}",
        wrong.join("\n")
    );
}
