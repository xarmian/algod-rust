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

//! `goal` commands run as short scripts, go's `goal` and goal-rust alike
//! (issue #2875): every branch a one-command row cannot reach, because it
//! needs a file an earlier command wrote (`clerk send -o`, then `sign`,
//! `multisig merge`, `inspect`, `rawsend`), a wallet, a prompt or a daemon.
//!
//! `fixtures/goal_scripts/<area>.script` holds the scripts and
//! `<area>.jsonl` what go v5.1.2-stable's `goal` did, one row per command:
//! exit code, stdout, stderr, the files the command created or changed
//! (mode and content) or removed, and every request but GETs that algod got.
//! Each script runs in its own data dir with its own mock algod.
//!
//! Script lines (words are split at spaces, `"..."` and `'...'` quote):
//! - `== <name>` starts a script; `# ...` is a comment;
//! - `<args>` runs `goal -d <data dir> <args>` in the data dir, `!raw
//!   <args>` the same without `-d`;
//! - `!wallets` creates the wallets `a` (keys 1 and 2, and a 1-of-2 multisig
//!   of both) and `b` (key 3), unencrypted; key 2 is the default account;
//! - `!file <name> <text>`, `!hex <name> <hex>`, `!cat <out> <in>...`,
//!   `!cut <name> <bytes>`, `!rm <name>`, `!mkdir <name>`, `!chmod <mode>
//!   <name>`, `!exe <name> <text>` prepare files;
//! - `!answer <METHOD> <path> <status> <body>` sets the mock's answer for
//!   the paths starting with `<path>` (a final `$`: that path only),
//!   `!answer-file` takes the body from a file, `!once` is for one request
//!   only and goes first, `!answers` forgets them all;
//! - `!env <NAME> [value]`, `!stdin <text>` and `!pty <prompt> <line>` are
//!   for the next command only.
//!
//! `<A1>`..`<A6>` are the addresses of the keys whose seeds are 32 bytes of
//! 1..6, `<X1>`.. the same with one character changed, `<M1>`.. their
//! mnemonics, `<MSIG>` the 1-of-2 multisig of `!wallets`, `<DD>` the data dir, `<ALGOD>` the mock's
//! address and `<N1>`.. the addresses `account new` and `account multisig
//! new` printed.
//!
//! goal-rust must do the same (default tests, no go needed). With
//! `MIXED_CLUSTER=1` the same files are checked against a real go `goal` and
//! `kmd` (`GOAL_GO` / `KMD_GO` name prebuilt ones), and
//! `REGEN_GOAL_SCRIPTS_FIXTURE=1` rewrites them from go:
//!
//! ```bash
//! MIXED_CLUSTER=1 REGEN_GOAL_SCRIPTS_FIXTURE=1 cargo test -p goal-rust \
//!   --test goal_scripts_e2e go_goal
//! ```

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod common;
use common::pty::{run_in, Stdin};

const GENESIS: &str = r#"{"id":"v1","network":"testnet","proto":"future","alloc":[],"rwd":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I","fees":"FEESINKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANY3ZN3I"}"#;

/// The default answers: suggested parameters, a node at round 5, and a
/// transaction pool that commits everything in round 6.
const ANSWERS: [(&str, &str, &str); 6] = [
    (
        "GET",
        "/v2/transactions/params$",
        r#"{"consensus-version":"future","fee":0,"genesis-hash":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","genesis-id":"v1","last-round":5,"min-fee":1000}"#,
    ),
    (
        "POST",
        "/v2/transactions$",
        r#"{"txId":"TXIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    ),
    (
        "GET",
        "/v2/transactions/pending/",
        r#"{"confirmed-round":6,"pool-error":"","txn":{"sig":"AA==","txn":{"type":"pay"}}}"#,
    ),
    (
        "GET",
        "/v2/status",
        r#"{"catchup-time":0,"last-round":5,"last-version":"future","next-version":"future","next-version-round":6,"next-version-supported":true,"stopped-at-unsupported-round":false,"time-since-last-round":0}"#,
    ),
    (
        "GET",
        "/versions$",
        r#"{"versions":["v2"],"genesis_id":"v1","genesis_hash_b64":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","build":{"major":5,"minor":1,"build_number":2,"commit_hash":"c0ffee","branch":"rel/stable","channel":"stable"}}"#,
    ),
    ("GET", "/genesis$", GENESIS),
];

struct Answer {
    method: String,
    path: String,
    status: u16,
    body: Vec<u8>,
    once: bool,
}

#[derive(Default)]
struct Algod {
    answers: Vec<Answer>,
    requests: Vec<String>,
}

fn path_matches(pattern: &str, path: &str) -> bool {
    match pattern.strip_suffix('$') {
        Some(exact) => path == exact || path.split('?').next() == Some(exact),
        None => path.starts_with(pattern),
    }
}

fn readable(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(t) if !t.contains('\0') => t.to_string(),
        _ => format!("base64:{}", data_encoding::BASE64.encode(bytes)),
    }
}

fn answer(algod: &Mutex<Algod>, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut a = algod.lock().unwrap();
    if method != "GET" {
        a.requests
            .push(format!("{method} {path} {}", readable(body)));
    }
    let matches = |a: &Answer| a.method == method && path_matches(&a.path, path);
    if let Some(i) = a.answers.iter().position(|a| a.once && matches(a)) {
        let a = a.answers.remove(i);
        return (a.status, a.body);
    }
    // the last matching `!answer` wins
    if let Some(a) = a.answers.iter().rev().find(|a| matches(a)) {
        return (a.status, a.body.clone());
    }
    for (m, p, b) in ANSWERS {
        if m == method && path_matches(p, path) {
            return (200, b.as_bytes().to_vec());
        }
    }
    (404, br#"{"message":"not found"}"#.to_vec())
}

/// Serve `algod` on a fresh port until the test process exits.
fn spawn_algod(algod: Arc<Mutex<Algod>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let algod = algod.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    return;
                }
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let mut words = first.split_whitespace();
                let method = words.next().unwrap_or("");
                let path = words.next().unwrap_or("");
                let (status, body) = answer(&algod, method, path, &body);
                let reason = match status {
                    // no answer at all
                    0 => return,
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Internal Server Error",
                };
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            });
        }
    });
    port
}

/// `(mnemonic, address)` of the key whose seed is 32 bytes of `b`.
fn key(b: u8) -> (String, String) {
    let seed = [b; 32];
    let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    (
        algo_consensus_crypto::key_to_mnemonic(&seed).expect("mnemonic"),
        algo_types::Address(pk).to_string(),
    )
}

/// The address of the 1-of-2 multisig `!wallets` makes.
fn multisig_address() -> String {
    let pk = |b| {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
            .verifying_key()
            .to_bytes()
    };
    algo_consensus_crypto::multisig_addr_gen(1, 1, &[pk(1), pk(2)])
        .expect("address")
        .to_string()
}

fn one_character_changed(address: &str) -> String {
    let other = if address.as_bytes()[12] == b'A' {
        "B"
    } else {
        "A"
    };
    [&address[..12], other, &address[13..]].concat()
}

/// Split a script line into words.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' => out.extend(cur.take()),
            '\'' => {
                let w = cur.get_or_insert_with(String::new);
                w.extend(chars.by_ref().take_while(|c| *c != '\''));
            }
            '"' => {
                let w = cur.get_or_insert_with(String::new);
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some('n') => w.push('\n'),
                            Some('t') => w.push('\t'),
                            Some('r') => w.push('\r'),
                            Some(c) => w.push(c),
                            None => {}
                        },
                        c => w.push(c),
                    }
                }
            }
            c => cur.get_or_insert_with(String::new).push(c),
        }
    }
    out.extend(cur);
    out
}

struct Host {
    goal: PathBuf,
    dd: PathBuf,
    home: PathBuf,
    port: u16,
    algod: Arc<Mutex<Algod>>,
    /// The addresses goal made up, in order of appearance.
    new_addresses: Vec<String>,
}

type Files = BTreeMap<String, (u32, Option<Vec<u8>>)>;

impl Host {
    fn expand(&self, word: &str) -> String {
        let mut w = word
            .replace("<DD>", self.dd.to_str().unwrap())
            .replace("<HOME>", self.home.to_str().unwrap())
            .replace("<BIN>", self.goal.parent().unwrap().to_str().unwrap())
            .replace("<ALGOD>", &format!("127.0.0.1:{}", self.port))
            .replace("<MSIG>", &multisig_address());
        for i in 1..=6u8 {
            if w.contains(&format!("{i}>")) {
                let (mnemonic, address) = key(i);
                w = w
                    .replace(&format!("<A{i}>"), &address)
                    .replace(&format!("<X{i}>"), &one_character_changed(&address))
                    .replace(&format!("<M{i}>"), &mnemonic);
            }
        }
        for (i, a) in self.new_addresses.iter().enumerate() {
            w = w.replace(&format!("<N{}>", i + 1), a);
        }
        w
    }

    /// The reverse of [`Self::expand`] for what a command printed or wrote.
    fn mask(&self, bytes: &[u8]) -> String {
        let mut t = readable(bytes)
            .replace(self.dd.to_str().unwrap(), "<DD>")
            .replace(self.home.to_str().unwrap(), "<HOME>")
            .replace(self.goal.parent().unwrap().to_str().unwrap(), "<BIN>")
            .replace(&format!("127.0.0.1:{}", self.port), "<ALGOD>");
        if let Ok(net) = std::fs::read_to_string(self.dd.join("kmd-v0.5/kmd.net")) {
            t = t.replace(net.trim(), "<KMD>");
        }
        for (i, a) in self.new_addresses.iter().enumerate() {
            t = t.replace(a, &format!("<N{}>", i + 1));
        }
        // go lists its protocols in the order of a map
        if let Some((head, versions)) = t.split_once("Possible versions:\n") {
            let mut versions: Vec<&str> = versions.lines().collect();
            versions.sort_unstable();
            t = format!("{head}Possible versions:\n{}\n", versions.join("\n"));
        }
        t
    }

    /// Every file and directory of the data dir and the home dir; kmd's own
    /// files and the cached wallet handles, named after random ids, are left
    /// out.
    fn files(&self) -> Files {
        fn walk(root: &Path, dir: &Path, label: &str, out: &mut Files) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                let rel = p.strip_prefix(root).unwrap().to_str().unwrap();
                if ["kmd-v0.5", "goal.cache", "algod.net"].contains(&rel) {
                    continue;
                }
                let meta = std::fs::symlink_metadata(&p).expect("metadata");
                let content = if meta.is_dir() {
                    walk(root, &p, label, out);
                    None
                } else {
                    std::fs::read(&p).ok()
                };
                out.insert(
                    format!("{label}{rel}"),
                    (meta.permissions().mode() & 0o777, content),
                );
            }
        }
        let mut out = Files::new();
        walk(&self.dd, &self.dd, "", &mut out);
        walk(&self.home, &self.home, "~/", &mut out);
        out
    }

    fn wallets(&self) {
        // Cheap scrypt parameters, so a debug kmd-rust creates wallets
        // quickly; the kmd dir must be private for goal to start kmd in it.
        let kmd_dir = self.dd.join("kmd-v0.5");
        std::fs::create_dir(&kmd_dir).unwrap();
        std::fs::set_permissions(&kmd_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = json!({
            "drivers": {
                "sqlite": {"scrypt": {"scrypt_n": 1024, "scrypt_r": 1, "scrypt_p": 1},
                           "allow_unsafe_scrypt": true},
            },
            "session_lifetime_secs": 600,
        });
        std::fs::write(kmd_dir.join("kmd_config.json"), cfg.to_string()).unwrap();
        for step in [
            "wallet new a --unencrypted --no-display-seed",
            "wallet new b --unencrypted --no-display-seed",
            "account import -w a --mnemonic '<M1>'",
            "account import -w a --mnemonic '<M2>'",
            "account import -w b --mnemonic '<M3>'",
            "account multisig new <A1> <A2> -T 1 -w a",
            "account -f Unnamed-1",
        ] {
            let ran = self.run(&words(step), Stdin::Null, &[], true);
            assert_eq!(
                ran.code,
                Some(0),
                "setup {step:?} failed: {} {}",
                readable(&ran.stdout),
                readable(&ran.stderr)
            );
        }
    }

    fn run(
        &self,
        args: &[String],
        stdin: Stdin<'_>,
        envs: &[(String, String)],
        with_dd: bool,
    ) -> common::pty::Ran {
        let mut all: Vec<String> = Vec::new();
        if with_dd {
            all.extend(["-d".to_string(), "<DD>".to_string()]);
        }
        all.extend_from_slice(args);
        let all: Vec<String> = all.iter().map(|a| self.expand(a)).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let envs: Vec<(String, String)> = [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", self.home.to_str().unwrap()),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .chain(envs.iter().map(|(k, v)| (k.clone(), self.expand(v))))
        .collect();
        let envs: Vec<(&str, &str)> = envs.iter().map(|(k, v)| (&**k, &**v)).collect();
        run_in(&self.goal, &self.dd, &all, stdin, &envs)
    }
}

/// Stop the daemon whose pid is in `file`.
fn stop(file: &Path) {
    let Ok(pid) = std::fs::read_to_string(file) else {
        return;
    };
    let Ok(pid) = pid.trim().parse::<libc::pid_t>() else {
        return;
    };
    // SAFETY: signals to the pid the daemon wrote; the data dir is ours.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        // SAFETY: as above.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: as above.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// Run one script; a row per command.
fn run_script(goal: &Path, name: &str, lines: &[&str]) -> Vec<Value> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().canonicalize().unwrap();
    let algod = Arc::new(Mutex::new(Algod::default()));
    let port = spawn_algod(algod.clone());
    let mut host = Host {
        goal: goal.to_path_buf(),
        dd: root.join("data"),
        home: root.join("home"),
        port,
        algod,
        new_addresses: Vec::new(),
    };
    std::fs::create_dir(&host.dd).unwrap();
    std::fs::create_dir(&host.home).unwrap();
    let dd = host.dd.clone();
    std::fs::write(dd.join("genesis.json"), GENESIS).unwrap();
    std::fs::write(dd.join("algod.net"), format!("127.0.0.1:{port}\n")).unwrap();
    std::fs::write(dd.join("algod.token"), "a".repeat(64)).unwrap();
    std::fs::create_dir(dd.join("testnet-v1")).unwrap();

    let mut rows = Vec::new();
    let mut envs: Vec<(String, String)> = Vec::new();
    let mut stdin: Option<String> = None;
    let mut pty: Vec<(String, String)> = Vec::new();
    for line in lines {
        let w = words(line);
        let arg = |i: usize| host.expand(w.get(i).unwrap_or_else(|| panic!("{name}: {line}")));
        let path = |i: usize| dd.join(arg(i));
        match w[0].as_str() {
            "!wallets" => host.wallets(),
            "!file" => std::fs::write(path(1), arg(2)).unwrap(),
            "!hex" => std::fs::write(path(1), hex::decode(arg(2)).unwrap()).unwrap(),
            "!exe" => {
                std::fs::write(path(1), arg(2)).unwrap();
                std::fs::set_permissions(path(1), std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            "!cat" => {
                let mut all = Vec::new();
                for i in 2..w.len() {
                    all.extend(std::fs::read(path(i)).unwrap());
                }
                std::fs::write(path(1), all).unwrap();
            }
            "!cut" => {
                let mut b = std::fs::read(path(1)).unwrap();
                b.truncate(arg(2).parse().unwrap());
                std::fs::write(path(1), b).unwrap();
            }
            "!rm" => {
                let p = path(1);
                if p.is_dir() {
                    std::fs::remove_dir_all(p).unwrap();
                } else {
                    std::fs::remove_file(p).unwrap();
                }
            }
            "!mkdir" => std::fs::create_dir_all(path(1)).unwrap(),
            "!chmod" => {
                let mode = u32::from_str_radix(&arg(1), 8).unwrap();
                std::fs::set_permissions(path(2), std::fs::Permissions::from_mode(mode)).unwrap();
            }
            "!answer" | "!answer-file" | "!once" => {
                let a = Answer {
                    method: arg(1),
                    path: arg(2),
                    status: arg(3).parse().unwrap(),
                    body: if w[0] == "!answer-file" {
                        std::fs::read(path(4)).unwrap()
                    } else {
                        arg(4).into_bytes()
                    },
                    once: w[0] == "!once",
                };
                host.algod.lock().unwrap().answers.push(a);
            }
            "!answers" => host.algod.lock().unwrap().answers.clear(),
            "!env" => envs.push((w[1].clone(), w.get(2).cloned().unwrap_or_default())),
            "!stdin" => stdin = Some(arg(1)),
            "!pty" => pty.push((arg(1), arg(2))),
            _ => {
                let (with_dd, args) = match w[0].as_str() {
                    "!raw" => (false, &w[1..]),
                    c => {
                        assert!(!c.starts_with('!'), "{name}: unknown directive {line}");
                        (true, &w[..])
                    }
                };
                let before = host.files();
                let answers: Vec<(&str, &str)> = pty.iter().map(|(p, l)| (&**p, &**l)).collect();
                let input = match (&stdin, answers.is_empty()) {
                    (Some(s), _) => Stdin::Pipe(s),
                    (None, false) => Stdin::PtyAnswers(&answers),
                    (None, true) => Stdin::Null,
                };
                let ran = host.run(args, input, &envs, with_dd);
                for l in readable(&ran.stdout).lines() {
                    if l.starts_with("Created new account with address ") {
                        host.new_addresses
                            .push(l.rsplit(' ').next().unwrap().to_string());
                    }
                }
                let after = host.files();
                let mut files = serde_json::Map::new();
                for (f, (mode, content)) in &after {
                    if before.get(f) != after.get(f) {
                        let content = match content {
                            Some(c) => host.mask(c),
                            None => "<dir>".to_string(),
                        };
                        files.insert(
                            host.mask(f.as_bytes()),
                            json!([format!("{mode:o}"), content]),
                        );
                    }
                }
                for f in before.keys().filter(|f| !after.contains_key(*f)) {
                    files.insert(host.mask(f.as_bytes()), Value::Null);
                }
                let requests: Vec<String> =
                    std::mem::take(&mut host.algod.lock().unwrap().requests)
                        .iter()
                        .map(|r| host.mask(r.as_bytes()))
                        .collect();
                rows.push(json!({
                    "script": name,
                    "cmd": line,
                    "code": ran.code,
                    "out": host.mask(&ran.stdout),
                    "err": host.mask(&ran.stderr),
                    "files": files,
                    "requests": requests,
                }));
                envs.clear();
                stdin = None;
                pty.clear();
            }
        }
    }
    stop(&dd.join("kmd-v0.5/kmd.pid"));
    stop(&dd.join("algod.pid"));
    rows
}

fn fixture(name: String) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/goal_scripts")
        .join(name)
}

/// The rows of every script of `area`, a few scripts at a time, run with a
/// copy of `goal` that has a kmd (`(binary, its name next to goal)`) next to
/// it.
fn run_area(area: &str, goal: &Path, kmd: (&Path, &str)) -> Vec<Value> {
    let bin_tmp = tempfile::tempdir().expect("tempdir");
    let bin_dir = bin_tmp.path().canonicalize().unwrap();
    let copy = bin_dir.join("goal");
    std::fs::copy(goal, &copy).expect("copy the goal binary");
    std::fs::copy(kmd.0, bin_dir.join(kmd.1)).expect("copy the kmd binary");
    let text = std::fs::read_to_string(fixture(format!("{area}.script"))).expect("script file");
    let mut scripts: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("== ") {
            scripts.push((name, Vec::new()));
        } else if !line.is_empty() && !line.starts_with('#') {
            scripts.last_mut().expect("a `== name` line").1.push(line);
        }
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<BTreeMap<usize, Vec<Value>>> = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((name, lines)) = scripts.get(i) else {
                    return;
                };
                let rows = run_script(&copy, name, lines);
                done.lock().unwrap().insert(i, rows);
            });
        }
    });
    done.into_inner().unwrap().into_values().flatten().collect()
}

fn check_goal_rust(area: &str) {
    let want: Vec<Value> = std::fs::read_to_string(fixture(format!("{area}.jsonl")))
        .expect("fixture file")
        .lines()
        .map(|l| serde_json::from_str(l).expect("fixture row is JSON"))
        .collect();
    let kmd = common::kmd_rust_binary();
    let got = run_area(
        area,
        Path::new(env!("CARGO_BIN_EXE_goal-rust")),
        (&kmd, "kmd-rust"),
    );
    assert_eq!(got.len(), want.len(), "{area}.jsonl is out of date");
    let mut report = String::new();
    let mut differing = 0;
    for (w, g) in want.iter().zip(&got) {
        if w == g {
            continue;
        }
        differing += 1;
        report += &format!("[{}] {}\n", w["script"].as_str().unwrap(), w["cmd"]);
        for field in ["cmd", "code", "out", "err", "files", "requests"] {
            if w[field] != g[field] {
                report += &format!(
                    "  {field}\n    go:   {}\n    rust: {}\n",
                    w[field], g[field]
                );
            }
        }
    }
    assert!(
        differing == 0,
        "{differing} of {} commands differ from go:\n{report}",
        want.len()
    );
}

fn check_go_goal(area: &str) {
    if !common::mixed_cluster_enabled() {
        eprintln!("Go-parity SKIPPED: set MIXED_CLUSTER=1");
        return;
    }
    let (Some(goal), Some(kmd)) = (
        common::try_ensure_go_binary("GOAL_GO", "goal"),
        common::try_ensure_go_binary("KMD_GO", "kmd"),
    ) else {
        return;
    };
    let text: String = run_area(area, &goal, (&kmd, "kmd"))
        .iter()
        .map(|r| format!("{r}\n"))
        .collect();
    let path = fixture(format!("{area}.jsonl"));
    if std::env::var("REGEN_GOAL_SCRIPTS_FIXTURE").is_ok_and(|v| !v.is_empty() && v != "0") {
        std::fs::write(&path, text).expect("write the fixture");
        return;
    }
    let committed = std::fs::read_to_string(&path).expect("fixture file");
    let stale: Vec<String> = committed
        .lines()
        .zip(text.lines())
        .filter(|(c, g)| c != g)
        .map(|(c, g)| format!("  fixture: {c}\n  go:      {g}"))
        .collect();
    assert!(
        committed.lines().count() == text.lines().count() && stale.is_empty(),
        "{} differs from go's output: regenerate it with REGEN_GOAL_SCRIPTS_FIXTURE=1\n{}",
        path.display(),
        stale.join("\n")
    );
}

#[test]
fn app_commands_match_go() {
    check_goal_rust("app");
}

#[test]
fn go_goal_app_fixture_is_current() {
    check_go_goal("app");
}

#[test]
fn asset_commands_match_go() {
    check_goal_rust("asset");
}

#[test]
fn go_goal_asset_fixture_is_current() {
    check_go_goal("asset");
}

#[test]
fn clerk_commands_match_go() {
    check_goal_rust("clerk");
}

#[test]
fn go_goal_clerk_fixture_is_current() {
    check_go_goal("clerk");
}
