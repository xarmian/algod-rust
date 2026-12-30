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

//! What `node catchup` and `account installpartkey` say once algod has started
//! answering (issue #2984). Every expected text is what go v5.1.2 `goal`
//! printed against the same replies.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

/// A status line and a JSON body.
type Reply = (&'static str, String);

const OK: &str = "200 OK";
const BOOM: (&str, &str) = ("500 Internal Server Error", r#"{"message":"boom"}"#);

fn reply(status: &'static str, body: &str) -> Reply {
    (status, body.to_string())
}

/// An algod that answers each `METHOD path` with its replies in turn, repeating
/// the last one. Returns its address.
fn stub(routes: Vec<(String, Vec<Reply>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let routes = Arc::new(Mutex::new(routes.into_iter().collect::<HashMap<_, _>>()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            let mut words = line.split(' ');
            let (method, target) = (words.next().unwrap(), words.next().unwrap());
            let path = target.split('?').next().unwrap();
            let key = format!("{method} {path}");
            let mut length = 0;
            loop {
                let mut header = String::new();
                stream.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
            }
            stream.read_exact(&mut vec![0; length]).unwrap();
            let (status, body) = match routes.lock().unwrap().get_mut(&key) {
                Some(left) if left.len() > 1 => left.remove(0),
                Some(left) => left[0].clone(),
                None => reply("404 Not Found", r#"{"message":"no route"}"#),
            };
            write!(
                stream.get_mut(),
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    addr
}

/// Exit status, stdout and stderr of `goal-rust args -d dir` against `routes`.
fn goal(dir: &Path, routes: Vec<(String, Vec<Reply>)>, args: &[&str]) -> (i32, String, String) {
    std::fs::write(dir.join("algod.net"), format!("{}\n", stub(routes))).unwrap();
    std::fs::write(dir.join("algod.token"), "0".repeat(64)).unwrap();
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

fn route(key: &str, replies: Vec<Reply>) -> (String, Vec<Reply>) {
    (key.to_string(), replies)
}

#[test]
fn node_catchup_reports_what_algod_answers() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let label = format!("5#{}", "A".repeat(52));
    let catchup = format!("/v2/catchup/5%23{}", "A".repeat(52));
    let delete = format!("DELETE {catchup}");
    let post = format!("POST {catchup}");
    let idle = reply(OK, r#"{"last-round":7}"#);
    let running = reply(OK, &format!(r#"{{"last-round":7,"catchpoint":"{label}"}}"#));
    let boom = reply(BOOM.0, BOOM.1);
    let failed = |why: &str| {
        (
            1,
            String::new(),
            format!("Cannot contact Algorand node: HTTP {why}\n"),
        )
    };
    let quiet = (0, String::new(), String::new());
    let abort = |routes| goal(dir, routes, &["node", "catchup", "--abort"]);

    // nothing to abort, so nothing is deleted
    assert_eq!(abort(vec![route("GET /v2/status", vec![idle])]), quiet);
    assert_eq!(
        abort(vec![route("GET /v2/status", vec![boom.clone()])]),
        failed("500 Internal Server Error: boom")
    );
    assert_eq!(
        abort(vec![
            route("GET /v2/status", vec![running.clone()]),
            route(&delete, vec![boom]),
        ]),
        failed("500 Internal Server Error: boom")
    );
    let accepted = reply(OK, &format!(r#"{{"catchup-message":"{label}"}}"#));
    assert_eq!(
        abort(vec![
            route("GET /v2/status", vec![running]),
            route(&delete, vec![accepted]),
        ]),
        quiet
    );

    let start = |answer| {
        goal(
            dir,
            vec![route(&post, vec![answer])],
            &["node", "catchup", &label],
        )
    };
    assert_eq!(
        start(reply("400 Bad Request", r#"{"message":"bad label"}"#)),
        failed("400 Bad Request: bad label")
    );
    // a message other than the label is shown
    assert_eq!(
        start(reply(OK, r#"{"catchup-message":"already there"}"#)),
        (
            0,
            "node response: already there\n".to_string(),
            String::new()
        )
    );
}

#[test]
fn installpartkey_waits_for_the_key_to_be_listed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let part = dir.join("part.bin");
    let install = |listings: Vec<Reply>| {
        std::fs::write(&part, "x").unwrap();
        let routes = vec![
            route(
                "POST /v2/participation",
                vec![reply(OK, r#"{"partId":"PID"}"#)],
            ),
            route("GET /v2/participation", listings),
        ];
        let file = part.to_str().expect("utf-8 path");
        goal(
            dir,
            routes,
            &[
                "account",
                "installpartkey",
                "--partkey",
                file,
                "--delete-input",
            ],
        )
    };
    let unverified = |why: &str| {
        (
            1,
            String::new(),
            format!(
                "Error processing command: unable to verify key installation. Verify key \
                 installation with 'goal account partkeyinfo' and delete '{}', or retry the \
                 command. Error: {why}\n",
                part.display()
            ),
        )
    };
    let none = reply(OK, "[]");
    let listed = reply(
        OK,
        &format!(
            r#"[{{"id":"PID","address":"{}","key":{{}}}}]"#,
            "A".repeat(58)
        ),
    );

    // absent from the first listing, present in the second
    assert_eq!(
        install(vec![none.clone(), listed]),
        (
            0,
            "Participation key installed successfully, Participation ID: PID\n\n".to_string(),
            String::new()
        )
    );
    assert!(!part.exists(), "the installed key file is deleted");

    assert_eq!(
        install(vec![reply(BOOM.0, BOOM.1)]),
        unverified("HTTP 500 Internal Server Error: boom")
    );
    assert!(part.exists());

    // go gives up after a minute
    assert_eq!(
        install(vec![none]),
        unverified("timeout waiting for key to appear")
    );
    assert!(part.exists(), "a key that never appeared is kept");
}
