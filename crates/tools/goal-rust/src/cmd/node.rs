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

//! `goal-rust node status` — port of `../go-algorand/cmd/goal/node.go:
//! 412-517` (`statusCmd`, `getStatus`, `makeStatusString`).
//!
//! Output text is byte-identical to Go's `goal node status` for the
//! three branches the format strings expose (steady-state,
//! catchpoint-catchup, consensus-upgrade voting).

use algo_types::go_url::parse_host_or_url_or_multiaddr;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use algo_rest_client::{AlgodVersions, NodeStatus};

use crate::algod_rest;
use crate::data_dir::{read_algod_admin_token, read_algod_net, read_algod_token};
use crate::formatting::report_error_text;
use crate::go_codec_json;
use crate::go_http;
use crate::groups::node::StatusArgs;

/// Mirrors `messages.go:64` (`infoNodeStatus`).
const INFO_NODE_STATUS: &str = "Last committed block: {}\nTime since last block: {}\nSync Time: {}\nLast consensus protocol: {}\nNext consensus protocol: {}\nRound for next consensus protocol: {}\nNext consensus protocol supported: {}";

/// Mirrors `messages.go:65`.
const INFO_NODE_STATUS_UPGRADE_VOTING: &str = "Consensus upgrade state: Voting\nYes votes: {}\nNo votes: {}\nVotes remaining: {}\nYes votes required: {}\nVote window close round: {}";

/// Mirrors `messages.go:66`.
const INFO_NODE_STATUS_UPGRADE_SCHEDULED: &str = "Consensus upgrade state: Scheduled";

/// Mirrors `messages.go:67`.
const CATCHUP_STOPPED_ON_UNSUPPORTED: &str =
    "Last supported block ({}) is committed. The next block consensus protocol is not supported. Catchup service is stopped.";

/// Mirrors `messages.go:68`.
const INFO_NODE_CATCHPOINT_CATCHUP_STATUS: &str =
    "Last committed block: {}\nSync Time: {}\nCatchpoint: {}";

/// Mirrors `messages.go:69`.
const INFO_NODE_CATCHPOINT_CATCHUP_ACCOUNTS: &str = "Catchpoint total accounts: {}\nCatchpoint accounts processed: {}\nCatchpoint accounts verified: {}\nCatchpoint total KVs: {}\nCatchpoint KVs processed: {}\nCatchpoint KVs verified: {}";

/// Mirrors `messages.go:70`.
const INFO_NODE_CATCHPOINT_CATCHUP_BLOCKS: &str =
    "Catchpoint total blocks: {}\nCatchpoint downloaded blocks: {}";

/// Mirrors `messages.go:71`.
const NODE_LAST_CATCHPOINT: &str = "Last Catchpoint: {}";

/// Mirrors `messages.go:76` (`errorNodeStatus`).
const ERROR_NODE_STATUS: &str = "Cannot contact Algorand node: {}";

/// Mirrors `messages.go:78`.
const ERROR_NODE_RUNNING: &str = "Node must be stopped before writing APIToken";

/// Mirrors `messages.go:79`.
const ERROR_NODE_FAIL_GEN_TOKEN: &str = "Cannot generate API token: {}";

/// Mirrors `messages.go:85`.
const INFO_NODE_WROTE_TOKEN: &str = "Successfully wrote new API token: {}";

/// Token filename rotated by `goal node generatetoken`. Tracks Go's
/// `tokens.AlgodTokenFilename` — `node.go:402` passes this filename
/// to `tokens.GenerateAPIToken`. Note: this is `algod.token`, NOT
/// `algod.admin.token`; the original TASK-224 spec named the admin
/// variant but Go's source rotates the public token. We mirror Go.
const ALGOD_TOKEN_ROTATE_FILE: &str = "algod.token";

/// Top-level entry point invoked from `groups::node::run`: go's
/// `datadir.OnDataDirs(getStatus)`.
pub fn run_status(args: StatusArgs, cli_d: Vec<PathBuf>) -> ExitCode {
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(dirs) => dirs,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    run_status_of(&dirs, args.watch)
}

/// go's `datadir.OnDataDirs(getStatus)`, as `goal node status` and `goal
/// report` run it: `getStatus` exits at the first failure (`reportErrorf`),
/// so the data dirs after a failing one are not visited.
pub(crate) fn run_status_of(dirs: &[PathBuf], watch_ms: u64) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    for dir in dirs {
        if multi {
            // Mirrors `cmd/util/datadir/messages.go:infoDataDir`.
            println!("[Data Directory: {}]", dir.display());
        }
        if get_status(&runtime, dir, watch_ms).is_err() {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

/// Port of `getStatus(dataDir string)`. Loops printing status (with
/// `--watch`'s ANSI cleanup between frames) until single-shot mode
/// breaks out.
fn get_status(rt: &tokio::runtime::Runtime, data_dir: &Path, watch_ms: u64) -> Result<(), ()> {
    /// ANSI cursor-up + delete-line. Same constants Go uses
    /// (`node.go:425-426`).
    const CUU: &str = "\x1b[A";
    const DL: &str = "\x1b[M";

    let endpoint = build_endpoint(data_dir)?;

    let mut cleanup_fmt = String::new();
    loop {
        let stat = match fetch_status(rt, &endpoint) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return Err(());
            }
        };
        let vers = match fetch_versions(rt, &endpoint) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return Err(());
            }
        };

        let mut status_str = format!("{cleanup_fmt}{}\n", make_status_string(&stat));
        if !vers.genesis_id.is_empty() {
            status_str = format!("{status_str}Genesis ID: {}\n", vers.genesis_id);
        }
        status_str = format!("{status_str}Genesis hash: {}", vers.genesis_hash_b64);
        crate::println_raw!("{status_str}");

        if watch_ms == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(watch_ms));
        cleanup_fmt = String::new();
        let lines = status_str.split('\n').count();
        for _ in 0..lines {
            cleanup_fmt.push_str(CUU);
            cleanup_fmt.push_str(DL);
        }
    }
    Ok(())
}

/// `messages.go` strings used by start/stop/restart.
const INFO_NODE_START: &str = "Algorand node successfully started!";
const INFO_NODE_ALREADY_STARTED: &str = "Algorand node was already started!";
const INFO_NODE_DID_NOT_RESTART: &str = "Algorand node did not restart. The node is still running!";
const INFO_NODE_SUCCESSFULLY_STOPPED: &str = "The node was successfully stopped.";
const ERROR_NODE_NOT_DETECTED: &str = "Algorand node does not appear to be running: ";
const ERROR_NODE_FAILED_TO_START: &str = "Algorand node failed to start: ";
const ERROR_KILL: &str = "Cannot kill node: ";

/// go: `verifyPeerDialArg` -- every `;`-separated entry must parse as
/// `network/addr.ParseHostOrURLOrMultiaddr`. Returns go's error text for the
/// offending entry.
pub fn verify_peer_dial_arg(peers: &str) -> Result<(), String> {
    for peer in peers.split(';') {
        if let Err(why) = parse_host_or_url_or_multiaddr(peer) {
            return Err(format!(
                "Provided peer '{peer}' is not a valid peer address : {why}"
            ));
        }
    }
    Ok(())
}

fn start_args(flags: &crate::groups::node::StartFlags) -> crate::nodecontrol::StartArgs {
    crate::nodecontrol::StartArgs {
        peer_address: flags.peer.clone(),
        listen_ip: flags.listen.clone(),
        telemetry_override: flags.telemetry.clone(),
    }
}

/// Port of `startCmd` (`node.go:236-278`).
pub fn run_start(flags: crate::groups::node::StartFlags, cli_d: Vec<PathBuf>) -> ExitCode {
    if let Err(e) = preflight_start(&flags) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    for dir in &dirs {
        if multi {
            println!("{}{}]", crate::data_dir::INFO_DATA_DIR_FMT, dir.display());
        }
        let nc = crate::nodecontrol::NodeController::new(dir);
        match nc.start_algod(&start_args(&flags)) {
            Ok(true) => println!("{INFO_NODE_ALREADY_STARTED}"),
            Ok(false) => println!("{INFO_NODE_START}"),
            Err(e) => {
                eprintln!("{ERROR_NODE_FAILED_TO_START}{e}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

/// Port of `stopCmd` (`node.go:289-315`).
pub fn run_stop(cli_d: Vec<PathBuf>) -> ExitCode {
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    for dir in &dirs {
        if multi {
            println!("{}{}]", crate::data_dir::INFO_DATA_DIR_FMT, dir.display());
        }
        let nc = crate::nodecontrol::NodeController::new(dir);
        if let Err(e) = nc.stop_algod() {
            eprintln!("{ERROR_KILL}{e}");
            return ExitCode::from(1);
        }
        println!("{INFO_NODE_SUCCESSFULLY_STOPPED}");
    }
    ExitCode::SUCCESS
}

/// Port of `restartCmd` (`node.go:317-378`): stop (if a pid is found), pause
/// a second, then start.
pub fn run_restart(flags: crate::groups::node::StartFlags, cli_d: Vec<PathBuf>) -> ExitCode {
    if let Err(e) = preflight_start(&flags) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    for dir in &dirs {
        if multi {
            println!("{}{}]", crate::data_dir::INFO_DATA_DIR_FMT, dir.display());
        }
        let nc = crate::nodecontrol::NodeController::new(dir);
        match nc.algod_pid() {
            Err(e) => {
                println!("{ERROR_NODE_NOT_DETECTED}{e}");
                println!("Attempting to start the Algorand node anyway...");
            }
            Ok(_) => match nc.stop_algod() {
                Err(e) => {
                    println!("{ERROR_KILL}{e}");
                    println!("Attempting to start the Algorand node anyway...");
                }
                Ok(()) => println!("{INFO_NODE_SUCCESSFULLY_STOPPED}"),
            },
        }
        // brief sleep to allow the node to finish shutting down
        std::thread::sleep(Duration::from_secs(1));
        match nc.start_algod(&start_args(&flags)) {
            Ok(true) => println!("{INFO_NODE_DID_NOT_RESTART}"),
            Ok(false) => println!("{INFO_NODE_START}"),
            Err(e) => {
                eprintln!("{ERROR_NODE_FAILED_TO_START}{e}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

fn preflight_start(flags: &crate::groups::node::StartFlags) -> Result<(), String> {
    if let Some(peers) = flags.peer.as_deref().filter(|p| !p.is_empty()) {
        verify_peer_dial_arg(peers)?;
    }
    if flags.hosted {
        return Err(
            "Running algod hosted by algoh (-H) is not supported by algod-rust".to_string(),
        );
    }
    Ok(())
}

// ---- catchup / wait / pendingtxns (issue #1992) ----------------------------------

const ERROR_TOO_MANY_CATCHPOINT_LABELS: &str = "The catchup command expect a single catchpoint";
const ERROR_CATCHPOINT_LABEL_PARSING_FAILED: &str = "The provided catchpoint is not a valid one";
const ERROR_CATCHPOINT_LABEL_MISSING: &str = "A catchpoint argument is needed: ";
const ERROR_UNABLE_TO_LOOKUP_CATCHPOINT_LABEL: &str = "Unable to fetch catchpoint label";
const ERROR_ABORTED_PER_USER_REQUEST: &str = "Aborted";
const CATCHPOINT_URL: &str =
    "https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/{}/latest.catchpoint";
const NODE_CONFIRM_IMPLICIT_CATCHPOINT: &str = "Fast catchup to {} is about to start.\nUsing external catchpoints is not a secure practice and should not be done for consensus participating nodes.\nType 'yes' to accept the risk and continue: ";
const INFO_NODE_PENDING_TXNS_DESCRIPTION: &str =
    "Pending Transactions (Truncated max={}, Total in pool={}): ";
const INFO_NODE_NO_PENDING_TXNS_DESCRIPTION: &str = "None";
const ERROR_TIMED_OUT_WAITING: &str = "Timed out waiting for node to make progress";

/// go: `catchpointCmdArgument` -- at most one positional, and it must be a
/// well-formed catchpoint label. Returns the label, if given.
pub fn validate_catchpoint_args(args: &[String]) -> Result<Option<String>, String> {
    let mut label: Option<String> = None;
    for arg in args {
        match parse_catchpoint_label(arg) {
            Ok(()) => {}
            Err(CatchpointLabelError::ParsingFailed) => {
                return Err(ERROR_CATCHPOINT_LABEL_PARSING_FAILED.to_string());
            }
            Err(CatchpointLabelError::Other(e)) => return Err(e),
        }
        if label.is_some() {
            return Err(ERROR_TOO_MANY_CATCHPOINT_LABELS.to_string());
        }
        label = Some(arg.clone());
    }
    Ok(label)
}

/// go: `fmt.Sprintf(catchpointURL, genesis)` with `genesis` the part of the
/// genesis ID before the first `-`.
pub fn catchpoint_lookup_url(genesis_id: &str) -> String {
    let channel = genesis_id.split('-').next().unwrap_or("");
    CATCHPOINT_URL.replacen("{}", channel, 1)
}

/// The text `goal node pendingtxns` prints for the REST API's
/// `{"top-transactions": [...], "total-transactions": N}` document.
pub fn format_pending_txns(doc: &serde_json::Value, max: u64) -> String {
    let total = doc
        .get("total-transactions")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut out = format_message(
        INFO_NODE_PENDING_TXNS_DESCRIPTION,
        &[&max.to_string(), &total.to_string()],
    );
    out.push('\n');
    let txns = doc
        .get("top-transactions")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if txns.is_empty() {
        out.push_str(INFO_NODE_NO_PENDING_TXNS_DESCRIPTION);
        out.push('\n');
    }
    for txn in txns {
        // DIVERGENCE DIV-002: go prints `json.MarshalIndent` of its decoded
        // SignedTxn structs (Go field names); this prints the REST API's JSON
        // form of the same transaction, indented the same way (4 spaces).
        out.push_str(&indent4(txn));
        out.push('\n');
    }
    out
}

/// go: one `ReadString('\n')` (its error ignored) without the `\n` is `yes`.
fn consent_given(input: &mut impl BufRead) -> bool {
    let mut line = Vec::new();
    let _ = input.read_until(b'\n', &mut line);
    line.strip_suffix(b"\n").unwrap_or(&line) == b"yes"
}

fn indent4(v: &serde_json::Value) -> String {
    use serde::Serialize as _;
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    if v.serialize(&mut ser).is_err() {
        return v.to_string();
    }
    String::from_utf8(buf).unwrap_or_else(|_| v.to_string())
}

fn runtime() -> Result<tokio::runtime::Runtime, ExitCode> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            eprintln!("tokio runtime: {e}");
            ExitCode::from(1)
        })
}

/// go: `HTTPError.Error()` is `HTTP <status>: <message>` (`extractError`):
/// the message is the body decoded as a `model.ErrorResponse` (its
/// `message`, matched case-insensitively like `encoding/json`), else the
/// raw body, keeping only printable ASCII (`filterASCII`).
pub fn http_error_text(status: reqwest::StatusCode, body: &str) -> String {
    format!("HTTP {status}: {}", algod_rest::error_message(body))
}

/// go: `reportErrorf(errorNodeStatus, err)`.
fn node_status_error(e: &str) -> String {
    report_error_text(&format_message(ERROR_NODE_STATUS, &[e]))
}

/// Port of `catchupCmd` (`node.go:155-212`).
pub fn run_catchup(args: crate::groups::node::CatchupArgs, cli_d: Vec<PathBuf>) -> ExitCode {
    let mut catchpoint = match validate_catchpoint_args(&args.catchpoint) {
        Ok(l) => l.unwrap_or_default(),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let rt = match runtime() {
        Ok(r) => r,
        Err(code) => return code,
    };
    let multi = dirs.len() > 1;
    for dir in &dirs {
        if multi {
            println!("{}{}]", crate::data_dir::INFO_DATA_DIR_FMT, dir.display());
        }
        let (url, token) = match client_endpoint(dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
        };
        let endpoint = (url, token);

        if args.abort {
            // go: libgoal AbortCatchup -- only when a catchup is running
            let status = match fetch_status(&rt, &endpoint) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", node_status_error(&e));
                    return ExitCode::from(1);
                }
            };
            let Some(label) = status.catchpoint.filter(|c| !c.is_empty()) else {
                continue; // not catching up: no error
            };
            if let Err(e) = algod_rest::delete(
                &rt,
                &endpoint,
                &format!("/v2/catchup/{label}"),
                &go_codec_json::CATCHPOINT_RESPONSE,
                false,
            ) {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
            continue;
        }

        // go: the label looked up for the first data dir serves them all
        if catchpoint.is_empty() {
            let versions = match fetch_versions(&rt, &endpoint) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}", node_status_error(&e));
                    return ExitCode::from(1);
                }
            };
            let lookup = catchpoint_lookup_url(&versions.genesis_id);
            catchpoint = match implicit_catchpoint(
                &lookup,
                args.force,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    let mut text = algo_types::raw_text::decode(&e).into_owned();
                    text.push(b'\n');
                    let _ = std::io::stderr().write_all(&text);
                    return ExitCode::from(1);
                }
            };
        }

        // go: `catchupParams{Min}`, `url:"min"` (sent even when 0)
        let min = args.min.to_string();
        let resp = match algod_rest::post_json(
            &rt,
            &endpoint,
            &format!("/v2/catchup/{catchpoint}"),
            &[("min", &min)],
            None,
            &go_codec_json::CATCHPOINT_RESPONSE,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
        };
        let message = resp["catchup-message"].as_str().unwrap_or("");
        if message != catchpoint {
            print!(
                "{}",
                crate::formatting::report_info_text(&format!("node response: {message}"))
            );
        }
    }
    ExitCode::SUCCESS
}

/// Port of `waitCmd` (`node.go:618-647`): exit 0 as soon as the last round
/// differs from the first one read, error after `waittime` seconds.
pub fn run_wait(args: crate::groups::node::WaitArgs, cli_d: Vec<PathBuf>) -> ExitCode {
    let dir = match crate::data_dir::ensure_single_data_dir(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let Ok(endpoint) = build_endpoint(&dir) else {
        return ExitCode::from(1);
    };
    let rt = match runtime() {
        Ok(r) => r,
        Err(code) => return code,
    };
    let start_round = match fetch_status(&rt, &endpoint) {
        Ok(s) => s.last_round,
        Err(e) => {
            eprintln!("{}", node_status_error(&e));
            return ExitCode::from(1);
        }
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(u64::from(args.waittime));
    loop {
        if std::time::Instant::now() >= deadline {
            eprintln!("{ERROR_TIMED_OUT_WAITING}");
            return ExitCode::from(1);
        }
        std::thread::sleep(Duration::from_millis(500));
        match fetch_status(&rt, &endpoint) {
            Ok(s) if s.last_round != start_round => return ExitCode::SUCCESS,
            Ok(_) => {}
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
        }
    }
}

/// Port of `pendingTxnsCmd` (`node.go:584-616`).
pub fn run_pendingtxns(
    args: crate::groups::node::PendingTxnsArgs,
    cli_d: Vec<PathBuf>,
) -> ExitCode {
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let rt = match runtime() {
        Ok(r) => r,
        Err(code) => return code,
    };
    let multi = dirs.len() > 1;
    for dir in &dirs {
        if multi {
            println!("{}{}]", crate::data_dir::INFO_DATA_DIR_FMT, dir.display());
        }
        let (url, token) = match client_endpoint(dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
        };
        // go: `client.GetParsedPendingTransactions(max)`, i.e. `getRaw` of
        // `/v2/transactions/pending?format=msgpack&max=N` through go's REST
        // client, then `protocol.DecodeReflect` (go-codec's msgpack decode)
        // into a `libgoal.PendingTransactions`
        let max = args.max.to_string();
        let fetched = crate::algod_rest::get(
            &rt,
            &(url.clone(), token.clone()),
            "/v2/transactions/pending",
            &[("format", "msgpack"), ("max", &max)],
        )
        .and_then(|body| pending_transactions_doc(&body));
        match fetched {
            Ok(doc) => print!("{}", format_pending_txns(&doc, args.max)),
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

/// go's `protocol.DecodeReflect(resp, &libgoal.PendingTransactions{})`, the
/// decoded transactions in the REST API's JSON form (DIV-002) as the
/// `{"top-transactions", "total-transactions"}` document
/// [`format_pending_txns`] prints, or go-codec's error text.
fn pending_transactions_doc(body: &[u8]) -> Result<serde_json::Value, String> {
    use algo_codec::go_codec_msgpack::{encode, Decoder, GoVal};
    use algo_rest_api::simulate_request_schema::TRANSACTIONS_SIGNEDTXN;
    let decoded = Decoder::new(body)
        .decode(&crate::go_codec_json::PENDING_TRANSACTIONS)
        .map_err(|e| algo_types::raw_text::encode(&e.to_bytes()).into_owned())?;
    let GoVal::Struct(fields) = decoded else {
        return Err("unexpected pending transactions value".to_string());
    };
    let (top, total) = match (fields.first(), fields.get(1)) {
        (Some(GoVal::Slice(top)), Some(GoVal::Uint(total))) => (top.elems(), *total),
        _ => return Err("unexpected pending transactions value".to_string()),
    };
    let mut txns = Vec::with_capacity(top.len());
    for stxn in top {
        let mut bytes = Vec::new();
        encode(stxn, &TRANSACTIONS_SIGNEDTXN, &mut bytes);
        let tree = rmpv::decode::read_value(&mut &bytes[..]).map_err(|e| e.to_string())?;
        // DIVERGENCE DIV-002: the REST API's JSON form of the transaction,
        // not go's `encoding/json` of its `SignedTxn` struct.
        txns.push(algo_rest_api::block_json::signed_txn_tree_to_json(&tree));
    }
    Ok(serde_json::json!({
        "top-transactions": txns,
        "total-transactions": total,
    }))
}

/// Port of `supplyCmd` (`ledger.go`): `ensureAlgodClient(dataDir)`, then
/// `GET /v2/ledger/supply` (issue #2454).
pub fn run_ledger_supply(cli_d: Vec<PathBuf>) -> ExitCode {
    let dir = match crate::data_dir::ensure_single_data_dir(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let (url, token) = match client_endpoint(&dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{}", node_status_error(&e));
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let fetched = algod_rest::get_json(
        &rt,
        &(url, token),
        "/v2/ledger/supply",
        &[],
        &go_codec_json::SUPPLY,
    );
    match fetched {
        Ok(doc) => {
            let field = |k: &str| doc.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
            println!(
                "Round: {}\nTotal Money: {} microAlgos\nOnline Money: {} microAlgos",
                field("current_round"),
                field("total-money"),
                field("online-money")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "{}",
                report_error_text(&format!("Error processing command: {e}"))
            );
            ExitCode::from(1)
        }
    }
}

/// Port of `lastroundCmd` (`node.go:519-534`). Per-data-dir, calls
/// `client.CurrentRound()` and prints `{round}\n`.
pub fn run_lastround(cli_d: Vec<PathBuf>) -> ExitCode {
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    let mut exit = ExitCode::SUCCESS;
    for dir in &dirs {
        if multi {
            println!("[Data Directory: {}]", dir.display());
        }
        let endpoint = match build_endpoint(dir) {
            Ok(e) => e,
            Err(()) => {
                exit = ExitCode::from(1);
                continue;
            }
        };
        match fetch_status(&rt, &endpoint) {
            Ok(stat) => println!("{}", stat.last_round),
            Err(e) => {
                eprintln!("{}", node_status_error(&e));
                exit = ExitCode::from(1);
            }
        }
    }
    exit
}

/// Port of `generateTokenCmd` (`node.go:380-410`). For each data dir:
///
/// 1. Try to contact algod's `/health`. If reachable → print
///    `ERROR_NODE_RUNNING` and exit 1 (matches Go's `client.HealthCheck()`
///    success ⇒ `reportErrorln(errorNodeRunning)`).
/// 2. Generate a fresh 64-hex-char token (32 random bytes encoded).
/// 3. Write it to `<data_dir>/algod.token` with `0600` mode.
/// 4. Print `Successfully wrote new API token: <token>`.
pub fn run_generate_token(cli_d: Vec<PathBuf>) -> ExitCode {
    let dirs = match crate::data_dir::resolve_data_dirs(&cli_d) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let multi = dirs.len() > 1;
    let mut exit = ExitCode::SUCCESS;
    for dir in &dirs {
        if multi {
            println!("[Data Directory: {}]", dir.display());
        }
        // go's `generateTokenCmd` builds its client config with
        // `ensureCacheDir` first (issue #2449).
        crate::goal_client::prepare_or_exit(dir);
        if rt.block_on(algod_is_running(dir)) {
            eprintln!("{ERROR_NODE_RUNNING}");
            exit = ExitCode::from(1);
            continue;
        }
        let token = generate_api_token_hex();
        match write_token(&dir.join(ALGOD_TOKEN_ROTATE_FILE), &token) {
            Ok(()) => println!("{}", format_message(INFO_NODE_WROTE_TOKEN, &[&token])),
            Err(e) => {
                eprintln!(
                    "{}",
                    format_message(ERROR_NODE_FAIL_GEN_TOKEN, &[&e.to_string()]),
                );
                exit = ExitCode::from(1);
            }
        }
    }
    exit
}

/// Liveness probe used by `generatetoken`'s safety guard.
///
/// Returns true iff we can prove algod is reachable on this data
/// dir's `algod.net`:
///
/// - missing `algod.net` ⇒ false (fresh data dir; rotation can
///   proceed, matching Go where HealthCheck would also fail)
/// - TCP connect to `host:port` refused (ECONNREFUSED) ⇒ false
///   (definitely no listener — safe to rotate)
/// - anything else (TCP connect succeeds; or any other connect
///   error like DNS failure, timeout, TLS, route unreachable) ⇒
///   true (conservatively refuse rotation — Codex review TASK-224
///   round 1: a slow-but-running node must not slip past)
///
/// The TCP-first design avoids ambiguity in reqwest's
/// `Error::is_connect`, which lumps DNS failures together with
/// genuine connection refusals.
async fn algod_is_running(data_dir: &Path) -> bool {
    // Distinguish "the file doesn't exist" from other read errors
    // (permission denied, mid-write, etc.). Only the genuinely-
    // missing case is safe to treat as "fresh data dir, no node" —
    // anything else is ambiguous and we refuse rotation (Codex
    // review TASK-224 round 2).
    let net = match std::fs::read_to_string(data_dir.join("algod.net")) {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    // Empty algod.net is ambiguous (partial / truncated write,
    // corrupted data dir). Be conservative — refuse rotation
    // (Codex review TASK-224 round 3).
    if net.is_empty() {
        return true;
    }
    // Strip any scheme prefix so we can hand a bare `host:port` to
    // tokio's TcpStream::connect — that's the form `algod.net`
    // contains in practice.
    let host_port = net
        .strip_prefix("http://")
        .or_else(|| net.strip_prefix("https://"))
        .unwrap_or(&net);
    let host_port = host_port.trim_end_matches('/').to_string();

    let connect = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&host_port),
    )
    .await;

    match connect {
        // Connected → something is listening → refuse rotation.
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            // ECONNREFUSED is the one firm "down" signal. Anything
            // else (DNS, route, permission, …) → conservatively
            // treat as running and refuse rotation.
            e.kind() != std::io::ErrorKind::ConnectionRefused
        }
        // Timeout reaching the host: conservative — refuse rotation.
        Err(_) => true,
    }
}

fn generate_api_token_hex() -> String {
    use rand::Rng;
    // 32 bytes → 64 hex chars. Mirrors Go's
    // `util/tokens/tokens.go:GenerateAPIToken` (entropyLen =
    // (minimumAPITokenLength + 1) / 2 = 32).
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    let mut s = String::with_capacity(64);
    for b in buf {
        use std::fmt::Write;
        // {:02x} matches Go's fmt.Sprintf("%x", tokenBytes) exactly.
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn write_token(path: &Path, token: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // OpenOptions::mode only sets the mode at *creation* time; an
        // existing token file with looser permissions would keep its
        // old mode after a rewrite. We follow up with set_permissions
        // below to ensure 0o600 either way (Codex review TASK-224 r2).
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(token.as_bytes())?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// go: `getMissingCatchpointLabel` (`cmd/goal/node.go`): `http.Get`, a 200's
/// body without one trailing `\n`, parsed as a catchpoint label. The error
/// is go's text in the lossless form of [`algo_types::raw_text`] (the status
/// is the server's own).
pub(crate) fn get_missing_catchpoint_label(url: &str) -> Result<String, String> {
    let resp = go_http::request("GET", &go_http::GoUrl::parse(url), &[], None)?;
    if resp.status_code != 200 {
        return Err(resp.status);
    }
    if let Some(e) = resp.body_err {
        return Err(e);
    }
    let body = resp.body.strip_suffix(b"\n").unwrap_or(&resp.body);
    parse_catchpoint_label_bytes(body).map_err(|e| e.text())?;
    // a label that parses is ASCII, so nothing is lost here
    Ok(String::from_utf8_lossy(body).into_owned())
}

/// The catchpoint `goal node catchup` without one uses: the one looked up at
/// `url` and, unless `force`, consented to on `input`. The error is the whole
/// message go reports.
fn implicit_catchpoint(
    url: &str,
    force: bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<String, String> {
    let catchpoint = get_missing_catchpoint_label(url).map_err(|e| {
        format!("{ERROR_CATCHPOINT_LABEL_MISSING}{ERROR_UNABLE_TO_LOOKUP_CATCHPOINT_LABEL}: {e}")
    })?;
    if !force {
        let prompt = format_message(NODE_CONFIRM_IMPLICIT_CATCHPOINT, &[&catchpoint]);
        let _ = out.write_all(prompt.as_bytes());
        let _ = out.flush();
        if !consent_given(input) {
            return Err(ERROR_ABORTED_PER_USER_REQUEST.to_string());
        }
    }
    Ok(catchpoint)
}

/// `ledgercore.ParseCatchpointLabel` with go's error texts: the sentinel
/// `ErrCatchpointParsingFailed` for a wrong shape or an over-long hash, the raw
/// `strconv` / `base32` error for a bad round or bad hash characters (go's
/// `catchpointCmdArgument` only maps the sentinel to a friendlier message).
pub fn parse_catchpoint_label(label: &str) -> Result<(), CatchpointLabelError> {
    parse_catchpoint_label_bytes(label.as_bytes())
}

/// [`parse_catchpoint_label`] of a string that need not be UTF-8.
fn parse_catchpoint_label_bytes(label: &[u8]) -> Result<(), CatchpointLabelError> {
    let mut parts = label.split(|&b| b == b'#');
    let (Some(round), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(CatchpointLabelError::ParsingFailed);
    };
    let digits = std::str::from_utf8(round).unwrap_or("x");
    let parsed = if digits.starts_with('+') {
        // Go's strconv.ParseUint accepts no sign at all; Rust's parse takes '+'
        "x".parse::<u64>()
    } else {
        digits.parse::<u64>()
    };
    if let Err(e) = parsed {
        use std::num::IntErrorKind;
        let why = match e.kind() {
            IntErrorKind::PosOverflow => "value out of range",
            _ => "invalid syntax",
        };
        return Err(CatchpointLabelError::Other(format!(
            "strconv.ParseUint: parsing {}: {why}",
            algo_types::go_url::go_quote_bytes(round)
        )));
    }
    match algo_avm::assembler::go_base32_decode_bytes(hash, false) {
        Ok(bytes) if bytes.len() > 32 => Err(CatchpointLabelError::ParsingFailed),
        Ok(_) => Ok(()),
        Err(e) => Err(CatchpointLabelError::Other(e)),
    }
}

/// How a catchpoint label failed to parse.
#[derive(Debug, PartialEq, Eq)]
pub enum CatchpointLabelError {
    /// go: `ledgercore.ErrCatchpointParsingFailed`.
    ParsingFailed,
    /// go: the underlying `strconv` / `base32` error text.
    Other(String),
}

impl CatchpointLabelError {
    /// go: the error's `Error()`.
    fn text(self) -> String {
        match self {
            Self::ParsingFailed => "catchpoint parsing failed".to_string(),
            Self::Other(text) => text,
        }
    }
}

/// go: `ensureAlgodClient` -- the REST base URL from `algod.net` and the
/// admin token (else the regular one).
fn endpoint(data_dir: &Path) -> Result<(String, String), String> {
    let net = read_algod_net(data_dir).map_err(|e| e.to_string())?;
    let url = if net.starts_with("http://") || net.starts_with("https://") {
        net
    } else {
        format!("http://{net}")
    };
    let token = match read_algod_admin_token(data_dir) {
        Ok(t) if !t.is_empty() => t,
        _ => read_algod_token(data_dir).map_err(|e| e.to_string())?,
    };
    Ok((url, token))
}

/// go: `makeStatusString(client.Status())` for one node -- what
/// `goal network status` prints per node.
pub(crate) fn status_text(data_dir: &Path) -> Result<String, String> {
    let endpoint = endpoint(data_dir)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let stat = fetch_status(&runtime, &endpoint)?;
    Ok(make_status_string(&stat))
}

/// [`endpoint`] for a command that builds go's client (`ensureAlgodClient`),
/// whose `getGoalClient` first creates the cache dir (issue #2449); `goal
/// network status` reads the endpoint without one.
fn client_endpoint(data_dir: &Path) -> Result<(String, String), String> {
    use crate::goal_client::{get_goal_client, ClientError, ClientType};
    match get_goal_client(data_dir, ClientType::Algod) {
        Ok(_) => crate::goal_client::algod_endpoint(data_dir),
        Err(ClientError::Init(e)) => Err(e),
        Err(ClientError::Fatal(e)) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn build_endpoint(data_dir: &Path) -> Result<(String, String), ()> {
    client_endpoint(data_dir).map_err(|e| {
        eprintln!("{}", node_status_error(&e));
    })
}

/// go: `client.Status()` -- `GET /v2/status` into a
/// `model.NodeStatusResponse` (issue #2466).
fn fetch_status(
    rt: &tokio::runtime::Runtime,
    endpoint: &(String, String),
) -> Result<NodeStatus, String> {
    let mut v = algod_rest::get_json(rt, endpoint, "/v2/status", &[], &go_codec_json::NODE_STATUS)?;
    // go's `int64` nanoseconds: `NodeStatus` keeps their bits, which
    // `format_secs` reads back as signed
    for k in ["time-since-last-round", "catchup-time"] {
        if let Some(n) = v.get(k).and_then(serde_json::Value::as_i64) {
            v[k] = serde_json::Value::from(n as u64);
        }
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// go: `client.AlgodVersions()` -- `GET /versions` into a `common.Version`.
fn fetch_versions(
    rt: &tokio::runtime::Runtime,
    endpoint: &(String, String),
) -> Result<AlgodVersions, String> {
    let v = algod_rest::get_json(rt, endpoint, "/versions", &[], &go_codec_json::VERSION)?;
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    Ok(AlgodVersions {
        versions: v["versions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|s| s.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default(),
        genesis_id: text("genesis_id"),
        genesis_hash_b64: text("genesis_hash_b64"),
    })
}

/// Pure formatter — covers the three Go branches at `node.go:455-516`.
/// Marked `pub` so unit tests in this module + integration tests can
/// drive it against synthetic [`NodeStatus`] fixtures.
pub fn make_status_string(stat: &NodeStatus) -> String {
    let last_round_time = format_secs(stat.time_since_last_round);
    let catchup_time = format_secs(stat.catchup_time);

    let catchpointing = stat.catchpoint.as_deref().is_some_and(|s| !s.is_empty());

    if !catchpointing {
        let mut s = format_message(
            INFO_NODE_STATUS,
            &[
                &stat.last_round.to_string(),
                &last_round_time,
                &catchup_time,
                &stat.last_version,
                &stat.next_version,
                &stat.next_version_round.to_string(),
                &fmt_bool(stat.next_version_supported),
            ],
        );

        if let Some(lc) = &stat.last_catchpoint {
            s.push('\n');
            s.push_str(&format_message(NODE_LAST_CATCHPOINT, &[lc]));
        }

        if stat.stopped_at_unsupported_round {
            s.push('\n');
            s.push_str(&format_message(
                CATCHUP_STOPPED_ON_UNSUPPORTED,
                &[&stat.last_round.to_string()],
            ));
        }

        let upgrade_next_before = stat.upgrade_next_protocol_vote_before.unwrap_or(0);
        if upgrade_next_before > stat.last_round {
            let votes_required = stat.upgrade_votes_required.unwrap_or(0);
            let no_votes = stat.upgrade_no_votes.unwrap_or(0);
            let yes_votes = stat.upgrade_yes_votes.unwrap_or(0);
            let vote_rounds = stat.upgrade_vote_rounds.unwrap_or(0);
            // Go subtracts as u64; if the response is malformed and
            // `yes+no > rounds`, Go would underflow. We saturate to
            // 0 to avoid panicking on a malformed payload but still
            // produce a printable number.
            let remaining = vote_rounds
                .saturating_sub(yes_votes)
                .saturating_sub(no_votes);
            s.push('\n');
            s.push_str(&format_message(
                INFO_NODE_STATUS_UPGRADE_VOTING,
                &[
                    &yes_votes.to_string(),
                    &no_votes.to_string(),
                    &remaining.to_string(),
                    &votes_required.to_string(),
                    &upgrade_next_before.to_string(),
                ],
            ));
        } else if upgrade_next_before > 0 {
            s.push('\n');
            s.push_str(INFO_NODE_STATUS_UPGRADE_SCHEDULED);
        }

        s
    } else {
        let catchpoint = stat.catchpoint.as_deref().unwrap_or("");
        let mut s = format_message(
            INFO_NODE_CATCHPOINT_CATCHUP_STATUS,
            &[&stat.last_round.to_string(), &catchup_time, catchpoint],
        );
        if let (Some(total), Some(proc), Some(ver), Some(t_kvs), Some(p_kvs), Some(v_kvs)) = (
            stat.catchpoint_total_accounts,
            stat.catchpoint_processed_accounts,
            stat.catchpoint_verified_accounts,
            stat.catchpoint_total_kvs,
            stat.catchpoint_processed_kvs,
            stat.catchpoint_verified_kvs,
        ) {
            if total > 0 {
                s.push('\n');
                s.push_str(&format_message(
                    INFO_NODE_CATCHPOINT_CATCHUP_ACCOUNTS,
                    &[
                        &total.to_string(),
                        &proc.to_string(),
                        &ver.to_string(),
                        &t_kvs.to_string(),
                        &p_kvs.to_string(),
                        &v_kvs.to_string(),
                    ],
                ));
            }
        }
        if let (Some(acq), Some(total)) = (
            stat.catchpoint_acquired_blocks,
            stat.catchpoint_total_blocks,
        ) {
            if acq + total > 0 {
                s.push('\n');
                s.push_str(&format_message(
                    INFO_NODE_CATCHPOINT_CATCHUP_BLOCKS,
                    &[&total.to_string(), &acq.to_string()],
                ));
            }
        }
        s
    }
}

/// Format a duration in nanoseconds like Go's
/// `fmt.Sprintf("%.1fs", time.Duration(ns).Seconds())`.
fn format_secs(ns: u64) -> String {
    // go's `int64` nanoseconds (see `fetch_status`)
    let secs = ns as i64 as f64 / 1_000_000_000.0;
    format!("{secs:.1}s")
}

/// Mirror Go's `%v` for `bool`: lowercase `true` / `false`.
fn fmt_bool(b: bool) -> String {
    if b { "true" } else { "false" }.to_string()
}

/// Trivial template formatter: replaces consecutive `{}` placeholders
/// with the supplied args, left-to-right. We use this so the format
/// constants above stay byte-identical to Go's `messages.go` —
/// `fmt.Sprintf` substitutes `%d/%s/%v` positionally, and this does
/// the same with `{}`. Args are stringified by the caller so we can
/// keep the formatter type-erased.
fn format_message(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    let mut i = 0;
    while let Some(idx) = rest.find("{}") {
        out.push_str(&rest[..idx]);
        if i < args.len() {
            out.push_str(args[i]);
            i += 1;
        }
        rest = &rest[idx + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_status() -> NodeStatus {
        NodeStatus {
            last_round: 42,
            time_since_last_round: 3_500_000_000, // 3.5s
            catchup_time: 0,                      // 0.0s
            last_version: "future".into(),
            next_version: "future".into(),
            next_version_round: 100,
            next_version_supported: true,
            stopped_at_unsupported_round: false,
            last_catchpoint: None,
            ..NodeStatus::default()
        }
    }

    #[test]
    fn format_secs_matches_go_one_decimal() {
        assert_eq!(format_secs(0), "0.0s");
        assert_eq!(format_secs(1_500_000_000), "1.5s");
        assert_eq!(format_secs(3_500_000_000), "3.5s");
    }

    #[test]
    fn steady_state_matches_info_node_status_template() {
        // Direct port of Go's expected output for a synced node, no
        // catchpoint, no pending upgrade.
        let stat = base_status();
        let expected = "Last committed block: 42\n\
            Time since last block: 3.5s\n\
            Sync Time: 0.0s\n\
            Last consensus protocol: future\n\
            Next consensus protocol: future\n\
            Round for next consensus protocol: 100\n\
            Next consensus protocol supported: true";
        assert_eq!(make_status_string(&stat), expected);
    }

    #[test]
    fn steady_state_with_last_catchpoint_appends_line() {
        let mut stat = base_status();
        stat.last_catchpoint = Some("1234#abc".into());
        let s = make_status_string(&stat);
        assert!(
            s.ends_with("\nLast Catchpoint: 1234#abc"),
            "missing Last Catchpoint suffix: {s:?}",
        );
    }

    #[test]
    fn steady_state_with_upgrade_voting_appends_voting_block() {
        let mut stat = base_status();
        stat.upgrade_next_protocol_vote_before = Some(1000);
        stat.upgrade_votes_required = Some(10000);
        stat.upgrade_yes_votes = Some(3000);
        stat.upgrade_no_votes = Some(500);
        stat.upgrade_vote_rounds = Some(10000);
        let s = make_status_string(&stat);
        assert!(
            s.ends_with(
                "\nConsensus upgrade state: Voting\n\
                Yes votes: 3000\n\
                No votes: 500\n\
                Votes remaining: 6500\n\
                Yes votes required: 10000\n\
                Vote window close round: 1000",
            ),
            "voting block missing or wrong: {s:?}",
        );
    }

    #[test]
    fn steady_state_with_scheduled_upgrade_after_round_falls_through_to_scheduled() {
        // upgrade_next_protocol_vote_before > 0 but <= last_round
        // selects the "Scheduled" branch (no vote-count detail).
        let mut stat = base_status();
        stat.last_round = 2000;
        stat.upgrade_next_protocol_vote_before = Some(1000);
        let s = make_status_string(&stat);
        assert!(
            s.ends_with("\nConsensus upgrade state: Scheduled"),
            "scheduled suffix missing: {s:?}",
        );
    }

    #[test]
    fn stopped_at_unsupported_round_appends_message() {
        let mut stat = base_status();
        stat.stopped_at_unsupported_round = true;
        let s = make_status_string(&stat);
        assert!(
            s.contains(
                "\nLast supported block (42) is committed. The next block consensus protocol is not supported. Catchup service is stopped.",
            ),
            "unsupported message missing: {s:?}",
        );
    }

    #[test]
    fn catchpoint_branch_uses_catchpoint_template() {
        let stat = NodeStatus {
            last_round: 1234,
            catchup_time: 12_300_000_000, // 12.3s
            catchpoint: Some("1234#abc".into()),
            ..NodeStatus::default()
        };
        let expected = "Last committed block: 1234\n\
            Sync Time: 12.3s\n\
            Catchpoint: 1234#abc";
        assert_eq!(make_status_string(&stat), expected);
    }

    #[test]
    fn catchpoint_progress_lines_appear_when_accounts_total_positive() {
        let stat = NodeStatus {
            last_round: 1234,
            catchpoint: Some("1234#abc".into()),
            catchpoint_total_accounts: Some(100),
            catchpoint_processed_accounts: Some(50),
            catchpoint_verified_accounts: Some(40),
            catchpoint_total_kvs: Some(200),
            catchpoint_processed_kvs: Some(150),
            catchpoint_verified_kvs: Some(140),
            catchpoint_acquired_blocks: Some(10),
            catchpoint_total_blocks: Some(20),
            ..NodeStatus::default()
        };
        let s = make_status_string(&stat);
        assert!(s.contains("Catchpoint total accounts: 100"));
        assert!(s.contains("Catchpoint accounts processed: 50"));
        assert!(s.contains("Catchpoint accounts verified: 40"));
        assert!(s.contains("Catchpoint total KVs: 200"));
        assert!(s.contains("Catchpoint KVs processed: 150"));
        assert!(s.contains("Catchpoint KVs verified: 140"));
        assert!(s.contains("Catchpoint total blocks: 20"));
        assert!(s.contains("Catchpoint downloaded blocks: 10"));
    }

    #[test]
    fn empty_catchpoint_string_is_steady_state_not_catchpoint() {
        // Mirrors Go's `*stat.Catchpoint == ""` check at node.go:459.
        let stat = NodeStatus {
            last_round: 5,
            catchpoint: Some(String::new()),
            ..NodeStatus::default()
        };
        let s = make_status_string(&stat);
        assert!(s.starts_with("Last committed block: 5"));
        assert!(!s.contains("Catchpoint:"));
    }

    #[test]
    fn generate_api_token_hex_is_64_lowercase_hex_chars() {
        // Mirrors Go's util/tokens/tokens.go:GenerateAPIToken: 32
        // random bytes hex-encoded ⇒ 64 chars [0-9a-f].
        let t1 = generate_api_token_hex();
        let t2 = generate_api_token_hex();
        assert_eq!(t1.len(), 64, "token must be 64 hex chars; got {t1:?}");
        assert!(
            t1.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "token must be lowercase hex; got {t1:?}",
        );
        assert_ne!(t1, t2, "two consecutive calls must differ (random)");
    }

    #[test]
    fn write_token_creates_file_with_token_contents() {
        let d = tempfile::tempdir().expect("tempdir");
        let p = d.path().join("algod.token");
        write_token(&p, "deadbeef".repeat(8).as_str()).expect("write");
        let got = std::fs::read_to_string(&p).expect("read");
        assert_eq!(got, "deadbeef".repeat(8));
    }

    #[cfg(unix)]
    #[test]
    fn write_token_tightens_existing_file_to_0600() {
        // Regression guard (Codex review TASK-224 round 2):
        // OpenOptions::mode only applies at creation time. If
        // algod.token already exists with looser perms (e.g. 0644
        // from a previous bug or manual edit), the rotation must
        // still leave it at 0600.
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().expect("tempdir");
        let p = d.path().join("algod.token");
        std::fs::write(&p, "old-token").expect("seed");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("loosen");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o644,
            "fixture must start at 0644",
        );
        write_token(&p, "new-token").expect("rotate");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "rotation must tighten to 0600; got {mode:o}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new-token");
    }

    #[cfg(unix)]
    #[test]
    fn write_token_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().expect("tempdir");
        let p = d.path().join("algod.token");
        write_token(&p, "x").expect("write");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token file mode must be 0600; got {mode:o}");
    }

    // ---- is_valid_catchpoint_label -------------------------------------

    #[test]
    fn is_valid_catchpoint_label_accepts_well_formed_labels() {
        assert!(parse_catchpoint_label(
            "6500000#JZOMXYAWFXKZ6X3TVIF5NIHXP3JQU5FUMKY7BOULCMT7BQV6QGVQ"
        )
        .is_ok());
    }

    #[test]
    fn is_valid_catchpoint_label_rejects_malformed_labels() {
        assert!(!parse_catchpoint_label("no-hash-separator").is_ok());
        assert!(!parse_catchpoint_label("6500000#abc#def").is_ok());
        assert!(!parse_catchpoint_label("not-a-round#JZOMXYAW").is_ok());
        assert!(!parse_catchpoint_label("6500000#not!valid!base32").is_ok());
    }

    /// The labels go's own `AbortCatchup` handler was given
    /// (`tools/block-api-oracle`): 400 is a label `ParseCatchpointLabel` refuses.
    #[test]
    fn catchpoint_labels_are_accepted_as_in_go() {
        let rows = include_str!("../../../../node/algo-rest-api/tests/fixtures/block_api.jsonl");
        let mut count = 0;
        for line in rows.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            if row["path"] == "/v2/catchup/{}" {
                let label = row["params"][0].as_str().unwrap();
                let accepted = parse_catchpoint_label(label).is_ok();
                assert_eq!(accepted, row["status"] == 200, "{label:?}");
                count += 1;
            }
        }
        assert_eq!(count, 29);
    }

    // ---- get_missing_catchpoint_label -----------------------------------
    // go's `TestGetMissingCatchpointLabel` and more answers, each with what
    // go's code made of it (`tools/goal-catchpoint-label-oracle`).

    fn go_rows() -> Vec<serde_json::Value> {
        include_str!("../../tests/fixtures/catchpoint_label_go.jsonl")
            .lines()
            .map(|l| serde_json::from_str(l).expect("row"))
            .collect()
    }

    fn unb64(v: &serde_json::Value) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(v.as_str().expect("string"))
            .expect("base64")
    }

    /// Serve the raw `answers`, one per connection; the base URL.
    fn serve(answers: Vec<Vec<u8>>) -> String {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut r = BufReader::new(&stream);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let _ = (&stream).write_all(&answer);
            }
        });
        url
    }

    #[test]
    fn answers_to_the_label_lookup_as_in_go() {
        let mut lookups = 0;
        let mut wrong = Vec::new();
        for row in go_rows() {
            let name = row["name"].as_str().expect("name");
            let Some(answers) = row["answers"].as_array() else {
                continue;
            };
            lookups += 1;
            let url = serve(answers.iter().map(unb64).collect());
            let got = get_missing_catchpoint_label(&format!("{url}/latest.catchpoint"))
                .map(|l| l.into_bytes())
                .map_err(|e| algo_types::raw_text::decode(&e.replace(&url, "URL")).into_owned());
            let want = match row.get("label") {
                Some(label) => Ok(unb64(label)),
                None => Err(unb64(&row["err"])),
            };
            if got != want {
                let show = |r: &Result<Vec<u8>, Vec<u8>>| match r {
                    Ok(v) => format!("label {}", String::from_utf8_lossy(v)),
                    Err(v) => format!("error {}", String::from_utf8_lossy(v)),
                };
                wrong.push(format!("{name}: {} != go's {}", show(&got), show(&want)));
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
        assert_eq!(lookups, 30);
    }

    #[test]
    fn the_consent_prompt_is_answered_as_in_go() {
        let mut answers = 0;
        for row in go_rows() {
            let Some(input) = row["input"].as_str() else {
                continue;
            };
            answers += 1;
            assert_eq!(
                consent_given(&mut input.as_bytes()),
                row["consent"].as_bool().expect("consent"),
                "{input:?}"
            );
        }
        assert_eq!(answers, 12);
    }

    #[test]
    fn an_implicit_catchpoint_needs_consent_unless_forced() {
        let label = "1#AAAA";
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n{label}");
        let run = |force: bool, input: &str| {
            let url = serve(vec![answer.clone().into_bytes()]);
            let mut out = Vec::new();
            let got = implicit_catchpoint(&url, force, &mut input.as_bytes(), &mut out);
            (got, String::from_utf8(out).expect("utf-8"))
        };
        let prompt = format_message(NODE_CONFIRM_IMPLICIT_CATCHPOINT, &[label]);
        assert_eq!(run(true, ""), (Ok(label.to_string()), String::new()));
        assert_eq!(run(false, "yes\n"), (Ok(label.to_string()), prompt.clone()));
        assert_eq!(run(false, "no\n"), (Err("Aborted".to_string()), prompt));
        let url = serve(vec![
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
        ]);
        assert_eq!(
            implicit_catchpoint(&url, false, &mut "".as_bytes(), &mut Vec::new()),
            Err(
                "A catchpoint argument is needed: Unable to fetch catchpoint label: 404 Not Found"
                    .to_string()
            )
        );
    }

    #[test]
    fn peer_addresses_are_validated_like_gos_parse_host_or_url_or_multiaddr() {
        for good in [
            "1.2.3.4:4160",
            "relay.example.com:4160",
            "[::1]:4160",
            "[::1]:4160/x",
            "http://relay.example.com",
            "/ip4/1.2.3.4",
            "http://relay.example.com:4160",
            "/ip4/1.2.3.4/tcp/4190/p2p/12D3KooWQpNvG9YgKXCVYYBgHAZBpKhnYEEc4JWmTxBMPKpkJjYF",
            "/dnsaddr/example.com",
            "1.2.3.4:4160;relay.example.com:4160",
        ] {
            assert!(
                verify_peer_dial_arg(good).is_ok(),
                "{good} must be accepted"
            );
        }
        for bad in [
            "bogus",
            "host:",
            "host:4160/path",
            ":4160",
            "host:port",
            "/x",
            "/bogus/1.2.3.4",
            "/ip4/1.2.3.4/tcp/4190/p2p/12D3KooWabc",
            "http://",
            "1.2.3.4:4160;bogus",
            "",
        ] {
            let err = verify_peer_dial_arg(bad).expect_err(bad);
            assert!(
                err.starts_with("Provided peer '")
                    && err.contains("is not a valid peer address : "),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn a_refused_multiaddr_is_explained_in_gos_words() {
        assert_eq!(
            verify_peer_dial_arg("/ip4/1.2.3.4/tcp/x").unwrap_err(),
            "Provided peer '/ip4/1.2.3.4/tcp/x' is not a valid peer address : failed to parse \
             multiaddr: failed to parse multiaddr \"/ip4/1.2.3.4/tcp/x\": invalid value \"x\" for \
             protocol tcp: failed to parse port addr: strconv.ParseUint: parsing \"x\": invalid syntax"
        );
        // go takes these, the Rust `multiaddr` crate does not
        assert_eq!(verify_peer_dial_arg("/ip4/1.2.3.4/tcp/1/"), Ok(()));
        assert_eq!(verify_peer_dial_arg("/unix/a/b"), Ok(()));
    }

    #[test]
    fn catchpoint_arguments_are_validated_like_gos_catchpoint_cmd_argument() {
        let good = "6500000#2YMHX6VN6SNZXF5HD6JDBTVCA4F2AE4PHMEHLFL6Q2X7N3NQX4MA".to_string();
        assert_eq!(validate_catchpoint_args(&[]), Ok(None));
        assert_eq!(
            validate_catchpoint_args(std::slice::from_ref(&good)),
            Ok(Some(good.clone()))
        );
        assert_eq!(
            validate_catchpoint_args(&["nonsense".to_string()]),
            Err("The provided catchpoint is not a valid one".to_string())
        );
        assert_eq!(
            validate_catchpoint_args(&[good.clone(), good]),
            Err("The catchup command expect a single catchpoint".to_string())
        );
    }

    #[test]
    fn the_lookup_url_matches_go() {
        assert_eq!(
            catchpoint_lookup_url("mainnet-v1.0"),
            "https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/mainnet/latest.catchpoint"
        );
        assert_eq!(
            catchpoint_lookup_url("testnet-v1.0"),
            "https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/testnet/latest.catchpoint"
        );
    }

    #[test]
    fn pending_txns_print_gos_header_none_and_indented_json() {
        let empty = serde_json::json!({"top-transactions": [], "total-transactions": 0});
        assert_eq!(
            format_pending_txns(&empty, 0),
            "Pending Transactions (Truncated max=0, Total in pool=0): \nNone\n"
        );
        let two = serde_json::json!({
            "top-transactions": [{"txn": {"type": "pay"}}],
            "total-transactions": 7
        });
        assert_eq!(
            format_pending_txns(&two, 1),
            "Pending Transactions (Truncated max=1, Total in pool=7): \n{\n    \"txn\": {\n        \"type\": \"pay\"\n    }\n}\n"
        );
    }

    #[test]
    fn catchpoint_label_errors_use_gos_texts() {
        let hash = "2YMHX6VN6SNZXF5HD6JDBTVCA4F2AE4PHMEHLFL6Q2X7N3NQX4MA";
        // wrong shape and an over-long hash are go's sentinel
        assert_eq!(
            parse_catchpoint_label("nohash"),
            Err(CatchpointLabelError::ParsingFailed)
        );
        assert_eq!(
            parse_catchpoint_label(&format!("1#{hash}AAAAAAAA")),
            Err(CatchpointLabelError::ParsingFailed)
        );
        // a bad round / bad base32 are the raw library errors, which go prints unchanged
        assert_eq!(
            validate_catchpoint_args(&[format!("abc#{hash}")]),
            Err("strconv.ParseUint: parsing \"abc\": invalid syntax".to_string())
        );
        assert_eq!(
            validate_catchpoint_args(&["99999999999999999999#AA".to_string()]),
            Err(
                "strconv.ParseUint: parsing \"99999999999999999999\": value out of range"
                    .to_string()
            )
        );
        assert_eq!(
            validate_catchpoint_args(&["1#AB1".to_string()]),
            Err("illegal base32 data at input byte 2".to_string())
        );
    }

    #[test]
    fn the_consent_prompt_text_is_gos() {
        assert_eq!(
            format_message(NODE_CONFIRM_IMPLICIT_CATCHPOINT, &["1#AB"]),
            "Fast catchup to 1#AB is about to start.\nUsing external catchpoints is not a secure practice and should not be done for consensus participating nodes.\nType 'yes' to accept the risk and continue: "
        );
    }

    #[test]
    fn the_label_parser_matches_go_for_signs_and_lenient_base32() {
        let hash = "2YMHX6VN6SNZXF5HD6JDBTVCA4F2AE4PHMEHLFL6Q2X7N3NQX4MA";
        // strconv.ParseUint takes no sign
        assert_eq!(
            validate_catchpoint_args(&[format!("+6500000#{hash}")]),
            Err("strconv.ParseUint: parsing \"+6500000\": invalid syntax".to_string())
        );
        // Go's decoder ignores \r \n and does not check trailing bits:
        // "AB" has nonzero bits in the last quantum yet decodes in Go
        assert!(parse_catchpoint_label("1#AB").is_ok());
        assert!(parse_catchpoint_label("1#AB\n").is_ok());
    }

    #[test]
    fn rejected_requests_read_like_gos_http_error() {
        use reqwest::StatusCode;
        assert_eq!(
            http_error_text(
                StatusCode::BAD_REQUEST,
                r#"{"message":"no catchup in progress"}"#
            ),
            "HTTP 400 Bad Request: no catchup in progress"
        );
        assert_eq!(
            http_error_text(StatusCode::INTERNAL_SERVER_ERROR, "plain text body\n"),
            "HTTP 500 Internal Server Error: plain text body"
        );
    }
}
