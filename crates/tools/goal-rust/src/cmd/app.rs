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
//! `goal app`: `../go-algorand/cmd/goal/application.go` and `box.go`, each
//! command in go's order of reads, checks and requests, with go's texts.
//!
//! The ABI encodings are [`algo_abi`]'s, the reference lists of a transaction
//! [`crate::resource_resolution`]'s.

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

use algo_codec::{compute_group_id, compute_txn_id};
use algo_types::{raw_text, Address, SignedTransaction, StateSchema, Transaction, TxnType};
use serde_bytes::ByteBuf;

use crate::algod_txn;
use crate::balance_record::{application_state, AppState};
use crate::cmd::clerk::{
    assemble_file, error_signing_tx, exit, file_read_error, report_info, report_warn, set_file,
    tx_decode_error,
};
use crate::cmd::clerk_sign::{hash_program, program_address};
use crate::cmd::submit::{json_bytes, report_issued, request_fail, Client};
use crate::formatting::encode_bytes_as_app_call_bytes;
use crate::go_std;
use crate::groups::app::{
    AppProgramArgs, AppRefsArgs, BoxInfoArgs, BoxListArgs, CallArgs, CreateArgs, InfoArgs,
    LifecycleArgs, MethodArgs, ReadArgs, SchemaArgs, UpdateArgs,
};
use crate::groups::TxnArgs;
use crate::print_raw;
use crate::resource_resolution::{
    app_address, attach_references, BoxHint, HoldingHint, LocalHint, RefBundle,
};

/// go's `transactions.OnCompletion`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnCompletion {
    NoOp = 0,
    OptIn = 1,
    CloseOut = 2,
    ClearState = 3,
    UpdateApplication = 4,
    DeleteApplication = 5,
}

/// ARC-4's prefix of a logged return value.
const ABI_RETURN_HASH: [u8; 4] = [0x15, 0x1f, 0x7c, 0x75];

// ---- application arguments and references ---------------------------------

/// go's `apps.NewAppCallBytes`: split `encoding:value` at the first colon.
fn new_app_call_bytes(arg: &str) -> Result<(&str, &str), String> {
    arg.split_once(':').ok_or_else(|| {
        "all arguments and box names should be of the form 'encoding:value'".to_string()
    })
}

/// go's `strconv.ParseUint(s, 10, 64)`: the reason of its error
/// (`errors.Unwrap(err)`): `invalid syntax` or `value out of range`.
fn go_parse_uint(s: &str) -> Result<u64, &'static str> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid syntax");
    }
    s.parse::<u64>().map_err(|_| "value out of range")
}

/// go's `parseUInt64(number, thing, context...)`.
fn parse_uint64_ctx(number: &str, thing: &str, context: Option<&str>) -> Result<u64, String> {
    go_parse_uint(number).map_err(|reason| {
        let extra = context.map(|c| format!(" in {c}")).unwrap_or_default();
        format!("Could not parse '{number}' as {thing}{extra}: {reason}")
    })
}

/// go's `AppCallBytes.Raw` (`avm-abi/apps/parsing.go`).
fn raw_app_call_bytes(encoding: &str, value: &str) -> Result<Vec<u8>, String> {
    match encoding {
        "str" | "string" => Ok(value.as_bytes().to_vec()),
        "int" | "integer" => {
            let num = go_parse_uint(value).map_err(|reason| {
                format!(
                    "Could not parse uint64 from string ({value}): strconv.ParseUint: parsing {}: {reason}",
                    crate::cmd::ledger::go_quote(value)
                )
            })?;
            Ok(num.to_be_bytes().to_vec())
        }
        "addr" | "address" => algo_abi::address_from_string(value)
            .map(|a| a.to_vec())
            .map_err(|e| {
                format!("Could not unmarshal checksummed address from string ({value}): {e}")
            }),
        "b32" | "base32" | "byte base32" => {
            algo_avm::assembler::go_base32_decode_string(value, true)
                .map_err(|e| format!("Could not decode base32-encoded string ({value}): {e}"))
        }
        "b64" | "base64" | "byte base64" => crate::go_std::base64_decode(value)
            .map_err(|e| format!("Could not decode base64-encoded string ({value}): {e}")),
        "abi" => {
            let (type_str, json_val) = value.split_once(':').ok_or_else(|| {
                format!("Could not decode abi string ({value}): should split abi-type and abi-value with colon")
            })?;
            let abi_type = algo_abi::type_of(type_str)
                .map_err(|e| format!("Could not decode abi type string ({type_str}): {e}"))?;
            let abi_value = algo_abi::unmarshal_from_json(&abi_type, json_val)
                .map_err(|e| format!("Could not decode abi value string ({json_val}): {e} "))?;
            algo_abi::encode(&abi_value)
        }
        other => Err(format!("Unknown encoding: {other}")),
    }
}

/// Resolve a CLI account/address value the way go's `cliAddress` does
/// (`application.go:387-401`): empty string means "the Sender" (zero
/// address), `"app(<id>)"` resolves to that app's account address, otherwise
/// it's parsed as a checksummed Algorand address.
pub(crate) fn cli_address(acct: &str) -> Result<Address, String> {
    if acct.is_empty() {
        return Ok(Address::ZERO);
    }
    if let Some(inner) = acct.strip_prefix("app(").and_then(|s| s.strip_suffix(')')) {
        let app_id = parse_uint64_ctx(inner, "app id", Some(acct))?;
        return Ok(app_address(app_id));
    }
    // go: `basics.UnmarshalChecksumAddress`, its error printed as is
    let addr = algo_avm::assembler::unmarshal_checksum_address(acct)?;
    Ok(Address(addr.try_into().expect("32-byte address")))
}

/// Parse a `--box` value: `[<app-id>,]encoding:value` (Go's `parseBoxRef`,
/// `application.go:280-298`): the app id (0 when omitted) and the still
/// undecoded `AppCallBytes`.
fn parse_box_ref(arg: &str) -> Result<(u64, String, String), String> {
    let (encoding, value) = arg
        .split_once(':')
        .ok_or_else(|| "box refs should be of the form '[<app>,]encoding:value'".to_string())?;
    let (app_id, encoding) = match encoding.split_once(',') {
        Some((app_str, enc)) => (parse_uint64_ctx(app_str, "app id", Some("box ref"))?, enc),
        None => (0u64, encoding),
    };
    Ok((app_id, encoding.to_string(), value.to_string()))
}

/// Parse a `--holding` value: `<asset-id>[+<address>]` (Go's
/// `parseHoldingRef`, `application.go:300-310`). An empty address means the
/// Sender.
fn parse_holding_ref(arg: &str) -> Result<(u64, String), String> {
    let (asset_str, address) = arg.split_once('+').unwrap_or((arg, ""));
    let asset_id = parse_uint64_ctx(asset_str, "asset id", Some("holding ref"))?;
    Ok((asset_id, address.to_string()))
}

/// Parse a `--local` value: `[<app-id>][+<address>]` (Go's `parseLocalRef`,
/// `application.go:312-342`). No app-id means the app being called; no
/// address means the Sender; both may not be omitted simultaneously —
/// mirrors Go by leaving that check to the caller (Go doesn't reject it
/// either; it becomes a no-op reference).
fn parse_local_ref(arg: &str) -> Result<(u64, String), String> {
    if let Some((one, two)) = arg.split_once('+') {
        let app_id = parse_uint64_ctx(one, "app id", Some("local ref"))?;
        return Ok((app_id, two.to_string()));
    }
    // No '+': try as a bare app id number; otherwise treat as a bare address
    // (Go tries `strconv.ParseUint` first and falls back to an address).
    if let Ok(app_id) = go_parse_uint(arg) {
        Ok((app_id, String::new()))
    } else {
        Ok((0, arg.to_string()))
    }
}

/// go's `getAppInputs`: `getAppInputsFromCLI` (every non-empty `--app-arg`
/// split, then the reference flags parsed: foreign apps and assets, boxes,
/// holdings, locals) followed by `parseAppInputs` (the arguments decoded,
/// then the local and holding addresses, the box names and the accounts), each
/// failure go's text, in go's order. Returns the argument bytes and the
/// references.
fn parse_app_inputs(
    app_arg: &[String],
    refs: &AppRefsArgs,
) -> Result<(Vec<Vec<u8>>, RefBundle), String> {
    // getAppInputsFromCLI
    let mut args = Vec::new();
    for a in app_arg.iter().filter(|a| !a.is_empty()) {
        args.push(new_app_call_bytes(a)?);
    }
    let mut apps = Vec::with_capacity(refs.foreign_app.len());
    for a in &refs.foreign_app {
        apps.push(parse_uint64_ctx(a, "app id", Some("foreign-app"))?);
    }
    let mut assets = Vec::with_capacity(refs.foreign_asset.len());
    for a in &refs.foreign_asset {
        assets.push(parse_uint64_ctx(a, "asset id", Some("foreign-asset"))?);
    }
    let mut parsed_boxes = Vec::with_capacity(refs.app_box.len());
    for b in &refs.app_box {
        parsed_boxes.push(parse_box_ref(b)?);
    }
    let mut parsed_holdings = Vec::with_capacity(refs.holding.len());
    for h in &refs.holding {
        parsed_holdings.push(parse_holding_ref(h)?);
    }
    let mut parsed_locals = Vec::with_capacity(refs.local.len());
    for l in &refs.local {
        parsed_locals.push(parse_local_ref(l)?);
    }

    // parseAppInputs
    let mut raw_args = Vec::with_capacity(args.len());
    for (encoding, value) in &args {
        raw_args.push(
            raw_app_call_bytes(encoding, value)
                .map_err(|e| format!("Could not decode app-arg {encoding}:{value}: {e}"))?,
        );
    }
    let mut locals = Vec::with_capacity(parsed_locals.len());
    for (app, addr) in parsed_locals {
        locals.push(LocalHint {
            app,
            address: cli_address(&addr)?,
        });
    }
    let mut holdings = Vec::with_capacity(parsed_holdings.len());
    for (asset, addr) in parsed_holdings {
        holdings.push(HoldingHint {
            asset,
            address: cli_address(&addr)?,
        });
    }
    let mut boxes = Vec::with_capacity(parsed_boxes.len());
    for (app, encoding, value) in parsed_boxes {
        let name = raw_app_call_bytes(&encoding, &value)
            .map_err(|e| format!("Could not decode box name {{{encoding} {value}}}: {e}"))?;
        boxes.push(BoxHint { app, name });
    }
    let mut accounts = Vec::with_capacity(refs.app_account.len());
    for a in &refs.app_account {
        accounts.push(cli_address(a)?);
    }
    Ok((
        raw_args,
        RefBundle {
            use_access: refs.access,
            accounts,
            assets,
            apps,
            holdings,
            locals,
            boxes,
            empty_refs: refs.empty_refs,
        },
    ))
}

/// go's `mustParseOnCompletion`.
fn parse_on_completion(text: &str) -> Result<OnCompletion, String> {
    match text.to_lowercase().as_str() {
        "noop" => Ok(OnCompletion::NoOp),
        "optin" => Ok(OnCompletion::OptIn),
        "closeout" => Ok(OnCompletion::CloseOut),
        "clearstate" => Ok(OnCompletion::ClearState),
        "updateapplication" => Ok(OnCompletion::UpdateApplication),
        "deleteapplication" => Ok(OnCompletion::DeleteApplication),
        _ => Err(format!(
            "unknown value for --on-completion: {text} (possible values: {{NoOp, OptIn, CloseOut, \
             ClearState, UpdateApplication, DeleteApplication}})"
        )),
    }
}

/// The approval and clear state programs of a command.
#[derive(Default)]
struct Programs {
    approval: Vec<u8>,
    clear: Vec<u8>,
}

impl Programs {
    /// go's `mustParseProgArgs`.
    fn read(args: &AppProgramArgs) -> Result<Self, String> {
        let one_of = |source: &Option<OsString>, raw: &Option<OsString>, name: &str| {
            let (source, raw) = (set_file(source.as_ref()), set_file(raw.as_ref()));
            if source.is_some() == raw.is_some() {
                return Err(format!(
                    "Exactly one of --{name}-prog or --{name}-prog-raw is required"
                ));
            }
            Ok((
                source.map(OsStr::to_os_string),
                raw.map(OsStr::to_os_string),
            ))
        };
        let bytes = |(source, raw): (Option<OsString>, Option<OsString>)| match (source, raw) {
            (Some(file), _) => assemble_file(file),
            (None, file) => {
                let file = file.unwrap_or_default();
                go_std::read_file(&file).map_err(|e| format!("{}: {e}", go_std::path_text(&file)))
            }
        };
        let approval = one_of(&args.approval_prog, &args.approval_prog_raw, "approval")?;
        let clear = one_of(&args.clear_prog, &args.clear_prog_raw, "clear")?;
        Ok(Self {
            approval: bytes(approval)?,
            clear: bytes(clear)?,
        })
    }

    /// `Attempting to <action> app (approval size ...)`.
    fn attempting(&self, action: &str) -> String {
        let hash = |program: &[u8]| data_encoding::BASE32_NOPAD.encode(&hash_program(program));
        format!(
            "Attempting to {action} app (approval size {}, hash {}; clear size {}, hash {})",
            self.approval.len(),
            hash(&self.approval),
            self.clear.len(),
            hash(&self.clear),
        )
    }

    /// The programs of `txn`.
    fn set(self, txn: &mut Transaction) {
        let program = |p: Vec<u8>| Some(ByteBuf::from(p)).filter(|p| !p.is_empty());
        txn.approval_program = program(self.approval);
        txn.clear_state_program = program(self.clear);
    }
}

/// go's `MakeUnsignedApplicationCallTx` without programs and schemas.
fn app_txn(
    app_id: u64,
    on_completion: OnCompletion,
    app_arguments: Vec<Vec<u8>>,
    refs: &RefBundle,
    reject_version: u64,
) -> Transaction {
    let app_arguments: Vec<_> = app_arguments
        .into_iter()
        .map(|a| Some(ByteBuf::from(a)))
        .collect();
    let mut txn = Transaction {
        txn_type: TxnType::Appl,
        application_id: app_id,
        on_completion: on_completion as u64,
        app_arguments: Some(app_arguments).filter(|a| !a.is_empty()),
        reject_version,
        ..Transaction::default()
    };
    attach_references(&mut txn, refs);
    txn
}

fn schema(num_uint: u64, num_byte_slice: u64) -> Option<StateSchema> {
    Some(StateSchema {
        num_uint,
        num_byte_slice,
    })
    .filter(|s| !s.is_empty())
}

// ---- app call, optin, closeout, clear, delete -----------------------------

pub fn run_call(args: CallArgs, wallet: Option<String>) -> ExitCode {
    exit((|| {
        // the one command that reads its arguments before it needs a node
        let (app_arguments, refs) = parse_app_inputs(&args.app_arg, &args.refs)?;
        let client = Client::full()?;
        let txn = app_txn(
            args.app_id,
            OnCompletion::NoOp,
            app_arguments,
            &refs,
            args.reject_version,
        );
        let txn = client.fill(txn, &args.from, &args.txn)?;
        client.submit(txn, &args.txn, wallet.as_deref(), None)?;
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn run_optin(args: LifecycleArgs, wallet: Option<String>) -> ExitCode {
    lifecycle(args, OnCompletion::OptIn, wallet)
}

pub fn run_closeout(args: LifecycleArgs, wallet: Option<String>) -> ExitCode {
    lifecycle(args, OnCompletion::CloseOut, wallet)
}

pub fn run_clear(args: LifecycleArgs, wallet: Option<String>) -> ExitCode {
    lifecycle(args, OnCompletion::ClearState, wallet)
}

pub fn run_delete(args: LifecycleArgs, wallet: Option<String>) -> ExitCode {
    lifecycle(args, OnCompletion::DeleteApplication, wallet)
}

fn lifecycle(args: LifecycleArgs, action: OnCompletion, wallet: Option<String>) -> ExitCode {
    exit((|| {
        let client = Client::full()?;
        let (app_arguments, refs) = parse_app_inputs(&args.app_args.app_arg, &args.refs)?;
        let txn = app_txn(
            args.app_id,
            action,
            app_arguments,
            &refs,
            args.reject_version,
        );
        let txn = client.fill(txn, &args.from, &args.txn)?;
        client.submit(txn, &args.txn, wallet.as_deref(), None)?;
        Ok(ExitCode::SUCCESS)
    })())
}

// ---- app create, update ---------------------------------------------------

/// `'--on-completion <text>' may be ill-formed for <what>`.
fn warn_ill_formed(on_completion: OnCompletion, text: &str, what: &str) {
    if matches!(
        on_completion,
        OnCompletion::CloseOut | OnCompletion::ClearState
    ) {
        report_warn(&format!(
            "'--on-completion {text}' may be ill-formed for {what}"
        ));
    }
}

fn report_created(committed: &serde_json::Value) {
    if let Some(index) = committed["application-index"].as_u64().filter(|i| *i != 0) {
        report_info(&format!("Created app with app index {index}"));
    }
}

pub fn run_create(args: CreateArgs, wallet: Option<String>) -> ExitCode {
    exit(create(args, wallet.as_deref()))
}

fn create(args: CreateArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let programs = Programs::read(&args.programs)?;
    let on_completion = parse_on_completion(&args.on_completion)?;
    let (app_arguments, refs) = parse_app_inputs(&args.app_args.app_arg, &args.refs)?;
    warn_ill_formed(on_completion, &args.on_completion, "'goal app create'");

    let mut txn = app_txn(0, on_completion, app_arguments, &refs, 0);
    set_schemas(&mut txn, &args.schema);
    let attempting = programs.attempting("create");
    programs.set(&mut txn);
    let txn = client.fill(txn, &args.creator, &args.txn)?;
    if let Some(committed) = client.submit(txn, &args.txn, wallet, Some(&attempting))? {
        report_created(&committed);
    }
    Ok(ExitCode::SUCCESS)
}

fn set_schemas(txn: &mut Transaction, args: &SchemaArgs) {
    txn.global_state_schema = schema(args.global_ints, args.global_byteslices);
    txn.local_state_schema = schema(args.local_ints, args.local_byteslices);
    txn.extra_program_pages = args.extra_pages;
}

pub fn run_update(args: UpdateArgs, wallet: Option<String>) -> ExitCode {
    exit(update(args, wallet.as_deref()))
}

fn update(args: UpdateArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let programs = Programs::read(&args.programs)?;
    let (app_arguments, refs) = parse_app_inputs(&args.app_args.app_arg, &args.refs)?;

    let mut txn = app_txn(
        args.app_id,
        OnCompletion::UpdateApplication,
        app_arguments,
        &refs,
        args.reject_version,
    );
    txn.global_state_schema = schema(args.global_ints, args.global_byteslices);
    txn.extra_program_pages = args.extra_pages;
    let attempting = programs.attempting("update");
    programs.set(&mut txn);
    let txn = client.fill(txn, &args.from, &args.txn)?;
    client.submit(txn, &args.txn, wallet, Some(&attempting))?;
    Ok(ExitCode::SUCCESS)
}

// ---- app info, read -------------------------------------------------------

/// go's `client.ApplicationInformation`.
fn application_information(client: &Client, app_id: u64) -> Result<serde_json::Value, String> {
    client
        .get_json(
            &format!("/v2/applications/{app_id}"),
            &[],
            &crate::go_codec_json::APPLICATION,
        )
        .map_err(request_fail)
}

pub fn run_info(args: InfoArgs) -> ExitCode {
    exit(info(args))
}

fn info(args: InfoArgs) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let app = application_information(&client, args.app_id)?;
    let params = &app["params"];
    let program = |field: &str| program_address(&json_bytes(&params[field])).to_algorand_string();
    let mut out = format!(
        "Application ID:        {}\n\
         Application account:   {}\n\
         Creator:               {}\n\
         Approval hash:         {}\n\
         Clear hash:            {}\n",
        args.app_id,
        app_address(args.app_id).to_algorand_string(),
        params["creator"].as_str().unwrap_or(""),
        program("approval-program"),
        program("clear-state-program"),
    );
    let mut line = |label: &str, value: &dyn std::fmt::Display| {
        out.push_str(&format!("{label}{value}\n"));
    };
    if let Some(version) = params["version"].as_u64() {
        line("Program version:       ", &version);
    }
    if let Some(sponsor) = params["size-sponsor"].as_str() {
        line("Size sponsor:        ", &sponsor);
    }
    if let Some(pages) = params["extra-program-pages"].as_u64() {
        line("Extra program pages:   ", &pages);
    }
    if params["foreign-box-reads"] == true {
        line("Foreign box reads:     ", &"enabled");
    }
    if params["family-box-access"] == true {
        line("Family box access:     ", &"enabled");
    }
    for (schema, byteslices, ints) in [
        (
            "global-state-schema",
            "Max global byteslices: ",
            "Max global integers:   ",
        ),
        (
            "local-state-schema",
            "Max local byteslices:  ",
            "Max local integers:    ",
        ),
    ] {
        let schema = &params[schema];
        if schema.is_object() {
            line(byteslices, &schema["num-byte-slice"].as_u64().unwrap_or(0));
            line(ints, &schema["num-uint"].as_u64().unwrap_or(0));
        }
    }
    print_raw!("{out}");
    Ok(ExitCode::SUCCESS)
}

pub fn run_read(args: ReadArgs) -> ExitCode {
    exit(read(args))
}

fn read(args: ReadArgs) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let from = args.from.as_deref().unwrap_or("");
    if args.local == args.global {
        return Err("Exactly one of --local or --global is required".to_string());
    }
    if args.local && from.is_empty() {
        return Err("--local requires --from account".to_string());
    }
    // go names the account of `--from` for a global state too.
    let not_opted_in = || format!("{from} has not opted in to application {}", args.app_id);

    // go's `RawAccountApplicationInformation`
    let raw = |address: &str| {
        crate::algod_rest::get(
            &client.rt,
            &client.endpoint(),
            &format!("/v2/accounts/{address}/applications/{}", args.app_id),
            &[("format", "msgpack")],
        )
    };
    let (resource, state) = if args.local {
        let resource = raw(from).map_err(|e| {
            if crate::algod_rest::http_error_status(&e) == Some(404) {
                not_opted_in()
            } else {
                request_fail(e)
            }
        })?;
        (resource, AppState::Local)
    } else {
        let app = application_information(&client, args.app_id)?;
        let creator = app["params"]["creator"].as_str().unwrap_or("");
        (raw(creator).map_err(request_fail)?, AppState::Global)
    };
    let json = application_state(&resource, state, args.guess_format)
        .map_err(request_fail)?
        .ok_or_else(not_opted_in)?;
    print_raw!("{}", raw_text::encode(&json));
    Ok(ExitCode::SUCCESS)
}

// ---- app method -----------------------------------------------------------

/// go's `populateMethodCallReferenceArgs`: the index of each reference argument
/// (a type and its value) in the lists of `refs`, which gain the ones they do
/// not have. The sender and the called app are 0 without being listed; the
/// sender is told by its text.
fn resolve_reference_args(
    sender: &str,
    current_app: u64,
    args: &[(String, String)],
    refs: &mut RefBundle,
) -> Result<Vec<usize>, String> {
    fn index_of<T: PartialEq>(list: &mut Vec<T>, item: T) -> usize {
        list.iter().position(|i| *i == item).unwrap_or_else(|| {
            list.push(item);
            list.len() - 1
        })
    }
    args.iter()
        .map(|(ty, value)| {
            Ok(match ty.as_str() {
                "account" if value == sender => 0,
                "account" => index_of(&mut refs.accounts, cli_address(value)?) + 1,
                "application" => match parse_uint64_ctx(value, "app id", None)? {
                    app if app == current_app => 0,
                    app => index_of(&mut refs.apps, app) + 1,
                },
                _ => index_of(&mut refs.assets, parse_uint64_ctx(value, "asset id", None)?),
            })
        })
        .collect()
}

/// go's `populateMethodCallTxnArgs`: the transaction in the file of each
/// transaction argument (a type and the file), not yet in a group, and not
/// signed but by a program.
fn read_txn_args(args: &[(String, String)]) -> Result<Vec<SignedTransaction>, String> {
    args.iter()
        .map(|(ty, file)| {
            let name = OsStr::new(file);
            let data = go_std::read_file(name).map_err(|e| file_read_error(name, e))?;
            let (stxn, _) = algo_codec::read_signed_txn_go(&data)
                .map_err(|e| tx_decode_error(name, raw_text::encode(&e.text())))?;
            if stxn.sig != [0u8; 64]
                || stxn.msig.as_ref().is_some_and(|m| !m.blank())
                || stxn
                    .pqsig
                    .as_ref()
                    .is_some_and(|p| !p.blank() && !is_ls_scheme(p))
            {
                return Err(format!("Transaction from {file} has already been signed"));
            }
            if stxn.txn.group != [0u8; 32] {
                return Err(format!(
                    "Transaction from {file} already has a group ID: {}",
                    data_encoding::BASE32_NOPAD.encode(&stxn.txn.group)
                ));
            }
            if ty != "txn" && stxn.txn.txn_type.as_str() != ty {
                return Err(format!(
                    "Transaction from {file} does not match method argument type. Expected {ty}, \
                     got {}",
                    stxn.txn.txn_type
                ));
            }
            Ok(stxn)
        })
        .collect()
}

/// go's `SaltedKeySig.IsLogicSig()`: the `ls` scheme, a program standing in for
/// the public key.
fn is_ls_scheme(sksig: &algo_types::SaltedKeySig) -> bool {
    sksig.scheme == algo_types::SIG_SCHEME_LOGIC_SIG
}

/// Whether a program authorizes the transaction.
fn has_logicsig(stxn: &SignedTransaction) -> bool {
    stxn.lsig.as_ref().is_some_and(|l| !l.is_blank())
        || stxn.pqsig.as_ref().is_some_and(is_ls_scheme)
}

pub fn run_method(args: MethodArgs, wallet: Option<String>) -> ExitCode {
    exit(method(args, wallet.as_deref()))
}

fn method(args: MethodArgs, wallet: Option<&str>) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let (app_arguments, mut refs) = parse_app_inputs(&args.app_arg, &args.refs)?;
    if !app_arguments.is_empty() {
        return Err("--arg and --app-arg are mutually exclusive, do not use --app-arg".to_string());
    }
    let on_completion = parse_on_completion(&args.on_completion)?;
    check_method_flags(&args, on_completion)?;
    let attempting = match on_completion {
        _ if args.create => Some("create"),
        OnCompletion::UpdateApplication => Some("update"),
        _ => None,
    };
    let programs = match attempting {
        Some(_) => Programs::read(&args.programs)?,
        None => Programs::default(),
    };
    let attempting = attempting.map(|action| programs.attempting(action));

    let (_, arg_types, return_type) = algo_abi::parse_method_signature(&args.method)
        .map_err(|e| format!("cannot parse method signature: {e}"))?;
    let return_type = match return_type {
        "void" => None,
        text => Some(
            algo_abi::type_of(text).map_err(|e| format!("cannot cast {text} to abi type: {e}"))?,
        ),
    };
    if args.arg.len() != arg_types.len() {
        return Err(format!(
            "incorrect number of arguments, method expected {} but got {}",
            arg_types.len(),
            args.arg.len()
        ));
    }

    let (mut txn_args, mut ref_args) = (Vec::new(), Vec::new());
    // The type and value of each argument encoded into the call, a reference
    // as the `uint8` index it resolves to.
    let mut basic_args: Vec<(String, String)> = Vec::new();
    let mut ref_positions = Vec::new();
    for (ty, value) in arg_types.into_iter().zip(&args.arg) {
        let arg = (ty.to_string(), value.clone());
        if algo_abi::is_transaction_type(ty) {
            txn_args.push(arg);
        } else if algo_abi::is_reference_type(ty) {
            ref_args.push(arg);
            ref_positions.push(basic_args.len());
            basic_args.push(("uint8".to_string(), String::new()));
        } else {
            basic_args.push(arg);
        }
    }
    let app_id = args.app_id.unwrap_or(0);
    let resolved = resolve_reference_args(&args.from, app_id, &ref_args, &mut refs)?;
    for (position, index) in ref_positions.into_iter().zip(resolved) {
        basic_args[position].1 = index.to_string();
    }
    let mut app_arguments = vec![algo_abi::method_selector(&args.method).to_vec()];
    app_arguments.extend(
        algo_abi::encode_method_args(&basic_args)
            .map_err(|e| format!("cannot parse arguments to ABI encoding: {e}"))?,
    );
    let txn_args = read_txn_args(&txn_args)
        .map_err(|e| format!("error populating transaction arguments: {e}"))?;

    let mut txn = app_txn(
        app_id,
        on_completion,
        app_arguments,
        &refs,
        args.reject_version,
    );
    set_schemas(&mut txn, &args.schema);
    programs.set(&mut txn);
    let txn = client.fill(txn, &args.from, &args.txn)?;
    let last_valid = txn.last_valid.0;
    let group = sign_group(&client, txn_args, txn, &args.txn, wallet)?;
    if let Some(out) = set_file(args.txn.out.as_ref()) {
        go_std::write_file(out, &crate::cmd::clerk::encode_signed_txns(&group), 0o600)?;
        return Ok(ExitCode::SUCCESS);
    }

    client.broadcast(&group)?;
    if let Some(attempting) = attempting {
        report_info(&attempting);
    }
    report_info(&format!("Issued {} transaction(s):", group.len()));
    let mut txid = String::new();
    for stxn in &group {
        txid = compute_txn_id(&stxn.txn).to_string();
        report_issued(&stxn.txn, &txid);
    }
    if args.txn.no_wait {
        return Ok(ExitCode::SUCCESS);
    }
    algod_txn::wait_for_commit(&client.rt, &client.algod, &txid, last_valid)?;
    let committed = algod_txn::pending_transaction_information(&client.rt, &client.algod, &txid)?;
    if args.create {
        report_created(&committed);
    }
    let method = &args.method;
    match return_type {
        None => report_info(&format!("method {method} succeeded")),
        Some(ty) => {
            let output = return_value(&ty, &committed)
                .map_err(|e| format!("method {method} succeed but {e}"))?;
            report_info(&format!("method {method} succeeded with output: {output}"));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The flags `--create` and `--on-completion` exclude or need.
fn check_method_flags(args: &MethodArgs, on_completion: OnCompletion) -> Result<(), String> {
    let app_id = args.app_id.unwrap_or(0);
    let schemas = &args.schema;
    let error = if args.create {
        if app_id != 0 {
            return Err("--app-id and --create are mutually exclusive, only provide one".into());
        }
        warn_ill_formed(on_completion, &args.on_completion, "use with --create");
        (args.reject_version != 0)
            .then_some("--reject-version should not be provided with --create")
    } else if app_id == 0 {
        Some("one of --app-id or --create must be provided")
    } else if on_completion != OnCompletion::UpdateApplication
        && schema(schemas.global_ints, schemas.global_byteslices).is_some()
    {
        Some(
            "--global-ints, --global-byteslices, --local-ints, and --local-byteslices must only be \
             provided with --create or when updating",
        )
    } else if on_completion != OnCompletion::UpdateApplication && schemas.extra_pages != 0 {
        Some("--extra-pages must only be provided with --create or when updating")
    } else {
        schema(schemas.local_ints, schemas.local_byteslices)
            .map(|_| "--local-ints and --local-byteslices must only be provided with --create")
    };
    error.map_or(Ok(()), |e| Err(e.to_string()))
}

/// The group of the transaction arguments and the call, each signed the way go
/// signs it: a program's authorization is kept, any other transaction signed
/// with the wallet (or left unsigned for a file). go does not use `--signer`.
fn sign_group(
    client: &Client,
    txn_args: Vec<SignedTransaction>,
    call: Transaction,
    args: &TxnArgs,
    wallet: Option<&str>,
) -> Result<Vec<SignedTransaction>, String> {
    let mut group: Vec<SignedTransaction> = txn_args;
    group.push(SignedTransaction {
        txn: call,
        ..SignedTransaction::default()
    });
    if group.len() > 1 {
        let txns: Vec<Transaction> = group.iter().map(|s| s.txn.clone()).collect();
        let id = compute_group_id(&txns);
        for stxn in &mut group {
            stxn.txn.group = id.0;
        }
    }
    let with_wallet = args.sign || set_file(args.out.as_ref()).is_none();
    group
        .into_iter()
        .map(|stxn| {
            if has_logicsig(&stxn) {
                return Ok(SignedTransaction { msig: None, ..stxn });
            }
            client
                .sign(stxn.txn, stxn.auth_addr, with_wallet, wallet)?
                .map_err(error_signing_tx)
        })
        .collect()
}

/// The value a method logged last, as JSON.
fn return_value(ty: &algo_abi::AbiType, committed: &serde_json::Value) -> Result<String, String> {
    let last = committed["logs"]
        .as_array()
        .and_then(|logs| logs.last())
        .map(json_bytes)
        .unwrap_or_default();
    let raw = last
        .strip_prefix(&ABI_RETURN_HASH)
        .ok_or("did not log a return value")?;
    algo_abi::decode(ty, raw)
        .map(|value| algo_abi::value_to_json_string(&value))
        .map_err(|e| {
            format!(
                "its return value could not be decoded.\nThe raw return value in hex is:{}\nThe \
                 error is: {e}",
                hex::encode(raw)
            )
        })
}

// ---- app box --------------------------------------------------------------

pub fn run_box_info(args: BoxInfoArgs) -> ExitCode {
    exit(box_info(args))
}

fn box_info(args: BoxInfoArgs) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let name = &args.name;
    if name.is_empty() {
        return Err("Box --name is required".to_string());
    }
    let answer = client
        .get_json(
            &format!("/v2/applications/{}/box", args.app_id),
            &[("name", name)],
            &crate::go_codec_json::BOX,
        )
        .map_err(|e| {
            if e.contains("box not found") {
                format!("No box found for appid {} with name {name}", args.app_id)
            } else {
                request_fail(e)
            }
        })?;
    let (encoding, value) = new_app_call_bytes(name)?;
    let wanted = raw_app_call_bytes(encoding, value).map_err(|e| {
        format!(
            "Failed to parse box name {name}. It must have the same form as app-arg. Error: {e}"
        )
    })?;
    let found = json_bytes(&answer["name"]);
    if found != wanted {
        return Err(format!(
            "Inputted box name {} does not match box name {} received from algod",
            raw_text::encode(&found),
            raw_text::encode(&wanted)
        ));
    }
    report_info(&format!("Name:  {name}"));
    let value = encode_bytes_as_app_call_bytes(&json_bytes(&answer["value"]));
    report_info(&format!("Value: {value}"));
    Ok(ExitCode::SUCCESS)
}

pub fn run_box_list(args: BoxListArgs) -> ExitCode {
    exit(box_list(args))
}

fn box_list(args: BoxListArgs) -> Result<ExitCode, String> {
    let client = Client::full()?;
    let limit = match (args.limit, args.values) {
        (0, true) => 100,
        (0, false) => 1000,
        (limit, _) => limit,
    }
    .to_string();
    let first_page = args.next.as_deref().unwrap_or("");
    let one_page = args.limit > 0 || !first_page.is_empty();
    let mut next = first_page.to_string();
    let mut round = args.round;
    loop {
        // go's `applicationBoxesParams`, its empty values left out
        let round_text = round.to_string();
        let query: Vec<(&str, &str)> = [
            ("include", if args.values { "values" } else { "" }),
            ("limit", &limit),
            ("next", &next),
            ("prefix", args.prefix.as_deref().unwrap_or("")),
            ("round", if round == 0 { "" } else { &round_text }),
        ]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
        let page = client
            .get_json(
                &format!("/v2/applications/{}/boxes", args.app_id),
                &query,
                &crate::go_codec_json::BOXES,
            )
            .map_err(request_fail)?;
        let boxes = page["boxes"].as_array().map_or(&[][..], Vec::as_slice);
        if round == 0 {
            // The other pages are read at the round of the first.
            round = page["round"].as_u64().unwrap_or(0);
            if boxes.is_empty() {
                return Err("No matching boxes found".to_string());
            }
        }
        for b in boxes {
            let name = encode_bytes_as_app_call_bytes(&json_bytes(&b["name"]));
            match b.get("value").filter(|_| args.values) {
                Some(value) => {
                    let value = encode_bytes_as_app_call_bytes(&json_bytes(value));
                    report_info(&format!("{name} : {value}"));
                }
                None => report_info(&name),
            }
        }
        next = page["next-token"].as_str().unwrap_or("").to_string();
        if next.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        if one_page {
            report_info(&format!("NextToken: {next}"));
            return Ok(ExitCode::SUCCESS);
        }
    }
}
