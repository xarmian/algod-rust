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

//! `goal-rust clerk` leaf handlers: `../go-algorand/cmd/goal/clerk.go`,
//! `inspect.go`, `multisig.go` and `tealsign.go`, each command in go's order
//! of reads, checks and requests, with go's texts.
//!
//! The LogicSig helpers `clerk send`, `clerk sign`, `clerk tealsign` and `clerk
//! multisig` share are in [`crate::cmd::clerk_sign`].

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use algo_codec::{canonical_encode_signed_transaction, compute_group_id, compute_txn_id};
use algo_kmd_client::{KmdClient, KmdError};
use algo_types::{raw_text, Address, SignedTransaction};
use base64::Engine;

use crate::accounts_list::AccountsList;
use crate::cmd::clerk_sign;
use crate::data_dir;
use crate::formatting::{report_error_text, report_info_text};
use crate::go_std::{self, path_text, STDIN_STDOUT};
use crate::go_values::{self, Tags};
use crate::groups::clerk::{
    GroupArgs, InspectArgs, MultisigMergeArgs, MultisigSignArgs, MultisigSignProgramArgs,
    RawsendArgs, SendArgs, SignArgs, SimulateArgs, SplitArgs, TealsignArgs,
};
use crate::println_raw;
use crate::transcode::{encode_protocol_json, Json};

// ---- messages, files, transactions ----------------------------------------

const AUTH_ADDR_IS_SENDER: &str = "AuthAddr cannot be the same as the transaction sender";

/// go's `errorSigningTX`.
pub(crate) fn error_signing_tx(e: impl std::fmt::Display) -> String {
    format!(
        "Couldn't sign tx with kmd: {e} (for multisig accounts, write tx to file and sign manually)"
    )
}

/// go's `fileReadError`.
pub(crate) fn file_read_error(path: &OsStr, e: impl std::fmt::Display) -> String {
    format!("Cannot read file {}: {e}", path_text(path))
}

/// go's `fileWriteError`.
fn file_write_error(path: &OsStr, e: impl std::fmt::Display) -> String {
    format!("Cannot write file {}: {e}", path_text(path))
}

/// go's `txDecodeError`.
pub(crate) fn tx_decode_error(path: &OsStr, e: impl std::fmt::Display) -> String {
    format!("Cannot decode transactions from {}: {e}", path_text(path))
}

/// A string flag's value: go does not tell an empty one from one not given.
pub(crate) fn set(flag: Option<&str>) -> Option<&str> {
    flag.filter(|v| !v.is_empty())
}

/// [`set`] of a file name.
pub(crate) fn set_file(flag: Option<&OsString>) -> Option<&OsStr> {
    flag.map(OsString::as_os_str).filter(|v| !v.is_empty())
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Error processing command: {e}"))
}

/// The end of a command: go's `reportErrorln` and exit status 1 on an error.
pub(crate) fn exit(result: Result<ExitCode, String>) -> ExitCode {
    result.unwrap_or_else(|msg| {
        eprintln!("{}", report_error_text(&msg));
        ExitCode::from(1)
    })
}

/// go's `reportWarnf`: `Warning: <msg>` on stderr.
pub(crate) fn report_warn(msg: &str) {
    report_warn_raw(&format!("Warning: {msg}"));
}

/// go's `reportWarnRawln`.
fn report_warn_raw(msg: &str) {
    eprint!("{}", report_info_text(msg));
}

/// go's `reportInfof`.
pub(crate) fn report_info(msg: &str) {
    print!("{}", report_info_text(msg));
}

/// The transactions of a file, each decoded when it is asked for
/// (`protocol.NewMsgpDecoderBytes(data)` and `Decode` until `io.EOF`), with the
/// bytes it was read from. An error is go's `txDecodeError` naming `file`.
struct SignedTxns<'a> {
    file: &'a OsStr,
    rest: &'a [u8],
}

impl<'a> Iterator for SignedTxns<'a> {
    type Item = Result<(SignedTransaction, &'a [u8]), String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        Some(
            algo_codec::read_signed_txn_go(self.rest)
                .map(|(stxn, used)| {
                    let (bytes, rest) = self.rest.split_at(used);
                    self.rest = rest;
                    (stxn, bytes)
                })
                .map_err(|e| tx_decode_error(self.file, raw_text::encode(&e.text()))),
        )
    }
}

fn signed_txns<'a>(file: &'a OsStr, data: &'a [u8]) -> SignedTxns<'a> {
    SignedTxns { file, rest: data }
}

/// go's `decodeTxnsFromFile`.
fn decode_txns_from_file(file: &OsStr) -> Result<Vec<SignedTransaction>, String> {
    let data = go_std::read_file(file).map_err(|e| file_read_error(file, e))?;
    signed_txns(file, &data)
        .map(|txn| txn.map(|(stxn, _)| stxn))
        .collect()
}

/// `stxns` as go's `writeSignedTxnsToFile` writes them.
pub(crate) fn encode_signed_txns<'a>(
    stxns: impl IntoIterator<Item = &'a SignedTransaction>,
) -> Vec<u8> {
    stxns
        .into_iter()
        .flat_map(canonical_encode_signed_transaction)
        .collect()
}

/// A multisig as [`SignedTransaction`] and `LogicSig` hold it: a blank one is
/// none.
fn unless_blank(msig: algo_types::MultisigSig) -> Option<algo_types::MultisigSig> {
    Some(msig).filter(|m| !m.blank())
}

// ---- consensus parameters -------------------------------------------------

/// The params of `consensus_version` in go's `Client.consensus`: the built-in
/// table with `<data_dir>/consensus.json` merged onto it
/// (`config.PreloadConfigurableConsensusProtocols`). A version it does not have
/// is go's `ComputeValidityRounds` error (`libgoal/libgoal.go:509`).
pub(crate) fn client_consensus_params(
    data_dir: &Path,
    consensus_version: &str,
) -> Result<algo_types::consensus::ConsensusParams, String> {
    let mut table = algo_types::consensus::preload_configurable_consensus_protocols(data_dir)
        .map_err(|e| format!("cannot construct transaction: {e}"))?;
    table.remove(consensus_version).ok_or_else(|| {
        format!("cannot construct transaction: unknown consensus protocol {consensus_version}")
    })
}

/// The `MaxTxnLife` go's `ComputeValidityRounds` works with.
pub(crate) fn resolve_max_txn_life(
    data_dir: &Path,
    consensus_version: &str,
) -> Result<u64, String> {
    client_consensus_params(data_dir, consensus_version).map(|params| params.max_txn_life)
}

/// go's `getProto` (clerk.go): the consensus params of `--proto`, else of the
/// node of a single data dir (its suggested params; any failure keeps the
/// default), else of the current protocol, looked up in the built-in table
/// (`config.Consensus`).
fn get_proto(proto: Option<&str>, cli_d: &[PathBuf]) -> algo_types::consensus::ConsensusParams {
    let version = match set(proto) {
        Some(p) => p.to_string(),
        None => node_consensus_version(cli_d)
            .unwrap_or_else(|| algo_types::consensus::CONSENSUS_CURRENT_VERSION.to_string()),
    };
    algo_types::consensus::consensus_params_for_version(&version).unwrap_or_else(|| {
        // go ranges over a map, in no fixed order.
        let mut versions: Vec<String> = algo_types::consensus::built_in_consensus_protocols()
            .into_keys()
            .collect();
        versions.sort();
        eprintln!("Invalid consensus version. Possible versions:");
        for v in versions {
            eprintln!("\t{v}");
        }
        std::process::exit(1);
    })
}

/// go's `MaybeSingleDataDir` + `client.SuggestedParams().ConsensusVersion`:
/// `None` without exactly one data dir or when the node does not answer.
fn node_consensus_version(cli_d: &[PathBuf]) -> Option<String> {
    if cli_d.len() > 1 {
        return None;
    }
    let dir = data_dir::ensure_first_data_dir(cli_d).ok()?;
    // go's `ensureAlgodClient` exits when there is no client (issue #2454);
    // only the request's failure keeps the default.
    let algod = build_algod_client_for_dir(&dir).unwrap_or_else(|e| {
        eprintln!("{}", report_error_text(&e));
        std::process::exit(1);
    });
    crate::algod_txn::suggested_params(&runtime().ok()?, &algod)
        .ok()
        .map(|p| p.consensus_version)
}

// ---- clerk send -----------------------------------------------------------

/// go's `sendCmd` (clerk.go:357).
pub fn run_send(args: SendArgs, wallet: Option<String>, cli_d: Vec<PathBuf>) -> ExitCode {
    exit(send(args, wallet.as_deref(), &cli_d))
}

/// The authorization `clerk send` takes from `-P`, `-F` or `-L`.
enum SendProgram {
    /// `-F` / `-P`: a program whose account is the default sender.
    Account(algo_types::LogicSig),
    /// `-L`: a LogicSig, checked against the consensus rules before it is used.
    LogicSig(algo_types::LogicSig),
}

fn send(args: SendArgs, wallet: Option<&str>, cli_d: &[PathBuf]) -> Result<ExitCode, String> {
    let out = set_file(args.out.as_ref());
    let msig_params = set(args.msig_params.as_deref());
    if out.is_none() && args.sign {
        return Err("-s is not meaningful without -o".to_string());
    }
    if out.is_none() && msig_params.is_some() {
        return Err("--msig-params must be specified with an output file name (-o)".to_string());
    }
    check_tx_validity_period_flags(args.valid_rounds, args.last_valid)?;

    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let mut accounts = AccountsList::load(&data_dir_path).map_err(|e| e.to_string())?;

    let program = send_program(&args)?;
    let from = match (set(args.from.as_deref()), &program) {
        (Some(from), _) => from.to_string(),
        (None, Some(SendProgram::Account(lsig))) => {
            clerk_sign::program_authorizer(&lsig.logic, args.salted)?.to_algorand_string()
        }
        (None, _) => accounts.default_account.clone(),
    };
    let from = accounts.address_for(&from);
    let to = accounts.address_for(&args.to);
    let note = parse_note(args.note_b64.as_deref(), args.note.as_deref())?;
    let lease = parse_lease(args.lease.as_deref())?;
    let close_to = set(args.close_to.as_deref()).map(|c| accounts.address_for(c));

    let algod = build_full_algod_client_for_dir(&data_dir_path)?;
    let rt = runtime()?;
    // `ComputeValidityRounds`
    let params = crate::algod_txn::suggested_params(&rt, &algod)?;
    let consensus = client_consensus_params(&data_dir_path, &params.consensus_version)?;
    let (first, last) = compute_validity(
        args.first_valid,
        args.last_valid,
        args.valid_rounds,
        params.last_round,
        consensus.max_txn_life,
    )?;

    // `ConstructPayment`
    let address = |text: &str| {
        go_std::unmarshal_address(text).map_err(|e| format!("Couldn't construct tx: {e}"))
    };
    let from_addr = address(&from)?;
    let to_addr = if to.is_empty() {
        Address::default()
    } else {
        address(&to)?
    };
    let mut builder = algo_txn_pipeline::PaymentBuilder::new(from_addr, to_addr, args.amount)
        .fee(args.fee.unwrap_or(0))
        .validity(first, last)
        .genesis_hash(if consensus.support_genesis_hash {
            params.genesis_hash.0
        } else {
            [0; 32]
        })
        .genesis_id(params.genesis_id.clone())
        .note(note)
        .lease(lease);
    if let Some(close) = close_to {
        builder = builder.close_remainder_to(address(&close)?);
    }
    let mut txn = builder.build().map_err(|e| e.to_string())?;
    txn.fee = match args.fee {
        // go: an explicit `--fee`, 0 too, is taken as it is
        Some(fee) => fee,
        None => algo_txn_pipeline::estimate_fee(&txn, params.fee, consensus.min_txn_fee),
    };
    txn.rekey_to = Some(parse_rekey(args.rekey_to.as_deref().unwrap_or(""))?)
        .filter(|a| *a != Address::default());

    let auth_addr = set(args.signer.as_deref())
        .map(|s| parse_signer(s, &txn.sender))
        .transpose()?;

    let last_valid = txn.last_valid.0;
    let fee = txn.fee;
    let mut stx = SignedTransaction {
        txn,
        auth_addr,
        ..SignedTransaction::default()
    };
    match program {
        Some(SendProgram::Account(lsig)) => {
            clerk_sign::authorize_with_program(&mut stx, lsig, args.salted)?;
        }
        Some(SendProgram::LogicSig(lsig)) => {
            clerk_sign::authorize_with_program(&mut stx, lsig, args.salted)?;
            // `PrepareGroupContext` looks the version up in the built-in table
            algo_types::consensus::consensus_params_for_version(&params.consensus_version)
                .ok_or_else(|| format!("protocol not supported: {}", params.consensus_version))
                .and_then(|consensus| logicsig_sanity_check(&stx, &consensus))
                .map_err(|e| {
                    let out = out.map(path_text).unwrap_or_default();
                    format!("{out}: txn error {e}")
                })?;
        }
        None if args.sign || out.is_none() => {
            let kmd = build_wallet_handle_kmd_client(&data_dir_path)?;
            let (handle, _, password) = resolve_wallet_and_init(&rt, &kmd, &mut accounts, wallet)?;
            let signer = auth_addr.map_or([0; 32], |a| a.0);
            stx = sign_with_wallet(&rt, &kmd, &handle, &password, signer, &stx.txn)
                .map_err(error_signing_tx)?;
        }
        None => {
            if auth_addr.is_some() {
                return Err("Signer specified when txn won't be signed".to_string());
            }
            stx.msig = blank_multisig_of(&rt, &data_dir_path, wallet, &stx.txn.sender);
        }
    }

    if let Some(params) = msig_params {
        let msig = clerk_sign::parse_msig_params(params)?;
        stx.msig = Some(msig.msig);
        if msig.address == stx.txn.sender {
            return Err(AUTH_ADDR_IS_SENDER.to_string());
        }
        stx.auth_addr = Some(msig.address);
    }

    let encoded = canonical_encode_signed_transaction(&stx);
    if let Some(out) = out {
        go_std::write_file(out, &encoded, 0o600)?;
        return Ok(ExitCode::SUCCESS);
    }
    let txid = crate::algod_txn::broadcast(&rt, &algod, &encoded)
        .map_err(|e| format!("Couldn't broadcast tx with algod: {e}"))?;
    report_info(&format!(
        "Sent {} MicroAlgos from account {from} to address {to}, transaction ID: {txid}. Fee set to {fee}",
        args.amount
    ));
    if !args.no_wait {
        crate::algod_txn::wait_for_commit(&rt, &algod, &txid, last_valid)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// The program or LogicSig of `clerk send` (clerk.go:379-398), or `None`. A
/// LogicSig file without a program is no LogicSig to go either.
fn send_program(args: &SendArgs) -> Result<Option<SendProgram>, String> {
    let collision = || {
        Err(
            "should use at most one of --from-program/-F or --from-program-bytes/-P --logic-sig/-L"
                .to_string(),
        )
    };
    let from_program = set(args.from_program.as_deref());
    let logic_sig = set(args.logic_sig.as_deref());
    let program = if let Some(file) = set(args.from_program_bytes.as_deref()) {
        if from_program.is_some() || logic_sig.is_some() {
            return collision();
        }
        go_std::read_file(file).map_err(|e| format!("{file}: {e}"))?
    } else if let Some(file) = from_program {
        if logic_sig.is_some() {
            return collision();
        }
        assemble_file(file)?
    } else if let Some(file) = logic_sig {
        let lsig = clerk_sign::lsig_from_file(file, &args.argb64)?;
        return Ok(lsig.map(SendProgram::LogicSig));
    } else {
        return Ok(None);
    };
    Ok(Some(SendProgram::Account(algo_types::LogicSig {
        logic: serde_bytes::ByteBuf::from(program),
        args: clerk_sign::parse_arg_b64(&args.argb64)?,
        ..algo_types::LogicSig::default()
    })))
}

/// go's `verify.LogicSigSanityCheck` of the program that authorizes `stxn`:
/// its LogicSig, or the one an `ls`-scheme salted-key proof carries.
fn logicsig_sanity_check(
    stxn: &SignedTransaction,
    consensus: &algo_types::consensus::ConsensusParams,
) -> Result<(), String> {
    match (&stxn.pqsig, &stxn.lsig) {
        (Some(sksig), _) => {
            algo_validate::sksig_logicsig_sanity_check(stxn, sksig, consensus).map(|_| ())
        }
        (None, lsig) => {
            let lsig = lsig.as_ref().expect("authorized with a program");
            algo_validate::logicsig_sanity_check(stxn, lsig, consensus)
        }
    }
}

/// `--signer`: the address that authorizes instead of `sender`.
pub(crate) fn parse_signer(signer: &str, sender: &Address) -> Result<Address, String> {
    let addr =
        go_std::unmarshal_address(signer).map_err(|e| format!("Signer invalid ({signer}): {e}"))?;
    if addr == *sender {
        return Err(AUTH_ADDR_IS_SENDER.to_string());
    }
    Ok(addr)
}

/// go's `SignTransactionWithWallet` / `SignTransactionWithWalletAndSigner`
/// (`libgoal/transactions.go:38,57`), whose zero `signer` is kmd's "the sender".
pub(crate) fn sign_with_wallet(
    rt: &tokio::runtime::Runtime,
    kmd: &KmdClient,
    handle: &str,
    password: &str,
    signer: [u8; 32],
    txn: &algo_types::Transaction,
) -> Result<SignedTransaction, String> {
    let encoded = algo_codec::canonical_encode_transaction(txn);
    let signed = rt
        .block_on(kmd.sign_transaction(handle, password, encoded, signer))
        .map_err(|e| kmd_msg(&e))?;
    algo_codec::read_signed_txn_go(&signed.signed_transaction)
        .map(|(stxn, _)| stxn)
        .map_err(|e| raw_text::encode(&e.text()).into_owned())
}

/// go's `populateBlankMultisig` (multisig.go): the blank multisig of `sender`
/// when the wallet, opened without asking for its password, knows it as a
/// multisig account. go ignores every failure on the way.
pub(crate) fn blank_multisig_of(
    rt: &tokio::runtime::Runtime,
    data_dir: &Path,
    wallet: Option<&str>,
    sender: &Address,
) -> Option<algo_types::MultisigSig> {
    let kmd = build_wallet_handle_kmd_client(data_dir).ok()?;
    let mut accounts = AccountsList::load(data_dir).ok()?;
    let (handle, _, _) = wallet_handle(rt, &kmd, &mut accounts, wallet, false).ok()?;
    lookup_multisig(rt, &kmd, &handle, &sender.to_algorand_string()).ok()
}

/// go's `client.LookupMultisigAccount` and `msigInfoToMsig`.
fn lookup_multisig(
    rt: &tokio::runtime::Runtime,
    kmd: &KmdClient,
    handle: &str,
    address: &str,
) -> Result<algo_types::MultisigSig, String> {
    let exp = rt
        .block_on(kmd.export_multisig(handle, address))
        .map_err(|e| format!("Could not lookup multisig information: {}", kmd_msg(&e)))?;
    Ok(algo_consensus_crypto::multisig_preimage_from_pks(
        exp.version,
        exp.threshold,
        &exp.pks,
    ))
}

/// go's `checkTxValidityPeriodCmdFlags` (commands.go).
pub(crate) fn check_tx_validity_period_flags(
    valid_rounds: Option<u64>,
    last_valid: Option<u64>,
) -> Result<(), String> {
    if valid_rounds.is_some() && last_valid.is_some() {
        return Err("Only one of [--validrounds] or [--lastvalid] can be specified".to_string());
    }
    if valid_rounds == Some(0) {
        return Err("[--validrounds] can not be zero".to_string());
    }
    Ok(())
}

/// go's `parseNoteField`: `--noteb64`, else `--note`, else 8 random bytes, so
/// that back-to-back, similar transactions have different IDs.
pub(crate) fn parse_note(note_b64: Option<&str>, note: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(b64) = note_b64 {
        return go_std::base64_decode(b64)
            .map_err(|e| format!("Cannot base64-decode note {b64}: {e}"));
    }
    if let Some(text) = note {
        return Ok(text.as_bytes().to_vec());
    }
    Ok(rand::random::<[u8; 8]>().to_vec())
}

/// go's `parseLease`.
pub(crate) fn parse_lease(lease: Option<&str>) -> Result<[u8; 32], String> {
    let Some(raw) = lease else {
        return Ok([0u8; 32]);
    };
    let malformed = |e: String| format!("Cannot base64-decode lease {raw}: {e}");
    let bytes = go_std::base64_decode(raw).map_err(malformed)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| malformed(format!("lease length {} != 32", bytes.len())))
}

/// go's `parseRekey` (common.go): the zero address for an empty `--rekey-to`.
pub(crate) fn parse_rekey(rekey_to_address: &str) -> Result<Address, String> {
    if rekey_to_address.is_empty() {
        return Ok(Address::default());
    }
    go_std::unmarshal_address(rekey_to_address)
}

/// go's `computeValidityRounds` (`libgoal/libgoal.go:523`): the first and the
/// last valid round, in go's wrapping `uint64` arithmetic. A flag not given is
/// go's 0.
pub(crate) fn compute_validity(
    first_valid: Option<u64>,
    last_valid: Option<u64>,
    valid_rounds: Option<u64>,
    last_round: u64,
    max_txn_life: u64,
) -> Result<(u64, u64), String> {
    let valid_rounds = valid_rounds.unwrap_or(0);
    let mut last_valid = last_valid.unwrap_or(0);
    if valid_rounds != 0 && last_valid != 0 {
        return Err(format!(
            "cannot construct transaction: ambiguous input: lastValid = {last_valid}, \
             validRounds = {valid_rounds}"
        ));
    }
    let first_valid = match first_valid {
        Some(first) if first != 0 => first,
        _ => last_round.max(1),
    };
    if valid_rounds != 0 {
        if valid_rounds > max_txn_life.wrapping_add(1) {
            return Err(format!(
                "cannot construct transaction: txn validity period {} is greater than protocol \
                 max txn lifetime {max_txn_life}",
                valid_rounds - 1
            ));
        }
        last_valid = first_valid.wrapping_add(valid_rounds).wrapping_sub(1);
    } else if last_valid == 0 {
        last_valid = first_valid.wrapping_add(max_txn_life);
    }
    if first_valid > last_valid {
        return Err(format!(
            "cannot construct transaction: txn would first be valid on round {first_valid} which \
             is after last valid round {last_valid}"
        ));
    }
    if last_valid - first_valid > max_txn_life {
        return Err(format!(
            "cannot construct transaction: txn validity period ( {first_valid} to {last_valid} ) \
             is greater than protocol max txn lifetime {max_txn_life}"
        ));
    }
    Ok((first_valid, last_valid))
}

// ---- clerk sign -----------------------------------------------------------

/// go's `signCmd` (clerk.go:796).
pub fn run_sign(args: SignArgs, wallet: Option<String>, cli_d: Vec<PathBuf>) -> ExitCode {
    exit(sign(args, wallet.as_deref(), &cli_d))
}

/// What `clerk sign` signs with.
enum SignWith {
    Program {
        lsig: algo_types::LogicSig,
        /// `--signer`, the new authorizer.
        auth_addr: Option<Address>,
    },
    Wallet {
        rt: tokio::runtime::Runtime,
        kmd: KmdClient,
        handle: String,
        password: String,
    },
}

fn sign(args: SignArgs, wallet: Option<&str>, cli_d: &[PathBuf]) -> Result<ExitCode, String> {
    let data = go_std::read_file(&args.infile).map_err(|e| file_read_error(&args.infile, e))?;
    let signer = set(args.signer.as_deref());

    let logic_sig = set(args.logic_sig.as_deref());
    let lsig = if let Some(source) = set(args.program.as_deref()) {
        if logic_sig.is_some() {
            return Err(
                "goal clerk sign should have at most one of --program/-p or --logic-sig/-L"
                    .to_string(),
            );
        }
        Some(algo_types::LogicSig {
            logic: serde_bytes::ByteBuf::from(assemble_file(source)?),
            args: clerk_sign::parse_arg_b64(&args.argb64)?,
            ..algo_types::LogicSig::default()
        })
    } else if let Some(file) = logic_sig {
        clerk_sign::lsig_from_file(file, &args.argb64)?
    } else {
        None
    };
    let with = match lsig {
        Some(lsig) => SignWith::Program {
            lsig,
            auth_addr: signer
                .map(|s| {
                    go_std::unmarshal_address(s).map_err(|e| format!("Signer invalid ({s}): {e}"))
                })
                .transpose()?,
        },
        None => {
            let data_dir_path =
                data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
            let (rt, kmd, handle, password) = wallet_session(&data_dir_path, wallet)?;
            SignWith::Wallet {
                rt,
                kmd,
                handle,
                password,
            }
        }
    };

    // The transactions of a group are signed together where its first one is; a
    // transaction without a group is one of its own.
    /// A group id, and its transactions with their place in the file.
    type Group = ([u8; 32], Vec<(usize, SignedTransaction)>);
    let mut groups: Vec<Group> = Vec::new();
    for (idx, stxn) in signed_txns(&args.infile, &data).enumerate() {
        let (stxn, _) = stxn?;
        let id = stxn.txn.group;
        match groups.iter_mut().find(|g| g.0 == id && id != [0; 32]) {
            Some((_, members)) => members.push((idx, stxn)),
            None => groups.push((id, vec![(idx, stxn)])),
        }
    }
    let consensus = get_proto(args.proto.as_deref(), cli_d);

    let mut out = Vec::new();
    for (_, mut group) in groups {
        if let SignWith::Program { lsig, auth_addr } = &with {
            for (_, stxn) in &mut group {
                if let Some(addr) = auth_addr {
                    if *addr == stxn.txn.sender {
                        return Err(AUTH_ADDR_IS_SENDER.to_string());
                    }
                    stxn.auth_addr = Some(*addr);
                }
                clerk_sign::authorize_with_program(stxn, lsig.clone(), args.salted)?;
            }
        }
        for (idx, stxn) in group {
            let signed = match &with {
                SignWith::Program { .. } => {
                    logicsig_sanity_check(&stxn, &consensus).map_err(|e| {
                        format!("{}: txn[{idx}] error {e}", path_text(&args.infile))
                    })?;
                    stxn
                }
                SignWith::Wallet {
                    rt,
                    kmd,
                    handle,
                    password,
                } => signer
                    .map_or(Ok(Address::default()), go_std::unmarshal_address)
                    .and_then(|s| sign_with_wallet(rt, kmd, handle, password, s.0, &stxn.txn))
                    .map_err(error_signing_tx)?,
            };
            out.extend(canonical_encode_signed_transaction(&signed));
        }
    }
    go_std::write_file(&args.outfile, &out, 0o600)
        .map_err(|e| file_write_error(&args.outfile, e))?;
    Ok(ExitCode::SUCCESS)
}

/// go's `ensureKmdClient` and `ensureWalletHandleMaybePassword(.., true)`: the
/// client, the wallet handle token and the wallet's password.
fn wallet_session(
    data_dir: &Path,
    wallet: Option<&str>,
) -> Result<(tokio::runtime::Runtime, KmdClient, String, String), String> {
    let kmd = build_kmd_client(data_dir)?;
    let rt = runtime()?;
    let mut accounts = AccountsList::load(data_dir).map_err(|e| e.to_string())?;
    let (handle, _, password) = resolve_wallet_and_init(&rt, &kmd, &mut accounts, wallet)?;
    Ok((rt, kmd, handle, password))
}

// ---- clerk tealsign -------------------------------------------------------

/// go's `tealsignCmd` (tealsign.go).
pub fn run_tealsign(args: TealsignArgs) -> ExitCode {
    exit(tealsign(args))
}

fn tealsign(args: TealsignArgs) -> Result<ExitCode, String> {
    use ed25519_dalek::Signer;

    let account = set(args.account.as_deref());
    let keyfile = match (set_file(args.keyfile.as_ref()), account) {
        (Some(keyfile), None) => keyfile,
        (None, Some(_)) => return Err("--account is not yet supported".to_string()),
        _ => return Err("Need exactly one of --keyfile or --account".to_string()),
    };
    let key = go_std::read_os_file(keyfile).map_err(|e| format!("Failed to read keyfile: {e}"))?;
    // go's `copy(seed[:], kdata)`
    let mut seed = [0u8; 32];
    let n = key.len().min(32);
    seed[..n].copy_from_slice(&key[..n]);

    let mut lsig_txn = None;
    let program_hash = match (
        set_file(args.lsig_txn.as_ref()),
        set(args.contract_addr.as_deref()),
    ) {
        (Some(file), None) => {
            let bytes = go_std::read_os_file(file).map_err(|e| file_read_error(file, e))?;
            let (stxn, _) = algo_codec::read_signed_txn_go(&bytes)
                .map_err(|e| tx_decode_error(file, raw_text::encode(&e.text())))?;
            let lsig = tealsign_lsig(&stxn).map_err(|e| tx_decode_error(file, e))?;
            if lsig.logic.is_empty() {
                return Err("LogicSig must have non-empty program".to_string());
            }
            let hash = clerk_sign::hash_program(&lsig.logic);
            lsig_txn = Some((file, stxn, lsig));
            hash
        }
        (None, Some(addr)) => {
            go_std::unmarshal_address(addr)
                .map_err(|e| format!("Failed to parse contract addr: {e}"))?
                .0
        }
        _ => return Err("Need exactly one of --contract-addr or --lsig-txn".to_string()),
    };

    let mut sources = Vec::new();
    if let Some(file) = set_file(args.data_file.as_ref()) {
        sources.push(
            go_std::read_os_file(file).map_err(|e| format!("Failed to parse data to sign: {e}"))?,
        );
    }
    if let Some(b64) = set(args.data_b64.as_deref()) {
        sources.push(
            go_std::base64_decode(b64)
                .map_err(|e| format!("failed to base64 decode data to sign: {e}"))?,
        );
    }
    if let Some(b32) = set(args.data_b32.as_deref()) {
        sources.push(
            algo_avm::assembler::go_base32_decode_string(b32, false)
                .map_err(|e| format!("failed to base32 decode data to sign: {e}"))?,
        );
    }
    if args.sign_txid {
        let Some((_, stxn, _)) = &lsig_txn else {
            return Err("--sign-txid requires --lsig-txn".to_string());
        };
        sources.push(compute_txn_id(&stxn.txn).0.to_vec());
    }
    let [data] = sources.as_slice() else {
        return Err(
            "need exactly one of --sign-txid, --data-file, --data-b64, or --data-b32".to_string(),
        );
    };

    let signature = ed25519_dalek::SigningKey::from_bytes(&seed)
        .sign(&clerk_sign::tealsign_payload(&program_hash, data))
        .to_bytes();

    if let Ok(idx) = usize::try_from(args.set_lsig_arg_idx) {
        let Some((file, mut stxn, lsig)) = lsig_txn else {
            return Err("--set-lsig-arg-idx requires --lsig-txn".to_string());
        };
        if idx > clerk_sign::EVAL_MAX_ARGS - 1 {
            return Err(format!(
                "--set-lsig-arg-idx too large, maximum of {} arguments",
                clerk_sign::EVAL_MAX_ARGS
            ));
        }
        tealsign_set_arg(&mut stxn, lsig, idx, &signature);
        go_std::write_file(file, &canonical_encode_signed_transaction(&stxn), 0o600)
            .map_err(|e| file_write_error(file, e))?;
        report_info(&format!(
            "Wrote signature for {} to LSig.Args[{idx}]",
            path_text(file)
        ));
    }
    println!(
        "Generated signature: {}",
        base64::engine::general_purpose::STANDARD.encode(signature)
    );
    Ok(ExitCode::SUCCESS)
}

/// go v5.1's `tealsign` `lsig`: the LogicSig authorizing `stxn`, `stxn.Lsig`
/// or, for an `ls`-scheme SKsig, the one `SKsig.Lsig()` reads out of it (the
/// program is the public key, the arguments the encoded signature).
fn tealsign_lsig(stxn: &SignedTransaction) -> Result<algo_types::LogicSig, String> {
    match stxn.pqsig.as_ref() {
        Some(sk) if sk.scheme == algo_types::SIG_SCHEME_LOGIC_SIG => {
            algo_validate::signature::logicsig_from_sksig(sk).map_err(|e| e.to_string())
        }
        _ => Ok(stxn.lsig.clone().unwrap_or_default()),
    }
}

/// go v5.1's `--set-lsig-arg-idx`: argument `idx` of the program authorizing
/// `stxn` becomes `signature`, padding earlier ones with nil (msgpack `nil`,
/// issue #2430), and goes back where the arguments live: into the encoded
/// signature of an `ls`-scheme SKsig, otherwise into `stxn.Lsig.Args`.
fn tealsign_set_arg(
    stxn: &mut SignedTransaction,
    lsig: algo_types::LogicSig,
    idx: usize,
    signature: &[u8; 64],
) {
    let mut existing = lsig.args.unwrap_or_default();
    while existing.len() < idx + 1 {
        existing.push(None);
    }
    existing[idx] = Some(serde_bytes::ByteBuf::from(signature.to_vec()));
    match stxn.pqsig.as_mut() {
        Some(sk) if sk.scheme == algo_types::SIG_SCHEME_LOGIC_SIG => {
            let args: Vec<Option<Vec<u8>>> = existing
                .iter()
                .map(|a| a.as_ref().map(|b| b.to_vec()))
                .collect();
            sk.signature = serde_bytes::ByteBuf::from(algo_codec::encode_logic_sig_args(&args));
        }
        _ => {
            stxn.lsig
                .get_or_insert_with(algo_types::LogicSig::default)
                .args = Some(existing);
        }
    }
}

// ---- clerk compile --------------------------------------------------------

/// Resolve the path a TEAL program's source map should record for its
/// source file, mirroring Go's `determinePathToSourceFromSourceMap`
/// (`cmd/goal/clerk.go:1007-1027`): the path is relative to the *output*
/// file's directory (so a source map next to `out.teal.tok` can locate
/// `program.teal` even if the compiler was invoked from a different
/// working directory), with two special cases carried over verbatim:
/// stdin source → the literal `<stdin>`; stdout output → the source
/// file's absolute path (there is no output directory to be relative to).
///
/// Used by `clerk compile -m`, which records it as the source map's source.
pub(crate) fn determine_path_to_source_from_source_map(
    source_file: &str,
    out_file: &str,
) -> Result<String, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    determine_path_to_source_from_source_map_in(source_file, out_file, &cwd)
}

/// [`determine_path_to_source_from_source_map`] with an explicit base
/// directory in place of the process's actual current directory, so tests
/// don't need to mutate global process state (`std::env::set_current_dir`
/// races across the test binary's parallel test threads).
fn determine_path_to_source_from_source_map_in(
    source_file: &str,
    out_file: &str,
    cwd: &Path,
) -> Result<String, String> {
    if source_file == STDIN_STDOUT {
        return Ok("<stdin>".to_string());
    }
    let source_abs = abs_path_in(source_file, cwd).map_err(|e| {
        format!("could not determine absolute path to source file '{source_file}': {e}")
    })?;
    if out_file == STDIN_STDOUT {
        return Ok(source_abs.to_string_lossy().into_owned());
    }
    let out_abs = abs_path_in(out_file, cwd).map_err(|e| {
        format!("could not determine absolute path to output file '{out_file}': {e}")
    })?;
    let out_dir = out_abs.parent().unwrap_or(Path::new(""));
    Ok(relative_path(out_dir, &source_abs))
}

/// Join a possibly-relative path onto `cwd` and lexically normalize it
/// (`.`/`..` resolution without touching the filesystem), mirroring Go's
/// `filepath.Abs` (which does not require the path to exist).
fn abs_path_in(p: &str, cwd: &Path) -> Result<PathBuf, String> {
    let path = Path::new(p);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    Ok(normalize_path(&joined))
}

/// Lexically resolve `.`/`..` components, matching Go's `filepath.Clean`
/// (no filesystem access, so this works for paths that don't exist).
fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The path from `base` to `target` (both absolute, normalized), matching
/// Go's `filepath.Rel(base, target)` for the cases this module needs:
/// strip the common prefix, then `..` out of what's left of `base` before
/// descending into what's left of `target`.
fn relative_path(base: &Path, target: &Path) -> String {
    let base_components: Vec<_> = base.components().collect();
    let target_components: Vec<_> = target.components().collect();
    let mut common = 0;
    while common < base_components.len()
        && common < target_components.len()
        && base_components[common] == target_components[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_components.len() {
        rel.push("..");
    }
    for c in &target_components[common..] {
        rel.push(c.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel.to_string_lossy().into_owned()
}

/// go's `compileCmd` (clerk.go): the source is any byte string, like go's
/// `logic.AssembleString(string(text))` (issue #2388).
pub fn run_compile(
    args: crate::groups::clerk::CompileArgs,
    wallet: Option<String>,
    cli_d: Vec<PathBuf>,
) -> ExitCode {
    exit(compile(args, wallet.as_deref(), &cli_d))
}

/// Write raw bytes to stderr (go's `fmt.Fprint(os.Stderr, ...)`); a closed
/// stderr is ignored like a failed `Fprint`.
fn write_stderr(bytes: &[u8]) {
    use std::io::Write;
    let _ = std::io::stderr().write_all(bytes);
}

/// go's `assembleFile(fname, false)`.
pub(crate) fn assemble_file(fname: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    let name = path_text(fname.as_ref());
    let source = go_std::read_file(fname).map_err(|e| format!("{name}: {e}"))?;
    Ok(assemble(&name, &source)?.program)
}

/// `logic.AssembleString(source)`, its errors written to stderr
/// (`ReportMultipleErrors`) and the one that `reportErrorf("%s: %s", fname,
/// err)` prints returned.
fn assemble(fname: &str, source: &[u8]) -> Result<algo_avm::assembler::OpStream, String> {
    use algo_avm::assembler::AssembleFailure;
    algo_avm::assembler::assemble_bytes_reported(source).map_err(|failed| match failed {
        (AssembleFailure::Panic(msg), _) => {
            // go's assembler panics here (exit status 2 with a goroutine trace).
            eprintln!("panic: {msg}");
            std::process::exit(2);
        }
        (AssembleFailure::Errors(errors), warnings) => {
            write_stderr(&algo_avm::assembler::report_multiple_errors_bytes(
                fname, &errors, &warnings,
            ));
            format!("{fname}: {}", assembly_error_text(&errors))
        }
    })
}

/// The error go's `logic.AssembleString` returns for `errors`.
fn assembly_error_text(errors: &[algo_avm::assembler::AssemblyError]) -> String {
    if errors.len() == 1
        && errors[0].line == 0
        && errors[0].col == 0
        && errors[0].message == "Cannot assemble empty program text"
    {
        // go's `parseText` returns this one error as is, not `1 error: ...`.
        errors[0].message.clone()
    } else if errors.len() == 1 {
        let e = &errors[0];
        format!(
            "1 error: {}",
            algo_avm::assembler::go_source_error_string(e.line, e.col, &e.message)
        )
    } else {
        format!("{} errors", errors.len())
    }
}

/// go's `disassembleFile` (clerk.go).
fn disassemble_file(fname: &OsStr, outname: Option<&str>) -> Result<(), String> {
    let name = path_text(fname);
    let mut program = go_std::read_file(fname).map_err(|e| format!("{name}: {e}"))?;
    let mut extra = Vec::new();
    // go first tries to parse the file as a msgpack LogicSig, with the strict
    // msgp-generated decoder (`protocol.Decode`): see `algo_codec::decode_logicsig_go`.
    if let Ok(go) = algo_codec::decode_logicsig_go(&program) {
        let mut lsig = go.into_logicsig();
        program = std::mem::take(&mut lsig.logic).into_vec();
        if lsig_has_authorization(&lsig) {
            extra = [
                b"LogicSig: ",
                go_values::inspect_logicsig_json(&lsig).as_slice(),
                b"\n",
            ]
            .concat();
        }
    }
    let text = algo_avm::disassembler::disassemble(&program).map_err(|e| format!("{name}: {e}"))?;
    let mut text = raw_text::decode(&text).into_owned();
    text.extend(extra);
    let out = outname.unwrap_or(STDIN_STDOUT);
    go_std::write_file(out, &text, 0o666).map_err(|e| format!("{out}: {e}"))
}

/// go's `!lsig.Sig.Blank() || !lsig.Msig.Blank() || !lsig.LMsig.Blank() ||
/// !lsig.SKsig.Blank() || len(lsig.Args) > 0`.
fn lsig_has_authorization(lsig: &algo_types::LogicSig) -> bool {
    lsig.sig != [0u8; 64]
        || lsig.msig.as_ref().is_some_and(|m| !m.blank())
        || lsig.lmsig.as_ref().is_some_and(|m| !m.blank())
        || lsig.pqsig.as_ref().is_some_and(|p| !p.blank())
        || lsig.args.as_ref().is_some_and(|a| !a.is_empty())
}

/// The `-s` branch of `compileCmd` (clerk.go): sign `program` with
/// the key of `account` (the default account when empty) through kmd and return
/// the msgpack signed LogicSig.
fn sign_program_to_lsig(
    program: &[u8],
    account: &mut String,
    wallet: Option<&str>,
    cli_d: &[PathBuf],
) -> Result<Vec<u8>, String> {
    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let accounts = AccountsList::load(&data_dir_path).map_err(|e| e.to_string())?;
    let (rt, kmd, handle, password) = wallet_session(&data_dir_path, wallet)?;

    // Check if the account was specified, else use the default.
    if account.is_empty() {
        *account = accounts.default_account.clone();
        if account.is_empty() {
            return Err(
                "no default account set. set one with 'goal account -f' or specify an account with '-a'."
                    .to_string(),
            );
        }
        println!("will use default account: {account}");
    }
    let signing_address = accounts.address_for(account);
    let resp = rt
        .block_on(kmd.sign_program(&handle, &password, &signing_address, program.to_vec()))
        .map_err(|e| error_signing_tx(kmd_msg(&e)))?;
    // go's `copy(signature[:], resp.Signature)`
    let mut sig = [0u8; 64];
    let n = resp.signature.len().min(64);
    sig[..n].copy_from_slice(&resp.signature[..n]);
    let lsig = algo_types::LogicSig {
        logic: serde_bytes::ByteBuf::from(program.to_vec()),
        sig,
        ..algo_types::LogicSig::default()
    };
    Ok(algo_codec::canonical_encode_logicsig(&lsig))
}

fn compile(
    args: crate::groups::clerk::CompileArgs,
    wallet: Option<&str>,
    cli_d: &[PathBuf],
) -> Result<ExitCode, String> {
    // go keeps `account` in a flag variable: the default account is resolved
    // (and announced) once, for the first file that is signed.
    let mut account = args.account.clone().unwrap_or_default();
    let outfile = set(args.outfile.as_deref());
    for file in &args.files {
        if args.disassemble {
            disassemble_file(file, outfile)?;
            continue;
        }
        let fname = path_text(file);
        let outname = match outfile {
            Some(o) => o.to_string(),
            None if fname == STDIN_STDOUT => STDIN_STDOUT.to_string(),
            None => format!("{fname}.tok"),
        };
        let should_print_address = outname != STDIN_STDOUT;

        let source = go_std::read_file(file).map_err(|e| format!("{fname}: {e}"))?;
        let ops = assemble(&fname, &source)?;
        if !ops.warnings.is_empty() {
            for w in &ops.warnings {
                report_warn_raw(&algo_avm::assembler::go_source_error_string(
                    w.line, w.col, &w.message,
                ));
            }
            let plural = if ops.warnings.len() == 1 { "" } else { "s" };
            eprintln!("{} warning{plural}", ops.warnings.len());
        }
        let path_to_source = determine_path_to_source_from_source_map(&fname, &outname)
            .map_err(|e| format!("Could not assemble: {e}"))?;
        let program = &ops.program;

        // `-s`: the output is the signed LogicSig record (clerk.go:1088-1111).
        let outblob = if args.sign {
            sign_program_to_lsig(program, &mut account, wallet, cli_d)?
        } else {
            program.clone()
        };

        // Write the binary program unless --no-out (clerk.go:1112-1117).
        if !args.no_out {
            go_std::write_file(&outname, &outblob, 0o666).map_err(|e| format!("{outname}: {e}"))?;
        }
        // Source map (clerk.go:1118-1131): json.Marshal, so HTML-escaped.
        if args.map {
            if outname == STDIN_STDOUT {
                return Err(format!("{outname}: cannot print map to stdout"));
            }
            let map_name = format!("{outname}.map");
            let source_map =
                algo_avm::sourcemap::get_source_map(vec![path_to_source], &ops.offset_to_source);
            let json = serde_json::to_string(&source_map)
                .map(|j| algo_codec::escape_json_like_go(&j))
                .map_err(|e| format!("{map_name}: {e}"))?;
            go_std::write_file(&map_name, json.as_bytes(), 0o666)
                .map_err(|e| format!("{map_name}: {e}"))?;
        }
        // Print "<file>: <address>" unless writing to stdout or signing
        // (clerk.go:1132-1136).
        if !args.sign && should_print_address {
            // go v5.1 appends the `ls` address to this line rather than printing it on
            // one of its own, so scripts reading the first address keep working.
            let (_, salted) = algo_types::canonical_address_salt(algo_types::SIG_SCHEME_LOGIC_SIG, program)
                .ok_or_else(|| "Could not derive salted address: no canonical salt exists for this public key and scheme".to_string())?;
            println_raw!(
                "{fname}: {} (salted: {})",
                clerk_sign::program_address(program).to_algorand_string(),
                salted.to_algorand_string()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---- clerk simulate -------------------------------------------------------

/// go's `simulation.MaxExtraOpcodeBudget`.
const MAX_EXTRA_OPCODE_BUDGET: i64 = 320_000;

/// go's `simulateCmd` (clerk.go).
pub fn run_simulate(args: SimulateArgs, cli_d: Vec<PathBuf>) -> ExitCode {
    exit(simulate(args, &cli_d))
}

fn simulate(args: SimulateArgs, cli_d: &[PathBuf]) -> Result<ExitCode, String> {
    let write_error = |e: String| format!("write file error: {e}");
    if args.txfile.is_some() == args.request.is_some() {
        return Err("exactly one of --txfile or --request must be provided".to_string());
    }
    if args.allow_more_opcode_budget && args.extra_opcode_budget.is_some() {
        return Err(
            "--allow-extra-opcode-budget and --extra-opcode-budget are mutually exclusive"
                .to_string(),
        );
    }
    if args.request_only_out.is_some() && args.result_out.is_some() {
        return Err("--request-only-out and --result-out are mutually exclusive".to_string());
    }
    if let Some(out) = &args.request_only_out {
        let Some(txfile) = &args.txfile else {
            return Err("--request-only-out and --request are mutually exclusive".to_string());
        };
        let request = simulate_request_json(&args, &decode_txns_from_file(txfile)?);
        go_std::write_file(out, &request, 0o600).map_err(write_error)?;
        return Ok(ExitCode::SUCCESS);
    }

    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let algod = build_full_algod_client_for_dir(&data_dir_path)?;
    let request = match (&args.txfile, &args.request) {
        (Some(txfile), _) => simulate_request_msgpack(&args, &decode_txns_from_file(txfile)?),
        (None, request) => {
            let file = request.as_ref().expect("one of the two is given");
            go_std::read_file(file).map_err(|e| file_read_error(file, e))?
        }
    };
    let response = crate::algod_txn::simulate_raw_transaction(&runtime()?, &algod, &request)
        .and_then(|body| go_values::simulate_response_json(&body))
        .map_err(|e| format!("simulation error: {e}"))?;
    match set_file(args.result_out.as_ref()) {
        Some(out) => go_std::write_file(out, &response, 0o600).map_err(write_error)?,
        None => println_raw!("{}", raw_text::encode(&response)),
    }
    Ok(ExitCode::SUCCESS)
}

/// The fields of go's `v2.PreEncodedSimulateRequest` before `txn-groups`, in
/// name order, those that are not empty.
fn simulate_request_fields(args: &SimulateArgs) -> Vec<(&'static str, Json)> {
    let flag = |name, set: bool| set.then_some((name, Json::Bool(true)));
    let trace: Vec<(&str, Json)> = [
        flag("enable", args.full_trace || args.trace),
        flag("scratch-change", args.full_trace || args.scratch),
        flag("stack-change", args.full_trace || args.stack),
        flag("state-change", args.full_trace || args.state),
    ]
    .into_iter()
    .flatten()
    .collect();
    let budget = if args.allow_more_opcode_budget {
        MAX_EXTRA_OPCODE_BUDGET
    } else {
        args.extra_opcode_budget.unwrap_or(0)
    };
    let round = args.round.unwrap_or(0);
    [
        flag("allow-empty-signatures", args.allow_empty_signatures),
        flag("allow-more-logging", args.allow_more_logging),
        flag("allow-unnamed-resources", args.allow_unnamed_resources),
        (!trace.is_empty()).then(|| ("exec-trace-config", go_values::json_struct(trace))),
        (budget != 0).then_some(("extra-opcode-budget", Json::Int(budget))),
        (round != 0).then_some(("round", Json::Uint(round))),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// `protocol.EncodeJSON` of the request for one group of `stxns`.
fn simulate_request_json(args: &SimulateArgs, stxns: &[SignedTransaction]) -> Vec<u8> {
    let txns = if stxns.is_empty() {
        Json::Nil
    } else {
        Json::Arr(
            stxns
                .iter()
                .map(|s| go_values::signed_txn_json(s, Tags::OmitEmpty).1)
                .collect(),
        )
    };
    let mut fields = simulate_request_fields(args);
    let group = go_values::json_struct(vec![("txns", txns)]);
    fields.push(("txn-groups", Json::Arr(vec![group])));
    encode_protocol_json(&go_values::json_struct(fields))
}

/// `protocol.EncodeReflect` of the same request.
fn simulate_request_msgpack(args: &SimulateArgs, stxns: &[SignedTransaction]) -> Vec<u8> {
    use rmp::encode as mp;
    const VEC: &str = "a Vec grows";
    fn write(out: &mut Vec<u8>, v: &Json) {
        match v {
            Json::Bool(b) => mp::write_bool(out, *b).expect(VEC),
            Json::Uint(u) => drop(mp::write_uint(out, *u).expect(VEC)),
            Json::Int(i) => drop(mp::write_sint(out, *i).expect(VEC)),
            Json::Ordered(fields) => {
                mp::write_map_len(out, fields.len() as u32).expect(VEC);
                for (name, v) in fields {
                    let Json::Str(name) = name else {
                        unreachable!("a struct's keys are its field names")
                    };
                    mp::write_str(out, &String::from_utf8_lossy(name)).expect(VEC);
                    write(out, v);
                }
            }
            other => unreachable!("no request field is a {other:?}"),
        }
    }
    let fields = simulate_request_fields(args);
    let mut out = Vec::new();
    mp::write_map_len(&mut out, fields.len() as u32 + 1).expect(VEC);
    for (name, v) in &fields {
        mp::write_str(&mut out, name).expect(VEC);
        write(&mut out, v);
    }
    mp::write_str(&mut out, "txn-groups").expect(VEC);
    mp::write_array_len(&mut out, 1).expect(VEC);
    mp::write_map_len(&mut out, 1).expect(VEC);
    mp::write_str(&mut out, "txns").expect(VEC);
    if stxns.is_empty() {
        mp::write_nil(&mut out).expect(VEC);
    } else {
        mp::write_array_len(&mut out, stxns.len() as u32).expect(VEC);
        out.extend(encode_signed_txns(stxns));
    }
    out
}

// ---- clerk multisig -------------------------------------------------------

/// go's `addSigCmd` (multisig.go).
pub fn run_multisig_sign(
    args: MultisigSignArgs,
    wallet: Option<String>,
    cli_d: Vec<PathBuf>,
) -> ExitCode {
    exit(multisig_sign(args, wallet.as_deref(), &cli_d))
}

fn multisig_sign(
    args: MultisigSignArgs,
    wallet: Option<&str>,
    cli_d: &[PathBuf],
) -> Result<ExitCode, String> {
    let data = go_std::read_file(&args.tx).map_err(|e| file_read_error(&args.tx, e))?;
    let address = set(args.address.as_deref());
    if address.is_some() == args.no_sig {
        return Err("Exactly one of --address or --no-sig is required".to_string());
    }
    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let (rt, kmd, handle, password) = wallet_session(&data_dir_path, wallet)?;

    let mut out = Vec::new();
    for stxn in signed_txns(&args.tx, &data) {
        let (mut stxn, _) = stxn?;
        let msig = match address {
            // go looks the sender up, not the authorizer, of a rekeyed one too
            None => lookup_multisig(&rt, &kmd, &handle, &stxn.txn.sender.to_algorand_string())?,
            Some(address) => go_std::unmarshal_address(address)
                .and_then(|signer| {
                    let encoded = algo_codec::canonical_encode_transaction(&stxn.txn);
                    let partial = to_kmd_msig(stxn.msig.as_ref());
                    let auth_addr = stxn.auth_addr.map_or([0u8; 32], |a| a.0);
                    let resp = rt
                        .block_on(kmd.multisig_sign_transaction(
                            &handle, &password, encoded, signer.0, partial, auth_addr,
                        ))
                        .map_err(|e| kmd_msg(&e))?;
                    decode_msig(&resp.multisig)
                })
                .map_err(error_signing_tx)?,
        };
        stxn.msig = unless_blank(msig);
        out.extend(canonical_encode_signed_transaction(&stxn));
    }
    go_std::write_file(&args.tx, &out, 0o600).map_err(|e| file_write_error(&args.tx, e))?;
    Ok(ExitCode::SUCCESS)
}

/// libgoal's `protocol.Decode(resp.Multisig, &msig)`.
fn decode_msig(bytes: &[u8]) -> Result<algo_types::MultisigSig, String> {
    algo_codec::decode_multisig_go(bytes).map_err(|e| raw_text::encode(&e.text()).into_owned())
}

/// go's `signProgramCmd` (multisig.go).
pub fn run_multisig_signprogram(
    args: MultisigSignProgramArgs,
    wallet: Option<String>,
    cli_d: Vec<PathBuf>,
) -> ExitCode {
    exit(multisig_signprogram(args, wallet.as_deref(), &cli_d))
}

/// Whether go, without `--legacy-msig`, signs into `Msig` rather than `LMsig`:
/// the node's protocol has no `LogicSigLMsig`. Any failure is a no.
fn protocol_uses_legacy_msig(rt: &tokio::runtime::Runtime, data_dir: &Path) -> bool {
    crate::goal_client::algod_endpoint(data_dir)
        .and_then(|(url, token)| {
            let algod = algo_rest_client::AlgodClient::new(&url, &token);
            crate::algod_txn::suggested_params(rt, &algod)
        })
        .ok()
        .and_then(|p| algo_types::consensus::consensus_params_for_version(&p.consensus_version))
        .is_some_and(|consensus| !consensus.logic_sig_lmsig)
}

fn multisig_signprogram(
    args: MultisigSignProgramArgs,
    wallet: Option<&str>,
    cli_d: &[PathBuf],
) -> Result<ExitCode, String> {
    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let (rt, kmd, handle, password) = wallet_session(&data_dir_path, wallet)?;

    let collision = || {
        Err("should have at most one of --program/-p | --program-bytes/-P | --lsig/-L".to_string())
    };
    let read = |file: &str| go_std::read_file(file).map_err(|e| file_read_error(file.as_ref(), e));
    let lsig_file = set(args.lsig.as_deref());
    let program_bytes = set(args.program_bytes.as_deref());
    let mut lsig = algo_types::LogicSig::default();
    // without a program go goes on, to sign none into no file
    let mut default_out = String::new();
    if let Some(source) = set(args.program.as_deref()) {
        if lsig_file.is_some() || program_bytes.is_some() {
            return collision();
        }
        let program = assemble(source, &read(source)?)?.program;
        lsig.logic = serde_bytes::ByteBuf::from(program);
        default_out = format!("{source}.lsig");
    } else if let Some(file) = lsig_file {
        if program_bytes.is_some() {
            return collision();
        }
        lsig = algo_codec::decode_logicsig_go(&read(file)?)
            .map_err(|e| format!("{file}: {}", raw_text::encode(&e.text())))?
            .into_logicsig();
        default_out = file.to_string();
    } else if let Some(file) = program_bytes {
        lsig.logic = serde_bytes::ByteBuf::from(read(file)?);
        default_out = format!("{file}.lsig");
    }

    let use_legacy_msig = args
        .legacy_msig
        .unwrap_or_else(|| protocol_uses_legacy_msig(&rt, &data_dir_path));

    let partial = if lsig_file.is_some() {
        partial_multisig(&lsig, use_legacy_msig)?
    } else {
        let msig_addr = set(args.msig_address.as_deref())
            .ok_or("--msig-address/-A required when partial LogicSig not available")?;
        lookup_multisig(&rt, &kmd, &handle, msig_addr)?
    };

    // `client.MultisigSignProgramWithWallet` (libgoal/transactions.go:143)
    let msig = go_std::unmarshal_address(&args.address)
        .and_then(|signer| {
            let pks: Vec<[u8; 32]> = partial.subsigs.iter().map(|s| s.public_key).collect();
            let msig_address =
                algo_consensus_crypto::multisig_addr_gen(partial.version, partial.threshold, &pks)
                    .map_err(|e| e.to_string())?
                    .to_algorand_string();
            let resp = rt
                .block_on(kmd.multisig_sign_program(
                    &handle,
                    &password,
                    &msig_address,
                    signer.0,
                    to_kmd_msig(Some(&partial)),
                    lsig.logic.to_vec(),
                    use_legacy_msig,
                ))
                .map_err(|e| kmd_msg(&e))?;
            decode_msig(&resp.multisig)
        })
        .map_err(error_signing_tx)?;
    (lsig.msig, lsig.lmsig) = if use_legacy_msig {
        (unless_blank(msig), None)
    } else {
        (None, unless_blank(msig))
    };

    let out = set(args.lsig_out.as_deref()).unwrap_or(&default_out);
    go_std::write_file(out, &algo_codec::canonical_encode_logicsig(&lsig), 0o600)
        .map_err(|e| format!("{out}: {e}"))?;
    Ok(ExitCode::SUCCESS)
}

/// The multisig a LogicSig file already has, in the field that will be signed.
fn partial_multisig(
    lsig: &algo_types::LogicSig,
    use_legacy_msig: bool,
) -> Result<algo_types::MultisigSig, String> {
    if lsig.pqsig.as_ref().is_some_and(|p| !p.blank()) {
        return Err(
            "LogicSig file contains a salted-key signature (pqsig); a LogicSig delegated by a \
             salted-key signature cannot be combined with multisig"
                .to_string(),
        );
    }
    let (used, other) = if use_legacy_msig {
        (&lsig.msig, &lsig.lmsig)
    } else {
        (&lsig.lmsig, &lsig.msig)
    };
    if other.as_ref().is_some_and(|m| !m.blank()) {
        return Err(if use_legacy_msig {
            "LogicSig file contains LMsig field, but --legacy-msig=true is set, which uses Msig. \
             Specify --legacy-msig=false to use LMsig, or provide a LogicSig file with Msig field"
        } else {
            "LogicSig file contains Msig field, but --legacy-msig=false is set, which uses LMsig. \
             Specify --legacy-msig=true to use Msig, or provide a LogicSig file with LMsig field"
        }
        .to_string());
    }
    Ok(used.clone().unwrap_or_default())
}

/// go's `mergeSigCmd` (multisig.go).
pub fn run_multisig_merge(args: MultisigMergeArgs) -> ExitCode {
    exit(multisig_merge(args))
}

fn multisig_merge(args: MultisigMergeArgs) -> Result<ExitCode, String> {
    let mut lists: Vec<Vec<SignedTransaction>> = Vec::new();
    for file in &args.files {
        let data = go_std::read_os_file(file).map_err(|e| file_read_error(file, e))?;
        lists.push(
            signed_txns(file, &data)
                .map(|txn| txn.map(|(stxn, _)| stxn))
                .collect::<Result<_, _>>()?,
        );
    }
    let Some(first) = lists.first() else {
        return Err("No input filenames specified".to_string());
    };
    if lists.iter().any(|l| l.len() != first.len()) {
        return Err("Transaction list length mismatch".to_string());
    }
    let mut merged = Vec::with_capacity(first.len());
    for (i, tx0) in first.iter().enumerate() {
        let id = compute_txn_id(&tx0.txn);
        let mut msig = tx0.msig.clone().unwrap_or_default();
        for list in &lists {
            if compute_txn_id(&list[i].txn) != id {
                return Err("Cannot merge transactions: transaction IDs differ".to_string());
            }
            let other = list[i].msig.clone().unwrap_or_default();
            msig = algo_consensus_crypto::multisig_merge(&msig, &other)
                .map_err(|e| format!("Cannot merge signatures: {e}"))?;
        }
        merged.push(SignedTransaction {
            msig: unless_blank(msig),
            ..tx0.clone()
        });
    }
    go_std::write_file(&args.out, &encode_signed_txns(&merged), 0o600)
        .map_err(|e| file_write_error(&args.out, e))?;
    Ok(ExitCode::SUCCESS)
}

/// A multisig in the kmd API's form; none is a blank one.
fn to_kmd_msig(msig: Option<&algo_types::MultisigSig>) -> algo_kmd_api_types::common::MultisigSig {
    use algo_kmd_api_types::common::{MultisigSig as KmdMsig, MultisigSubsig as KmdSubsig};
    msig.map_or_else(KmdMsig::default, |m| KmdMsig {
        version: m.version,
        threshold: m.threshold,
        subsigs: m
            .subsigs
            .iter()
            .map(|s| KmdSubsig {
                public_key: s.public_key,
                signature: s.signature,
            })
            .collect(),
    })
}

/// go's `writeFile(path, data, 0600)` (commands.go).
pub(crate) fn write_file_0600(path: &Path, data: &[u8]) -> Result<(), String> {
    go_std::write_file(path, data, 0o600)
}

// ---- clerk inspect --------------------------------------------------------

/// go's `inspectCmd` (clerk.go) and `inspectTxn` (inspect.go).
pub fn run_inspect(args: InspectArgs) -> ExitCode {
    exit(
        args.files
            .iter()
            .try_for_each(|file| inspect_file(file, args.txid))
            .map(|()| ExitCode::SUCCESS),
    )
}

fn inspect_file(file: &OsStr, with_txid: bool) -> Result<(), String> {
    let data = go_std::read_file(file).map_err(|e| file_read_error(file, e))?;
    let name = path_text(file);
    for (idx, stxn) in signed_txns(file, &data).enumerate() {
        let (stxn, bytes) = stxn?;
        let non_idempotent = |what: &str| {
            Err(tx_decode_error(
                file,
                format!("non-idempotent transformation to inspectSignedTxn ({what})"),
            ))
        };
        if go_values::has_empty_subsigs(bytes) {
            return non_idempotent("DeepEqual");
        }
        let (reflected, json) = go_values::signed_txn_json(&stxn, Tags::Inspect);
        if reflected != canonical_encode_signed_transaction(&stxn) {
            return non_idempotent("protocol.Encode");
        }
        let json = encode_protocol_json(&json);
        let txid = if with_txid {
            format!(" - {}", compute_txn_id(&stxn.txn))
        } else {
            String::new()
        };
        println_raw!("{name}[{idx}]{txid}\n{}\n", raw_text::encode(&json));
    }
    Ok(())
}

// ---- clerk split ----------------------------------------------------------

/// go's `splitCmd` (clerk.go).
pub fn run_split(args: SplitArgs) -> ExitCode {
    exit(split(args))
}

fn split(args: SplitArgs) -> Result<ExitCode, String> {
    let stxns = decode_txns_from_file(&args.infile)?;
    let (base, ext) = split_ext(&args.outfile);
    for (idx, stxn) in stxns.iter().enumerate() {
        let name = format!("{base}-{idx}{ext}");
        go_std::write_file(&name, &canonical_encode_signed_transaction(stxn), 0o600)
            .map_err(|e| file_write_error(args.outfile.as_ref(), e))?;
        println_raw!("Wrote transaction {idx} to {name}");
    }
    Ok(ExitCode::SUCCESS)
}

/// `name` split at go's `filepath.Ext(name)`: the last dot of its last element.
fn split_ext(name: &str) -> (&str, &str) {
    let element = name
        .rfind(std::path::is_separator)
        .map_or(0, |separator| separator + 1);
    name.split_at(
        name[element..]
            .rfind('.')
            .map_or(name.len(), |dot| element + dot),
    )
}

// ---- clerk group ----------------------------------------------------------

/// go's `groupCmd` (clerk.go).
pub fn run_group(args: GroupArgs) -> ExitCode {
    exit(group(args))
}

fn group(args: GroupArgs) -> Result<ExitCode, String> {
    let data = go_std::read_file(&args.infile).map_err(|e| file_read_error(&args.infile, e))?;
    let mut stxns = Vec::new();
    for (idx, stxn) in signed_txns(&args.infile, &data).enumerate() {
        let (stxn, _) = stxn?;
        let refused = |why: &str| {
            Err(format!(
                "Transaction #{idx} with ID of {} is already {why}",
                compute_txn_id(&stxn.txn)
            ))
        };
        if stxn.txn.group != [0u8; 32] {
            return refused("part of a group.");
        }
        if group_input_already_signed(&stxn) {
            return refused("signed");
        }
        stxns.push(stxn);
    }
    let txns: Vec<algo_types::Transaction> = stxns.iter().map(|s| s.txn.clone()).collect();
    let id = compute_group_id(&txns);
    for stxn in &mut stxns {
        stxn.txn.group = id.0;
    }
    go_std::write_file(&args.outfile, &encode_signed_txns(&stxns), 0o600)
        .map_err(|e| file_write_error(&args.outfile, e))?;
    Ok(ExitCode::SUCCESS)
}

// ---- clerk rawsend --------------------------------------------------------

/// go's `rawsendCmd` (clerk.go).
pub fn run_rawsend(args: RawsendArgs, cli_d: Vec<PathBuf>) -> ExitCode {
    exit(rawsend(args, &cli_d))
}

fn rawsend(args: RawsendArgs, cli_d: &[PathBuf]) -> Result<ExitCode, String> {
    let rejects = match set_file(args.rejects.as_ref()) {
        Some(file) => file.to_os_string(),
        None => {
            let mut file = args.filename.clone();
            file.push(".rej");
            file
        }
    };
    let data = go_std::read_file(&args.filename).map_err(|e| file_read_error(&args.filename, e))?;
    let data_dir_path = data_dir::ensure_single_data_dir(cli_d).map_err(|e| e.to_string())?;
    let algod = build_algod_client_for_dir(&data_dir_path)?;

    let mut txns: Vec<(String, SignedTransaction)> = Vec::new();
    for stxn in signed_txns(&args.filename, &data) {
        let (stxn, _) = stxn?;
        let txid = compute_txn_id(&stxn.txn).to_string();
        if txns.iter().any(|(id, _)| *id == txid) {
            return Err(format!(
                "Duplicate transaction {txid} in {}",
                path_text(&args.filename)
            ));
        }
        txns.push((txid, stxn));
    }

    let rt = runtime()?;
    let mut errors: HashMap<&str, String> = HashMap::new();
    let mut pending: Vec<&str> = Vec::new();
    for group in signed_txns_to_groups(&txns) {
        let raw = encode_signed_txns(group.iter().map(|(_, stxn)| stxn));
        match crate::algod_txn::broadcast_with_params(&rt, &algod, &raw, args.skip_pq_address_check)
        {
            Ok(_) => {
                for (txid, _) in group {
                    report_info(&format!("Raw transaction ID {txid} issued"));
                    pending.push(txid);
                }
            }
            Err(msg) => {
                report_warn(&format!("Couldn't broadcast tx with algod: {msg}"));
                errors.extend(group.iter().map(|(txid, _)| (txid.as_str(), msg.clone())));
            }
        }
    }
    if args.no_wait {
        return Ok(ExitCode::SUCCESS);
    }

    let request_error = |e: String| format!("Error processing command: {e}");
    let mut last_round = crate::algod_txn::status_last_round(&rt, &algod).map_err(request_error)?;
    // go ranges over a map of them; a failed read or a pool error is warned
    // about and the transaction read again
    for txid in pending {
        loop {
            let txn = match crate::algod_txn::pending_transaction_information(&rt, &algod, txid) {
                Ok(t) => t,
                Err(e) => {
                    report_warn(&request_error(e.clone()));
                    errors.insert(txid, e);
                    continue;
                }
            };
            let confirmed = crate::algod_txn::confirmed_round(&txn);
            if confirmed > 0 {
                report_info(&format!(
                    "Transaction {txid} committed in round {confirmed}"
                ));
                break;
            }
            let pool_error = txn["pool-error"].as_str().unwrap_or("");
            if !pool_error.is_empty() {
                report_warn(&format!(
                    "Transaction {txid} kicked out of local node pool: {pool_error}"
                ));
                errors.insert(txid, pool_error.to_string());
                continue;
            }
            report_info(&format!(
                "Transaction {txid} still pending as of round {last_round}"
            ));
            last_round = crate::algod_txn::wait_for_round(&rt, &algod, last_round + 1)
                .map_err(request_error)?;
        }
    }
    if errors.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Encountered errors in sending {} transactions:",
        errors.len()
    );
    let mut rejected = Vec::new();
    for (txid, stxn) in &txns {
        if let Some(e) = errors.get(txid.as_str()) {
            println_raw!("  {txid}: {e}");
            rejected.push(stxn);
        }
    }
    go_std::write_new_file(rejects.as_ref(), &encode_signed_txns(rejected), 0o666)
        .map_err(|e| file_write_error(&rejects, e))?;
    println_raw!("Rejected transactions written to {}", path_text(&rejects));
    Ok(ExitCode::from(1))
}

/// go's `bookkeeping.SignedTxnsToGroups`: the runs of transactions with the
/// same group ID, one without a group on its own.
fn signed_txns_to_groups(
    txns: &[(String, SignedTransaction)],
) -> impl Iterator<Item = &[(String, SignedTransaction)]> {
    txns.chunk_by(|(_, a), (_, b)| a.txn.group == b.txn.group && a.txn.group != [0; 32])
}

// ---- shared client + wallet helpers ---------------------------------------

/// go's `ensureAlgodClient(dataDir)`: `Err` is go's `Cannot contact
/// Algorand node: <err>` (issue #2454).
pub(crate) fn build_algod_client_for_dir(
    dd: &Path,
) -> Result<algo_rest_client::AlgodClient, String> {
    let (base, token) =
        crate::goal_client::ensure_algod_endpoint(dd, crate::goal_client::ClientType::Algod)?;
    Ok(algo_rest_client::AlgodClient::new(&base, &token))
}

/// go's `ensureFullClient(dataDir)`: kmd started, then the algod client.
pub(crate) fn build_full_algod_client_for_dir(
    dd: &Path,
) -> Result<algo_rest_client::AlgodClient, String> {
    let (base, token) =
        crate::goal_client::ensure_algod_endpoint(dd, crate::goal_client::ClientType::Full)?;
    Ok(algo_rest_client::AlgodClient::new(&base, &token))
}

/// go's `ensureKmdClient(dataDir)`, which starts kmd when it is not running
/// (issue #2454).
fn build_kmd_client(data_dir_path: &Path) -> Result<KmdClient, String> {
    crate::goal_client::ensure_kmd_client(data_dir_path)
}

/// The kmd client of go's `ensureWalletHandleMaybePassword` when no
/// `ensureKmdClient` comes before it (`createSignedTransaction`):
/// `kmd client init error: <err>` (issue #2454).
pub(crate) fn build_wallet_handle_kmd_client(data_dir_path: &Path) -> Result<KmdClient, String> {
    crate::goal_client::wallet_handle_kmd_client(data_dir_path)
}

/// go's `getWalletHandleMaybePassword(dataDir, walletName, true)`: the handle
/// token, the wallet's name and its password.
pub(crate) fn resolve_wallet_and_init(
    rt: &tokio::runtime::Runtime,
    client: &KmdClient,
    accounts: &mut AccountsList,
    wallet_flag: Option<&str>,
) -> Result<(String, String, String), String> {
    wallet_handle(rt, client, accounts, wallet_flag, true)
}

fn wallet_handle(
    rt: &tokio::runtime::Runtime,
    client: &KmdClient,
    accounts: &mut AccountsList,
    wallet_flag: Option<&str>,
    get_password: bool,
) -> Result<(String, String, String), String> {
    let (wallet_id, wallet_name) =
        crate::cmd::account::wallet_id_and_name(rt, client, accounts, wallet_flag)?;
    let (handle, password) = crate::wallet_token::wallet_handle_and_password(
        rt,
        client,
        &accounts.data_dir,
        &wallet_id,
        &wallet_name,
        get_password,
    )?;
    Ok((handle, wallet_name, password))
}

pub(crate) fn kmd_msg(e: &KmdError) -> String {
    match e {
        KmdError::Api { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

/// go's `!Sig.Blank() || !Msig.Blank() || (!SKsig.Blank() &&
/// !SKsig.IsLogicSig())` of `groupCmd`: a program's authorization is kept.
fn group_input_already_signed(stxn: &SignedTransaction) -> bool {
    stxn.sig != [0u8; 64]
        || stxn.msig.as_ref().is_some_and(|m| !m.blank())
        || stxn
            .pqsig
            .as_ref()
            .is_some_and(|p| !p.blank() && p.scheme != algo_types::SIG_SCHEME_LOGIC_SIG)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `MaxTxnLife` of every go-algorand protocol so far.
    const MAX_TXN_LIFE: u64 = 1000;

    #[test]
    fn group_input_already_signed_matches_go_sig_msig_pqsig() {
        let mut s = SignedTransaction::default();
        assert!(!group_input_already_signed(&s));
        s.msig = Some(Default::default());
        assert!(!group_input_already_signed(&s), "blank msig is not a sig");
        // Go rejects a top-level PQsig as already signed.
        s.pqsig = Some(algo_types::pq::SaltedKeySig {
            scheme: *b"f1",
            ..Default::default()
        });
        assert!(group_input_already_signed(&s));
        // An `ls`-scheme proof carries a program, like a LogicSig: kept.
        s.pqsig = Some(algo_types::pq::SaltedKeySig {
            scheme: *b"ls",
            public_key: serde_bytes::ByteBuf::from(vec![2, 0x20, 1, 1, 0x22]),
            ..Default::default()
        });
        assert!(!group_input_already_signed(&s));
        // LogicSig is preserved by go, never "already signed".
        let l = SignedTransaction {
            lsig: Some(algo_types::LogicSig {
                logic: serde_bytes::ByteBuf::from(vec![2, 0x20, 1, 1, 0x22]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!group_input_already_signed(&l));
    }

    /// go v5.1 `tealsign`: the program and its arguments live in `stxn.Lsig` or,
    /// for an `ls`-scheme proof, in the SKsig; `--set-lsig-arg-idx` writes the
    /// signature back where they were found.
    #[test]
    fn tealsign_reads_and_writes_lsig_args_in_either_authorization() {
        let program = vec![2u8, 0x20, 1, 1, 0x22];
        let sig = [7u8; 64];

        // a plain LogicSig
        let mut plain = SignedTransaction {
            lsig: Some(algo_types::LogicSig {
                logic: serde_bytes::ByteBuf::from(program.clone()),
                args: Some(vec![Some(serde_bytes::ByteBuf::from(b"a".to_vec()))]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let l = tealsign_lsig(&plain).unwrap();
        assert_eq!(l.logic.as_ref(), program.as_slice());
        tealsign_set_arg(&mut plain, l, 2, &sig);
        let args = plain.lsig.as_ref().unwrap().args.clone().unwrap();
        assert_eq!(args.len(), 3);
        assert_eq!(args[0].as_ref().map(|b| b.as_ref()), Some(&b"a"[..]));
        assert!(args[1].is_none(), "padded with nil");
        assert_eq!(args[2].as_ref().map(|b| b.as_ref()), Some(&sig[..]));
        assert!(plain.pqsig.is_none());

        // an `ls`-scheme SKsig: the program is the public key, the arguments
        // are in the signature
        let encoded = algo_codec::encode_logic_sig_args(&[Some(b"x".to_vec())]);
        let mut ls = SignedTransaction {
            pqsig: Some(algo_types::pq::SaltedKeySig {
                scheme: *b"ls",
                public_key: serde_bytes::ByteBuf::from(program.clone()),
                signature: serde_bytes::ByteBuf::from(encoded),
                ..Default::default()
            }),
            ..Default::default()
        };
        let l = tealsign_lsig(&ls).unwrap();
        assert_eq!(l.logic.as_ref(), program.as_slice());
        assert_eq!(l.args.as_ref().unwrap().len(), 1);
        tealsign_set_arg(&mut ls, l, 1, &sig);
        assert!(ls.lsig.is_none(), "the LogicSig field stays empty");
        let decoded =
            algo_codec::decode_logic_sig_args(&ls.pqsig.as_ref().unwrap().signature).unwrap();
        assert_eq!(decoded, vec![Some(b"x".to_vec()), Some(sig.to_vec())]);
        // the program is unchanged
        assert_eq!(
            ls.pqsig.as_ref().unwrap().public_key.as_ref(),
            program.as_slice()
        );
    }

    // ---- parse_rekey -------------------------------------------------
    // Direct port of go's `TestParseRekey` (cmd/goal/rekey_test.go:28-45).

    #[test]
    fn parse_rekey_empty_is_zero_address() {
        assert_eq!(parse_rekey("").unwrap(), Address::default());
    }

    #[test]
    fn parse_rekey_valid_address_roundtrips() {
        let valid = "5ZHAMU2BLPLFEE2VFFBVWMKRIZKUBSPUUWT3YIOWSP7VWFRJIT4XF3VYNI";
        let expected = Address::from_algorand_string(valid).unwrap();
        assert_eq!(parse_rekey(valid).unwrap(), expected);
    }

    #[test]
    fn parse_rekey_invalid_address_errors() {
        // Go's parseRekey calls reportErrorln (process exit) on a bad
        // address; goal-rust surfaces it as an `Err` instead.
        assert!(parse_rekey("INVALID_ADDRESS").is_err());
    }

    // ---- compute_validity ---------------------------------------------
    // Direct port of go's `TestValidRounds` (libgoal/libgoal_test.go:32-...),
    // against `computeValidityRounds(firstValid, lastValid, validRounds,
    // lastRound, maxTxnLife=1000)`. `compute_validity` takes `Option<u64>`
    // for first/last valid where Go uses `basics.Round` (0 == unset), so
    // `0` inputs below are translated to `None`/`Some(0)` as noted.

    const TEST_LAST_ROUND: u64 = 1;

    #[test]
    fn compute_validity_all_unset_defaults_from_last_round() {
        let (fv, lv) = compute_validity(None, None, None, TEST_LAST_ROUND, MAX_TXN_LIFE).unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, fv + MAX_TXN_LIFE);
    }

    #[test]
    fn compute_validity_rounds_at_max_plus_one_ok() {
        let (fv, lv) = compute_validity(
            None,
            None,
            Some(MAX_TXN_LIFE + 1),
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, fv + MAX_TXN_LIFE);
    }

    #[test]
    fn compute_validity_rounds_over_max_plus_one_errors() {
        let err = compute_validity(
            None,
            None,
            Some(MAX_TXN_LIFE + 2),
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "cannot construct transaction: txn validity period 1001 is greater than protocol \
             max txn lifetime 1000"
        );
    }

    #[test]
    fn compute_validity_ambiguous_last_valid_and_valid_rounds_errors() {
        let err =
            compute_validity(None, Some(1), Some(2), TEST_LAST_ROUND, MAX_TXN_LIFE).unwrap_err();
        assert_eq!(
            err,
            "cannot construct transaction: ambiguous input: lastValid = 1, validRounds = 2"
        );
    }

    #[test]
    fn compute_validity_first_after_last_errors() {
        let err =
            compute_validity(Some(2), Some(1), None, TEST_LAST_ROUND, MAX_TXN_LIFE).unwrap_err();
        assert_eq!(
            err,
            "cannot construct transaction: txn would first be valid on round 2 which is after \
             last valid round 1"
        );
    }

    #[test]
    fn compute_validity_explicit_window_over_max_life_errors() {
        let err = compute_validity(
            Some(1),
            Some(MAX_TXN_LIFE + 2),
            None,
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "cannot construct transaction: txn validity period ( 1 to 1002 ) is greater than \
             protocol max txn lifetime 1000"
        );
    }

    #[test]
    fn compute_validity_explicit_window_at_max_life_ok() {
        let (fv, lv) = compute_validity(
            Some(1),
            Some(MAX_TXN_LIFE + 1),
            None,
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap();
        assert_eq!(fv, 1);
        assert_eq!(lv, MAX_TXN_LIFE + 1);
    }

    #[test]
    fn compute_validity_last_valid_only_defaults_first_from_last_round() {
        let (fv, lv) = compute_validity(
            None,
            Some(TEST_LAST_ROUND + 1),
            None,
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, TEST_LAST_ROUND + 1);
    }

    #[test]
    fn compute_validity_valid_rounds_one_gives_single_round_window() {
        let (fv, lv) =
            compute_validity(None, None, Some(1), TEST_LAST_ROUND, MAX_TXN_LIFE).unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, TEST_LAST_ROUND);
    }

    #[test]
    fn compute_validity_valid_rounds_at_max_life() {
        let (fv, lv) = compute_validity(
            None,
            None,
            Some(MAX_TXN_LIFE),
            TEST_LAST_ROUND,
            MAX_TXN_LIFE,
        )
        .unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, TEST_LAST_ROUND + MAX_TXN_LIFE - 1);
    }

    #[test]
    fn compute_validity_explicit_first_valid_rounds_one() {
        let (fv, lv) =
            compute_validity(Some(1), None, Some(1), TEST_LAST_ROUND, MAX_TXN_LIFE).unwrap();
        assert_eq!(fv, 1);
        assert_eq!(lv, 1);
    }

    // ---- resolve_max_txn_life ------------------------------------------
    // Issue #1295: `resolve_max_txn_life` must reflect a `consensus.json`
    // override for the active consensus version, mirroring go-algorand's
    // `libgoal.Client.ComputeValidityRounds` (libgoal.go:509-521), which
    // always looks `cparams.MaxTxnLife` up from the client-side consensus
    // table (`config.PreloadConfigurableConsensusProtocols(dataDir)`)
    // instead of a compile-time constant.

    #[test]
    fn resolve_max_txn_life_defaults_to_1000_with_no_override() {
        let dir = tempfile::tempdir().unwrap();
        let max_txn_life =
            resolve_max_txn_life(dir.path(), algo_types::consensus::CONSENSUS_V41).unwrap();
        assert_eq!(max_txn_life, 1000);
    }

    #[test]
    fn resolve_max_txn_life_reflects_consensus_json_override() {
        let dir = tempfile::tempdir().unwrap();

        // Before the override, the built-in table's MaxTxnLife for a brand
        // new custom version doesn't exist at all (unregistered protocol);
        // after installing a consensus.json override for it, the resolved
        // bound must come from the override, not the MAX_TXN_LIFE=1000
        // fallback constant.
        let custom_version = "goal-rust-test-shortened-life";
        let mut overrides: algo_types::consensus::ConsensusOverrides = HashMap::new();
        overrides.insert(
            custom_version.to_string(),
            algo_types::consensus::ConsensusParamsOverride {
                max_txn_life: 7,
                approved_upgrades: Some(HashMap::new()),
                ..Default::default()
            },
        );
        algo_types::consensus::save_configurable_consensus(dir.path(), &overrides).unwrap();

        let max_txn_life = resolve_max_txn_life(dir.path(), custom_version).unwrap();
        assert_eq!(
            max_txn_life, 7,
            "resolve_max_txn_life must reflect the consensus.json override, not a hardcoded 1000"
        );

        // The override must also change what compute_validity actually
        // computes -- not just what the resolver returns in isolation.
        let (fv, lv) = compute_validity(None, None, None, TEST_LAST_ROUND, max_txn_life).unwrap();
        assert_eq!(fv, TEST_LAST_ROUND);
        assert_eq!(lv, TEST_LAST_ROUND + 7);
    }

    #[test]
    fn resolve_max_txn_life_errors_on_unknown_consensus_version() {
        let dir = tempfile::tempdir().unwrap();
        let err = resolve_max_txn_life(dir.path(), "no-such-protocol-version").unwrap_err();
        assert_eq!(
            err,
            "cannot construct transaction: unknown consensus protocol no-such-protocol-version"
        );
    }

    // ---- determine_path_to_source_from_source_map ---------------------
    // Direct port of go's `TestDeterminePathToSourceFromSourceMap`
    // (cmd/goal/clerk_test.go:35-99).

    /// Synthetic base directory for the source-map path tests below — a
    /// fixed value instead of the process's actual cwd, so parallel test
    /// threads in this binary can't race on `std::env::set_current_dir`.
    fn fixture_cwd() -> PathBuf {
        Path::new("/fixture-root").to_path_buf()
    }

    #[test]
    fn source_map_path_public_wrapper_uses_real_cwd() {
        // Exercises the public `determine_path_to_source_from_source_map`
        // (real `env::current_dir()`) rather than the `_in` test seam —
        // no other test in this binary mutates the process cwd, so this
        // is safe to run alongside them. stdin source skips filesystem
        // path resolution entirely, so it's cwd-independent.
        let got =
            determine_path_to_source_from_source_map(STDIN_STDOUT, "program.teal.tok").unwrap();
        assert_eq!(got, "<stdin>");
    }

    #[test]
    fn source_map_path_same_directory() {
        let got = determine_path_to_source_from_source_map_in(
            "data/program.teal",
            "data/program.teal.tok",
            &fixture_cwd(),
        )
        .unwrap();
        assert_eq!(got, "program.teal");
    }

    #[test]
    fn source_map_path_output_one_level_up() {
        let got = determine_path_to_source_from_source_map_in(
            "data/program.teal",
            "data/output/program.teal.tok",
            &fixture_cwd(),
        )
        .unwrap();
        assert_eq!(got, Path::new("..").join("program.teal").to_string_lossy());
    }

    #[test]
    fn source_map_path_output_one_level_down() {
        let got = determine_path_to_source_from_source_map_in(
            "data/program.teal",
            "program.teal.tok",
            &fixture_cwd(),
        )
        .unwrap();
        assert_eq!(
            got,
            Path::new("data").join("program.teal").to_string_lossy()
        );
    }

    #[test]
    fn source_map_path_stdin_source_is_literal() {
        let got = determine_path_to_source_from_source_map_in(
            STDIN_STDOUT,
            "program.teal.tok",
            &fixture_cwd(),
        )
        .unwrap();
        assert_eq!(got, "<stdin>");
    }

    #[test]
    fn source_map_path_stdout_output_is_source_absolute_path() {
        let got = determine_path_to_source_from_source_map_in(
            "data/program.teal",
            STDIN_STDOUT,
            &fixture_cwd(),
        )
        .unwrap();
        let expected = abs_path_in("data/program.teal", &fixture_cwd()).unwrap();
        assert_eq!(got, expected.to_string_lossy());
    }

    /// Parity with go-algorand's `TestClerkSendNoteEncoding`
    /// (`test/e2e-go/cli/goal/clerk_test.go:31`): a plain `--note` value is
    /// stored verbatim as the transaction's note bytes -- go's test sends a
    /// text note and asserts `noteText == string(tx1.Txn.Txn.Note)` on the
    /// confirmed transaction; `parse_note` is the exact point where
    /// `goal-rust`'s `clerk send` turns `--note` into those bytes.
    #[test]
    fn parse_note_plain_text_encodes_as_utf8_bytes() {
        let note_text = "Sample Text-based Note";
        let note = parse_note(None, Some(note_text)).unwrap();
        assert_eq!(String::from_utf8(note).unwrap(), note_text);
    }

    /// Parity with go-algorand's `TestClerkSendNoteEncoding`: `--noteb64`
    /// must be decoded with `base64.StdEncoding` (not URL-safe, not
    /// raw/unpadded) -- go's test round-trips
    /// `"Noteb64-encoded text With Binary x1x0x3"` (control-byte and
    /// non-ASCII content included) through
    /// `base64.StdEncoding.EncodeToString` and asserts the decoded note on
    /// the confirmed transaction equals the original string byte-for-byte.
    #[test]
    fn parse_note_base64_decodes_with_standard_encoding() {
        let original = "Noteb64-encoded text With Binary \u{1}x1x0x3";
        let noteb64 = base64::engine::general_purpose::STANDARD.encode(original.as_bytes());
        let note = parse_note(Some(&noteb64), None).unwrap();
        assert_eq!(String::from_utf8(note).unwrap(), original);
    }

    /// `--noteb64` wins over `--note` when both are somehow set (clerk.go's
    /// documented precedence, mirrored by `parse_note`'s doc comment).
    #[test]
    fn parse_note_base64_wins_over_plain_text() {
        let noteb64 = base64::engine::general_purpose::STANDARD.encode(b"from base64");
        let note = parse_note(Some(&noteb64), Some("from plain text")).unwrap();
        assert_eq!(String::from_utf8(note).unwrap(), "from base64");
    }
}
