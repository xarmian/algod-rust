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

//! The way of every transaction the `goal app` and `goal asset` commands make:
//! go spells it out in each of them (`cmd/goal/application.go`, `asset.go`),
//! the same steps in the same order.

use std::path::PathBuf;

use algo_kmd_client::KmdClient;
use algo_rest_client::{AlgodClient, SuggestedParams};
use algo_types::consensus::ConsensusParams;
use algo_types::{Address, Round, SignedTransaction, Transaction};
use base64::Engine as _;

use crate::accounts_list::AccountsList;
use crate::cmd::clerk::{
    self, blank_multisig_of, build_full_algod_client_for_dir, client_consensus_params,
    compute_validity, encode_signed_txns, error_signing_tx, parse_lease, parse_note, parse_rekey,
    parse_signer, report_info, set, set_file, sign_with_wallet,
};
use crate::go_std;
use crate::groups::TxnArgs;
use crate::{algod_txn, data_dir};

/// go's `client := ensureFullClient(ensureSingleDataDir())`.
pub(crate) struct Client {
    pub data_dir: PathBuf,
    pub rt: tokio::runtime::Runtime,
    pub algod: AlgodClient,
}

/// go's `errorRequestFail`.
pub(crate) fn request_fail(e: impl std::fmt::Display) -> String {
    format!("Error processing command: {e}")
}

/// The commands' `Cannot construct transaction: %s`.
pub(crate) fn cannot_construct(e: impl std::fmt::Display) -> String {
    format!("Cannot construct transaction: {e}")
}

/// go's `errorBroadcastingTX`.
fn error_broadcasting_tx(e: impl std::fmt::Display) -> String {
    format!("Couldn't broadcast tx with algod: {e}")
}

/// An address go parses only when it is given.
pub(crate) fn optional_address(text: &str) -> Result<Option<Address>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    go_std::unmarshal_address(text).map(|a| Some(a).filter(|a| !a.is_zero()))
}

/// A `[]byte` of an answer go-codec decoded.
pub(crate) fn json_bytes(v: &serde_json::Value) -> Vec<u8> {
    v.as_str()
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .unwrap_or_default()
}

/// go's "Issued transaction from account ...".
pub(crate) fn report_issued(txn: &Transaction, txid: &str) {
    report_info(&format!(
        "Issued transaction from account {}, txid {txid} (fee {})",
        txn.sender.to_algorand_string(),
        txn.fee
    ));
}

impl Client {
    pub fn full() -> Result<Self, String> {
        let data_dir = data_dir::ensure_single_data_dir(&crate::cli_state::datadirs())
            .map_err(|e| e.to_string())?;
        let algod = build_full_algod_client_for_dir(&data_dir)?;
        let rt = clerk::runtime()?;
        Ok(Self {
            data_dir,
            rt,
            algod,
        })
    }

    pub fn accounts(&self) -> Result<AccountsList, String> {
        AccountsList::load(&self.data_dir).map_err(|e| e.to_string())
    }

    /// A GET of go's REST client.
    pub fn get_json(
        &self,
        path: &str,
        query: &[(&str, &str)],
        ty: &'static crate::go_codec_json::Ty,
    ) -> Result<serde_json::Value, String> {
        crate::algod_rest::get_json(&self.rt, &self.endpoint(), path, query, ty)
    }

    pub fn endpoint(&self) -> crate::algod_rest::Endpoint {
        (
            self.algod.base_url().to_string(),
            self.algod.token().to_string(),
        )
    }

    /// The suggested params (goal's client asks for them each time) and the
    /// consensus params of the version they name.
    pub fn suggested(&self) -> Result<(SuggestedParams, ConsensusParams), String> {
        let params = algod_txn::suggested_params(&self.rt, &self.algod)?;
        let consensus = client_consensus_params(&self.data_dir, &params.consensus_version)
            .map_err(|_| "unknown consensus version")?;
        Ok((params, consensus))
    }

    /// The header of `txn`: `--rekey-to`, the note, the lease, the validity
    /// (`ComputeValidityRounds`), then `FillUnsignedTxTemplate` and an explicit
    /// `--fee`.
    pub fn fill(
        &self,
        mut txn: Transaction,
        sender: &str,
        args: &TxnArgs,
    ) -> Result<Transaction, String> {
        txn.rekey_to =
            Some(parse_rekey(args.rekey_to.as_deref().unwrap_or(""))?).filter(|a| !a.is_zero());
        txn.note = parse_note(args.note_b64.as_deref(), args.note.as_deref())?.into();
        txn.lease = parse_lease(args.lease.as_deref())?;

        let (first, last) = algod_txn::suggested_params(&self.rt, &self.algod)
            .and_then(|params| {
                let consensus = client_consensus_params(&self.data_dir, &params.consensus_version)?;
                compute_validity(
                    args.first_valid,
                    args.last_valid,
                    args.valid_rounds,
                    params.last_round,
                    consensus.max_txn_life,
                )
            })
            .map_err(|e| format!("Cannot determine last valid round: {e}"))?;

        txn.sender = go_std::unmarshal_address(sender).map_err(cannot_construct)?;
        let (params, consensus) = self.suggested().map_err(cannot_construct)?;
        (txn.first_valid, txn.last_valid) = (Round(first), Round(last));
        if consensus.support_genesis_hash {
            txn.genesis_hash = params.genesis_hash.0;
        }
        txn.fee = args.fee.unwrap_or_else(|| {
            algo_txn_pipeline::estimate_fee(&txn, params.fee, consensus.min_txn_fee)
        });
        Ok(txn)
    }

    /// go's `ensureWalletHandleMaybePassword`: the kmd client, the wallet's
    /// handle and its password.
    fn wallet(&self, wallet: Option<&str>) -> Result<(KmdClient, String, String), String> {
        let kmd = clerk::build_wallet_handle_kmd_client(&self.data_dir)?;
        let mut accounts = self.accounts()?;
        let (handle, _, password) =
            clerk::resolve_wallet_and_init(&self.rt, &kmd, &mut accounts, wallet)?;
        Ok((kmd, handle, password))
    }

    /// go's `createSignedTransaction`: signed with the wallet or, unsigned,
    /// with the blank multisig of a multisig sender (the signer is not looked
    /// at then). An error of kmd's comes back in the inner result.
    pub fn sign(
        &self,
        txn: Transaction,
        signer: Option<Address>,
        with_wallet: bool,
        wallet: Option<&str>,
    ) -> Result<Result<SignedTransaction, String>, String> {
        if with_wallet {
            let (kmd, handle, password) = self.wallet(wallet)?;
            let signer = signer.map_or([0; 32], |a| a.0);
            return Ok(sign_with_wallet(
                &self.rt, &kmd, &handle, &password, signer, &txn,
            ));
        }
        let msig = blank_multisig_of(&self.rt, &self.data_dir, wallet, &txn.sender);
        Ok(Ok(SignedTransaction {
            txn,
            msig,
            ..SignedTransaction::default()
        }))
    }

    /// Writes `txn` to `--out` (`writeTxnToFile`) or signs, broadcasts and,
    /// unless told not to, waits for it: the committed transaction then.
    /// `attempting` is the line go prints before "Issued transaction".
    pub fn submit(
        &self,
        txn: Transaction,
        args: &TxnArgs,
        wallet: Option<&str>,
        attempting: Option<&str>,
    ) -> Result<Option<serde_json::Value>, String> {
        let signer = set(args.signer.as_deref());
        if let Some(out) = set_file(args.out.as_ref()) {
            let signer = signer.map(|s| parse_signer(s, &txn.sender)).transpose()?;
            let stxn = self.sign(txn, signer, args.sign, wallet)??;
            go_std::write_file(out, &encode_signed_txns([&stxn]), 0o600)?;
            return Ok(None);
        }

        let (kmd, handle, password) = self.wallet(wallet)?;
        let signer = signer
            .map(go_std::unmarshal_address)
            .transpose()
            .map_err(error_signing_tx)?
            .map_or([0; 32], |a| a.0);
        let stxn = sign_with_wallet(&self.rt, &kmd, &handle, &password, signer, &txn)
            .map_err(error_signing_tx)?;
        let txid = self.broadcast([&stxn])?;
        if let Some(line) = attempting {
            report_info(line);
        }
        report_issued(&txn, &txid);
        if args.no_wait {
            return Ok(None);
        }
        algod_txn::wait_for_commit(&self.rt, &self.algod, &txid, txn.last_valid.0).map(Some)
    }

    pub fn broadcast<'a>(
        &self,
        stxns: impl IntoIterator<Item = &'a SignedTransaction>,
    ) -> Result<String, String> {
        algod_txn::broadcast(&self.rt, &self.algod, &encode_signed_txns(stxns))
            .map_err(error_broadcasting_tx)
    }
}
