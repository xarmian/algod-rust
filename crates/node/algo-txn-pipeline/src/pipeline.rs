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

//! The build → sign → submit → confirm pipeline for goal-rust subcommands.

use std::time::Duration;

use algo_codec::{canonical_encode_signed_transaction, canonical_encode_transaction};
use algo_kmd_client::KmdClient;
use algo_rest_client::{AlgodClient, BlockSource, PendingTxnInfo, SuggestedParams, TxId};
use algo_types::{SignedTransaction, Transaction};

use crate::error::{PipelineError, Result};

/// How long to wait between confirmation polls.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Effective fee for a transaction when the caller didn't pin one, mirroring
/// go-algorand's `MakeUnsigned*Tx` fee logic: `fee_per_byte *
/// EstimateEncodedSize()`, floored at `min_fee` (`libgoal/transactions.go:356`).
/// The estimate encodes the txn wrapped in a single-sig `SignedTransaction`
/// with a nonzero signature, matching `Transaction.EstimateEncodedSize`
/// (`data/transactions/transaction.go:505`).
pub fn estimate_fee(txn: &Transaction, fee_per_byte: u64, min_fee: u64) -> u64 {
    let mut sig = [0u8; 64];
    sig[0] = 1; // nonzero so the 64-byte sig is encoded (go's crypto.Signature{1}).
    let stx = SignedTransaction {
        txn: txn.clone(),
        sig,
        ..SignedTransaction::default()
    };
    let size = canonical_encode_signed_transaction(&stx).len() as u64;
    fee_per_byte.saturating_mul(size).max(min_fee)
}

/// Composes the algod REST client and (optionally) the kmd wallet client into
/// the single path goal-rust subcommands use to construct, sign, broadcast, and
/// confirm a transaction. Phase C (`clerk`) reuses this verbatim, adding pay /
/// axfer / acfg / afrz / appl builders alongside [`KeyregBuilder`].
pub struct TxnPipeline {
    algod: AlgodClient,
    kmd: Option<KmdClient>,
}

impl TxnPipeline {
    /// Create a pipeline. `kmd` may be `None` for read-only / write-to-file
    /// flows that never sign through a wallet.
    pub fn new(algod: AlgodClient, kmd: Option<KmdClient>) -> Self {
        TxnPipeline { algod, kmd }
    }

    /// Borrow the underlying algod client (for queries the pipeline doesn't wrap).
    pub fn algod(&self) -> &AlgodClient {
        &self.algod
    }

    /// Borrow the kmd client, if one was configured (for wallet-handle
    /// resolution that lives outside the pipeline).
    pub fn kmd(&self) -> Option<&KmdClient> {
        self.kmd.as_ref()
    }

    /// Fetch the network's suggested transaction parameters.
    pub async fn suggested_params(&self) -> Result<SuggestedParams> {
        Ok(self.algod.suggested_transaction_params().await?)
    }

    /// Current last-committed round (used to compute validity windows).
    pub async fn current_round(&self) -> Result<u64> {
        Ok(self.algod.get_status().await?.last_round)
    }

    /// Sign an unsigned transaction via kmd, returning the msgpack-encoded
    /// `SignedTransaction` bytes. The signer key is inferred from the
    /// transaction sender (go's `signerAddress == ""` path).
    pub async fn sign_with_kmd(
        &self,
        wallet_handle: &str,
        wallet_password: &str,
        txn: &Transaction,
    ) -> Result<Vec<u8>> {
        let kmd = self.kmd.as_ref().ok_or(PipelineError::NoKmdClient)?;
        let encoded = canonical_encode_transaction(txn);
        // `[0u8; 32]` tells kmd to infer the signer from the txn sender.
        let resp = kmd
            .sign_transaction(wallet_handle, wallet_password, encoded, [0u8; 32])
            .await?;
        Ok(resp.signed_transaction)
    }

    /// Broadcast a raw (msgpack-encoded) signed transaction, returning its txid.
    pub async fn submit(&self, raw_signed: &[u8]) -> Result<TxId> {
        Ok(self.algod.send_raw_transaction(raw_signed).await?)
    }

    /// Poll until the transaction is committed, rejected, or expired. Mirrors
    /// go-algorand's `waitForCommit` (`cmd/goal/clerk.go:198`): a commit returns
    /// the pending info, a pool error surfaces as [`PipelineError::PoolRejected`],
    /// and reaching the transaction's `last_valid_round` without a commit
    /// surfaces as [`PipelineError::NotConfirmed`] (go's
    /// `errorTransactionExpired`). `last_valid_round == 0` waits indefinitely.
    pub async fn wait_for_confirmation(
        &self,
        txid: &TxId,
        last_valid_round: u64,
    ) -> Result<PendingTxnInfo> {
        loop {
            let info = self.algod.get_pending_transaction(txid).await?;
            if info.is_committed() {
                return Ok(info);
            }
            if info.is_rejected() {
                return Err(PipelineError::PoolRejected {
                    txid: txid.to_string(),
                    pool_error: info.pool_error,
                });
            }
            let current = self.current_round().await?;
            if last_valid_round > 0 && current >= last_valid_round {
                return Err(PipelineError::NotConfirmed {
                    txid: txid.to_string(),
                    last_valid: last_valid_round,
                });
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::Address;
    use std::str::FromStr;

    /// Mirrors go's `TestTransaction_EstimateEncodedSize`
    /// (`data/transactions/transaction_test.go:42`): a byte-for-byte pin of
    /// `Transaction.EstimateEncodedSize()` for a specific payment
    /// transaction, wrapped in a single-sig `SignedTxn` with a nonzero
    /// placeholder signature (go: `crypto.Signature{1}`). algod-rust's
    /// `estimate_fee` is the client-side port of that same estimate (used
    /// by `goal-rust clerk send`'s suggested-fee computation); passing
    /// `fee_per_byte = 1, min_fee = 0` recovers the raw encoded byte count
    /// go's test asserts directly (`require.Equal(t, 200, ...)`).
    #[test]
    fn estimate_fee_pins_go_reference_encoded_size() {
        let addr = Address::from_str("NDQCJNNY5WWWFLP4GFZ7MEF2QJSMZYK6OWIV2AQ7OMAVLEFCGGRHFPKJJA")
            .expect("valid checksum address");

        // 10-byte note (content doesn't affect the msgpack `bin` header's
        // byte length, only its declared length does — matches go's random
        // 10-byte buffer with a fixed byte count).
        let note = serde_bytes::ByteBuf::from(vec![0u8; 10]);

        let max_txn_life = 1_000u64; // v42 (current consensus) MaxTxnLife.
        let txn = Transaction {
            txn_type: "pay".into(),
            sender: addr,
            fee: 100,
            first_valid: algo_types::Round(1000),
            last_valid: algo_types::Round(1000 + max_txn_life),
            note,
            receiver: addr,
            amount: 100,
            ..Default::default()
        };

        assert_eq!(estimate_fee(&txn, 1, 0), 200);
    }

    /// An algod that answers every pending-transaction lookup with `pending`
    /// and every status call with round 10.
    fn stub_algod(pending: &'static str) -> TxnPipeline {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut request = [0u8; 4096];
                let n = stream.read(&mut request).unwrap_or(0);
                let body = if String::from_utf8_lossy(&request[..n]).contains("/pending/") {
                    pending
                } else {
                    r#"{"last-round":10}"#
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        TxnPipeline::new(AlgodClient::new(&url, ""), None)
    }

    async fn wait(pending: &'static str, last_valid: u64) -> Result<PendingTxnInfo> {
        let txid = TxId("ABC".to_string());
        stub_algod(pending)
            .wait_for_confirmation(&txid, last_valid)
            .await
    }

    #[tokio::test]
    async fn waiting_ends_on_commit_rejection_or_the_last_valid_round() {
        let info = wait(r#"{"confirmed-round":9,"pool-error":""}"#, 20)
            .await
            .expect("committed");
        assert!(info.is_committed());

        let err = wait(r#"{"pool-error":"overspend"}"#, 20).await.unwrap_err();
        assert!(
            matches!(&err, PipelineError::PoolRejected { pool_error, .. } if pool_error == "overspend"),
            "{err}"
        );

        let err = wait(r#"{"pool-error":""}"#, 10).await.unwrap_err();
        assert!(
            matches!(&err, PipelineError::NotConfirmed { last_valid: 10, .. }),
            "{err}"
        );
    }
}
