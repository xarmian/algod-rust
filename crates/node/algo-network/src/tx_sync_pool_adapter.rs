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

//! Production `algo_pool::TransactionPool` adapters for [`TxSyncer`]
//! (issue #774).
//!
//! [`TxSyncer`]'s engine (`sync_round`, the start/stop lifecycle) was
//! wired up in the PR-1 skeleton but never given real implementations of
//! its three collaborator traits — this module supplies two of them:
//!
//! - [`PoolPendingTxAggregate`]: `PendingTxAggregate` backed by
//!   `TransactionPool::pending_tx_ids`.
//! - [`PoolSolicitedTxHandler`]: `SolicitedTxHandler` that submits groups
//!   pulled from a peer into the pool via [`PoolIngest`].
//!
//! The third collaborator, [`PeerSource`], is transport-specific (it needs
//! to sample a live peer and hand back something that can make a network
//! call) and lives with the binary's other transport adapters rather than
//! here — see `bin/algod-rust`'s tx-sync client module.
//!
//! [`TxSyncer`]: crate::tx_syncer::TxSyncer
//! [`PeerSource`]: crate::tx_syncer::PeerSource

use std::sync::Arc;

use async_trait::async_trait;
use tracing::{debug, warn};

use algo_pool::TransactionPool;
use algo_types::{Digest, SignedTransaction};

use crate::local_tx_broadcast::{PoolIngest, PoolIngestError};
use crate::tx_sync_service::PendingTxGroupsSource;
use crate::tx_syncer::{PendingTxAggregate, SolicitedTxHandler, TxSyncError};

/// [`PendingTxAggregate`] backed by a real `TransactionPool`.
pub struct PoolPendingTxAggregate {
    pool: Arc<TransactionPool>,
}

impl PoolPendingTxAggregate {
    /// Wrap `pool` as a [`PendingTxAggregate`].
    #[must_use]
    pub fn new(pool: Arc<TransactionPool>) -> Self {
        Self { pool }
    }
}

impl PendingTxAggregate for PoolPendingTxAggregate {
    fn pending_tx_ids(&self) -> Vec<Digest> {
        self.pool.pending_tx_ids()
    }
}

impl PendingTxGroupsSource for PoolPendingTxAggregate {
    fn pending_tx_groups(&self) -> Vec<Vec<SignedTransaction>> {
        self.pool.pending_tx_groups()
    }
}

/// [`SolicitedTxHandler`] that submits pulled transaction groups into the
/// pool.
///
/// As go's `processDecoded`, it leaves it to the pool to refuse a group that is
/// pending or committed.
pub struct PoolSolicitedTxHandler {
    ingest: Arc<dyn PoolIngest>,
}

impl PoolSolicitedTxHandler {
    /// Build a new handler.
    #[must_use]
    pub fn new(ingest: Arc<dyn PoolIngest>) -> Self {
        Self { ingest }
    }
}

#[async_trait]
impl SolicitedTxHandler for PoolSolicitedTxHandler {
    async fn handle(&self, txgroup: Vec<SignedTransaction>) -> Result<(), TxSyncError> {
        if txgroup.is_empty() {
            return Ok(());
        }

        match self.ingest.ingest(txgroup).await {
            Ok(()) => Ok(()),
            // Issue #1683: the pool is paused for a live catchpoint catchup.
            // That says nothing about the group or the peer that sent it:
            // drop it quietly rather than warn and score the peer.
            Err(PoolIngestError::CatchingUp(e)) => {
                debug!(error = %e, "PoolSolicitedTxHandler: node is catching up; pulled TX group dropped");
                Ok(())
            }
            // go `solicitedTxHandler.Handle` errors only on a Disconnect
            // verdict (stateless invalidity); a `Remember` failure is
            // `Ignore`: `logging.Base().Debugf("could not remember tx: %v",
            // err)` (data/txHandler.go) and the sync round carries on with
            // the next group (issues #1919, #1920).
            Err(PoolIngestError::Rejected(e)) => {
                debug!(error = %e, "PoolSolicitedTxHandler: pool rejected pulled TX group");
                Ok(())
            }
            Err(PoolIngestError::Invalid(e) | PoolIngestError::Internal(e)) => {
                warn!(error = %e, "PoolSolicitedTxHandler: pulled TX group is invalid");
                Err(TxSyncError::Handler(e))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn make_txn(fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.fee = fee;
        stx
    }

    struct FakeIngest {
        calls: Mutex<Vec<Vec<SignedTransaction>>>,
        result: Result<(), String>,
    }

    #[async_trait]
    impl PoolIngest for FakeIngest {
        async fn ingest(
            &self,
            group: Vec<SignedTransaction>,
        ) -> Result<(), crate::local_tx_broadcast::PoolIngestError> {
            self.calls.lock().unwrap().push(group);
            self.result
                .clone()
                .map_err(crate::local_tx_broadcast::PoolIngestError::Rejected)
        }
    }

    /// Issue #1683: a pool paused for a live catchup drops a pulled group
    /// quietly: no handler error, so no peer scoring.
    #[tokio::test]
    async fn catching_up_drops_quietly() {
        struct CatchingUp;
        #[async_trait]
        impl PoolIngest for CatchingUp {
            async fn ingest(&self, _group: Vec<SignedTransaction>) -> Result<(), PoolIngestError> {
                Err(PoolIngestError::CatchingUp("node is catching up".into()))
            }
        }
        let handler = PoolSolicitedTxHandler::new(Arc::new(CatchingUp));
        let tx = make_txn(9);
        handler
            .handle(vec![tx])
            .await
            .expect("a catching-up drop is not a handler error");
    }

    #[tokio::test]
    async fn new_group_is_ingested() {
        let ingest = Arc::new(FakeIngest {
            calls: Mutex::new(Vec::new()),
            result: Ok(()),
        });
        let handler = PoolSolicitedTxHandler::new(ingest.clone());

        let tx = make_txn(7);
        handler.handle(vec![tx]).await.expect("ingest ok");

        assert_eq!(ingest.calls.lock().unwrap().len(), 1);
    }

    /// A group that comes again is offered to the pool again (issue #2955): it may
    /// have left the pool without being committed. go's `processDecoded` asks
    /// the pool too, and has no cache.
    #[tokio::test]
    async fn a_group_that_comes_again_is_offered_to_the_pool_again() {
        let ingest = Arc::new(FakeIngest {
            calls: Mutex::new(Vec::new()),
            result: Ok(()),
        });
        let handler = PoolSolicitedTxHandler::new(ingest.clone());
        for _ in 0..2 {
            handler.handle(vec![make_txn(9)]).await.expect("ingest ok");
        }
        assert_eq!(ingest.calls.lock().unwrap().len(), 2);
    }

    /// go (`data/txHandler.go` `solicitedTxHandler.Handle`): only a
    /// `network.Disconnect` verdict (stateless invalidity: malformed group,
    /// bad group id, oversize) is an error; a `Remember` failure (duplicate,
    /// expired, authorizer / balance / teal state, full pool) is `Ignore` -
    /// logged at debug, counted, and the sync round carries on (issue #1920).
    #[tokio::test]
    async fn ordinary_pool_rejection_is_ignored() {
        let ingest = Arc::new(FakeIngest {
            calls: Mutex::new(Vec::new()),
            result: Err("transaction already in the pool".to_string()),
        });
        let handler = PoolSolicitedTxHandler::new(ingest.clone());

        let tx = make_txn(11);
        handler
            .handle(vec![tx])
            .await
            .expect("an ordinary Remember failure must not fail the sync round");
    }

    #[tokio::test]
    async fn stateless_invalid_group_still_fails_the_round() {
        struct Invalid;
        #[async_trait]
        impl PoolIngest for Invalid {
            async fn ingest(&self, _group: Vec<SignedTransaction>) -> Result<(), PoolIngestError> {
                Err(PoolIngestError::Invalid("group id mismatch".into()))
            }
        }
        let handler = PoolSolicitedTxHandler::new(Arc::new(Invalid));
        let tx = make_txn(12);
        let err = handler.handle(vec![tx]).await.unwrap_err();
        assert!(matches!(err, TxSyncError::Handler(_)));
    }

    #[tokio::test]
    async fn empty_group_is_a_noop() {
        let ingest = Arc::new(FakeIngest {
            calls: Mutex::new(Vec::new()),
            result: Ok(()),
        });
        let handler = PoolSolicitedTxHandler::new(ingest);
        handler.handle(vec![]).await.expect("empty group ok");
    }
}
