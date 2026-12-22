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

//! go's `Service.syncStartNS` (`catchup/service.go`): when the running sync
//! began. The catchup service writes it, the node's status reads it.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A shared sync timer. go's `catchup.Service` lives as long as the node,
/// across `Stop` and `Start`; ours is rebuilt, so the node keeps this handle
/// and gives it to every service it starts.
#[derive(Debug, Clone, Default)]
pub struct SyncTimer {
    /// Nanoseconds since the Unix epoch, 0 while no sync runs.
    start_ns: Arc<AtomicI64>,
}

impl SyncTimer {
    fn now_ns() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(1)
            .max(1)
    }

    /// Start the timer. One that already runs keeps its start (go: "resuming
    /// previous sync").
    pub fn start(&self) {
        let _ =
            self.start_ns
                .compare_exchange(0, Self::now_ns(), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Stop the timer: no sync runs.
    pub fn clear(&self) {
        self.start_ns.store(0, Ordering::SeqCst);
    }

    /// How long the running sync has taken, zero if none runs (go's
    /// `SynchronizingTime()`).
    pub fn synchronizing_time(&self) -> Duration {
        let start_ns = self.start_ns.load(Ordering::SeqCst);
        if start_ns == 0 {
            return Duration::ZERO;
        }
        Duration::from_nanos(Self::now_ns().saturating_sub(start_ns).max(0) as u64)
    }
}
