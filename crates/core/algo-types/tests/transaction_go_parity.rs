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

//! Small methods of go's `transactions.Transaction` and `basics.Status`.

use algo_types::{AccountStatus, Address, HeartbeatTxnFields, Transaction, TxnType};

/// go's `Transaction.MatchAddress` (`data/transactions/transaction.go`): the
/// sender always, then only the fields of the transaction's type; a zero
/// close-to or clawback address is none, a zero receiver is a receiver.
#[test]
fn match_address() {
    let addr = |b: u8| Address([b; 32]);
    let txn = |txn_type| Transaction {
        txn_type,
        sender: addr(1),
        receiver: addr(2),
        close_remainder_to: addr(3),
        asset_receiver: Some(addr(4)),
        asset_close_to: Some(addr(5)),
        asset_sender: Some(addr(6)),
        freeze_account: Some(addr(7)),
        heartbeat: Some(HeartbeatTxnFields {
            address: addr(8),
            ..Default::default()
        }),
        ..Default::default()
    };
    let matched =
        |t: &Transaction| -> Vec<u8> { (0..10).filter(|b| t.match_address(&addr(*b))).collect() };
    assert_eq!(matched(&txn(TxnType::Pay)), [1, 2, 3]);
    assert_eq!(matched(&txn(TxnType::Axfer)), [1, 4, 5, 6]);
    assert_eq!(matched(&txn(TxnType::Hb)), [1, 8]);
    assert_eq!(matched(&txn(TxnType::Afrz)), [1]);
    assert_eq!(matched(&txn(TxnType::Keyreg)), [1]);

    let bare = |txn_type| Transaction {
        txn_type,
        sender: addr(1),
        ..Default::default()
    };
    assert_eq!(matched(&bare(TxnType::Pay)), [0, 1]);
    assert_eq!(matched(&bare(TxnType::Axfer)), [0, 1]);
    assert_eq!(matched(&bare(TxnType::Hb)), [1]);
    let zeros = Transaction {
        asset_receiver: Some(addr(2)),
        asset_close_to: Some(addr(0)),
        asset_sender: Some(addr(0)),
        ..bare(TxnType::Axfer)
    };
    assert_eq!(matched(&zeros), [1, 2]);
}

/// go's `Status.String` (`data/basics/userBalance.go`).
#[test]
fn status_names() {
    for (v, name) in [(0, "Offline"), (1, "Online"), (2, "Not Participating")] {
        assert_eq!(AccountStatus::from(v).to_string(), name);
    }
}
