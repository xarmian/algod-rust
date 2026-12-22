// Copyright (c) 2026 Algod DAO
//
// Based on go-algorand. Copyright (C) 2019-2026 Algorand Foundation Ltd.
//
// This file is part of algod-rust.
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

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/db"
)

// damagedLine is what the evaluator makes of a transaction that needs a row of
// the tracker database after that row was overwritten.
type damagedLine struct {
	Table string `json:"table"`
	// The account of the row and, in resources, the id.
	Addr string `json:"addr"`
	ID   uint64 `json:"id,omitempty"`
	Row  string `json:"row"`
	Txn  string `json:"txn"`
	Err  string `json:"err,omitempty"`
}

// damaged prints the blocks of a ledger on disk, then what go answers when it
// reads the ledger back with one row overwritten.
func damaged() {
	dir, err := os.MkdirTemp("", "damaged")
	must(err)
	defer os.RemoveAll(dir)
	onDisk = filepath.Join(dir, "ledger")
	w := newWorld(protocol.ConsensusCurrentVersion, false)
	// Long enough for the setup to be written to the tables.
	for range 12 {
		w.block()
	}
	w.l.WaitForCommit(w.l.Latest())
	w.l.Close()
	print(w.line)

	tracker, err := db.MakeErasableAccessor(onDisk + ".tracker.sqlite")
	must(err)
	defer tracker.Close()
	pay := txntest.Txn{Type: "pay", Receiver: b, Amount: 1}
	payTo := txntest.Txn{Type: "pay", Sender: b, Receiver: a, Amount: 1}
	xfer := func(from, to basics.Address) txntest.Txn {
		return txntest.Txn{Type: "axfer", Sender: from, XferAsset: w.x, AssetAmount: 1, AssetReceiver: to}
	}
	call := func(from basics.Address, args ...string) txntest.Txn {
		txn := &txntest.Txn{Type: "appl", Sender: from, ApplicationID: w.app}
		return *txn.Args(args...)
	}
	cases := []struct {
		at  basics.Address
		id  uint64
		txn txntest.Txn
	}{
		{a, 0, pay}, {a, 0, payTo},
		{a, uint64(w.x), xfer(a, b)}, {b, uint64(w.x), xfer(a, b)}, {b, uint64(w.x), xfer(b, a)},
		{a, uint64(w.x), xfer(b, c)}, {a, uint64(w.x), pay},
		{a, uint64(w.app), call(a)}, {b, uint64(w.app), call(b, "lput", "k", "v")}, {b, uint64(w.app), call(a)},
	}
	for _, c := range cases {
		table, where, args := "accountbase", "address = ?", []any{c.at[:]}
		if c.id != 0 {
			table, where = "resources", "aidx = ? AND addrid = (SELECT rowid FROM accountbase WHERE address = ?)"
			args = []any{c.id, c.at[:]}
		}
		var was []byte
		must(tracker.Handle.QueryRow("SELECT data FROM "+table+" WHERE "+where, args...).Scan(&was))
		wrongType := append([]byte{0x81, 0xa1, 'y'}, 0xa1, 'x')
		unknown := append([]byte{was[0] + 1}, append(bytes.Clone(was[1:]), 0xa2, 'z', 'z', 1)...)
		for _, row := range [][]byte{was, {}, {0x80}, {0xc0}, {0xff}, was[:len(was)-1], append(bytes.Clone(was), 0), wrongType, unknown} {
			write := func(row []byte) {
				_, err := tracker.Handle.Exec("UPDATE "+table+" SET data = ? WHERE "+where, append([]any{row}, args...)...)
				must(err)
			}
			write(row)
			line := damagedLine{Table: table, Addr: hex.EncodeToString(c.at[:]), ID: c.id, Row: hex.EncodeToString(row)}
			txn := c.txn
			stxn := w.header(&txn, 0)
			line.Txn = hex.EncodeToString(protocol.Encode(&stxn))
			if err := w.reopened(stxn); err != nil {
				line.Err = err.Error()
			}
			print(line)
			write(was)
		}
	}
}

// reopened opens the ledger on disk and evaluates the block after its last,
// with stxn in it.
func (w *world) reopened(stxn transactions.SignedTxn) error {
	l, err := ledger.OpenLedger(w.log, onDisk, false, ledgercore.InitState{Block: w.genesis, Accounts: w.accts, GenesisHash: crypto.Hash([]byte(genesisID))}, w.cfg)
	if err != nil {
		return err
	}
	w.l = &data.Ledger{Ledger: l}
	defer l.Close()
	prev, err := l.BlockHdr(l.Latest())
	must(err)
	next := bookkeeping.MakeBlock(prev).BlockHeader
	next.TimeStamp = prev.TimeStamp + 5
	ev, err := w.l.StartEvaluator(next, 0, 0, nil)
	if err != nil {
		return err
	}
	if err := ev.TransactionGroup(stxn.WithAD()); err != nil {
		return err
	}
	_, err = ev.GenerateBlock(nil)
	return err
}
