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
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/eval"
	"github.com/algorand/go-algorand/protocol"
)

// deltaLine is a block, and what go says that it and each of its groups
// changes. The next one is evaluated on top of it only if it is added.
type deltaLine struct {
	Name  string `json:"name,omitempty"`
	Block string `json:"block"`
	Added bool   `json:"added,omitempty"`
	// Whether the order of the application resources differs from time to time.
	AnyOrder bool   `json:"any_order,omitempty"`
	Delta    string `json:"delta"`
	// The StateDeltaSubset of each group, in order.
	Groups []string `json:"groups"`
}

// withDeltas makes the oracle print blocks with their deltas, in place of the
// simulation of each group and of the accounts after each block.
var withDeltas bool

// several are the groups that the next block of many groups has.
var several [][]transactions.SignedTxnWithAD

// printDeltas evaluates the block several times: the order of the application
// resources that a map had is another one each time.
func (w *world) printDeltas(name string, blk bookkeeping.Block, added bool) {
	line := deltaLine{Name: name, Block: hex.EncodeToString(protocol.Encode(&blk)), Added: added, Groups: []string{}}
	groups, err := blk.DecodePaysetGroups()
	must(err)
	var first string
	for range 16 {
		tracer := eval.MakeTxnGroupDeltaTracer(4)
		delta, err := eval.Eval(context.Background(), w.l.Ledger, blk, false, verify.GetMockedCache(true), nil, tracer)
		must(err)
		line.Delta, line.Groups = hex.EncodeToString(protocol.EncodeReflect(&delta)), line.Groups[:0]
		for _, group := range groups {
			of, err := tracer.GetDeltaForID(crypto.Digest(group[0].ID()))
			must(err)
			line.Groups = append(line.Groups, hex.EncodeToString(protocol.EncodeReflect(&of)))
		}
		all := line.Delta + strings.Join(line.Groups, "")
		if first == "" {
			first = all
		}
		line.AnyOrder = line.AnyOrder || all != first
	}
	print(line)
}

// deltasOf prints the block of the group, if go accepts it, and now and then
// one of several groups.
func (w *world) deltasOf(name string, group []transactions.SignedTxn) (failure string) {
	group = slices.DeleteFunc(group, func(tx transactions.SignedTxn) bool {
		// These only look at what the others did.
		return strings.HasPrefix(string(tx.Txn.Note), "probe")
	})
	txns := together(group)
	if failure = w.deltasOfBlock(name, txns); failure == "" {
		if several = append(several, txns); len(several) == 6 {
			w.deltasOfBlock("several", several...)
			several = nil
		}
	}
	return
}

// together makes one group of transactions.
func together(txns []transactions.SignedTxn) (group []transactions.SignedTxnWithAD) {
	var hashes transactions.TxGroup
	for _, tx := range txns {
		tx.Txn.Group = crypto.Digest{}
		hashes.TxGroupHashes = append(hashes.TxGroupHashes, crypto.Digest(tx.ID()))
		group = append(group, tx.WithAD())
	}
	if len(group) > 1 {
		for i := range group {
			group[i].Txn.Group = crypto.HashObj(hashes)
		}
	}
	return
}

// deltasOfBlock prints the block of those groups that go accepts.
func (w *world) deltasOfBlock(name string, groups ...[]transactions.SignedTxnWithAD) (failure string) {
	hdr, err := w.l.BlockHdr(w.l.Latest())
	must(err)
	next := bookkeeping.MakeBlock(hdr).BlockHeader
	next.TimeStamp = hdr.TimeStamp + 5
	ev, err := w.l.StartEvaluator(next, 0, 0, nil)
	must(err)
	for _, group := range groups {
		if err := ev.TransactionGroup(group...); err != nil {
			failure = err.Error()
		}
	}
	ub, err := ev.GenerateBlock([]basics.Address{online})
	must(err)
	if blk := ub.FinishBlock(committee.Seed(online), online, true); len(blk.Payset) > 0 {
		w.printDeltas(name, blk, false)
	}
	return
}

// blocksOfDeltas prints blocks whose later transactions undo, repeat or find
// deleted what the earlier ones did, each as one group and as groups of one.
func (w *world) blocksOfDeltas() {
	xfer := func(from basics.Address, id uint64, amount uint64, to, closeTo basics.Address) txntest.Txn {
		return txntest.Txn{Type: "axfer", Sender: from, XferAsset: basics.AssetIndex(id), AssetAmount: amount, AssetReceiver: to, AssetCloseTo: closeTo}
	}
	call := func(from basics.Address, id uint64, on transactions.OnCompletion, args ...string) txntest.Txn {
		return *(&txntest.Txn{Type: "appl", Sender: from, ApplicationID: basics.AppIndex(id), OnCompletion: on}).Args(args...)
	}
	x, app := uint64(w.x), uint64(w.app)
	fund := txntest.Txn{Type: "pay", Receiver: poor, Amount: 5_000_000}
	schema := basics.StateSchema{NumUint: 2, NumByteSlice: 1}
	// clears has a clear state program that writes, and may fail then.
	clears := func(end string) txntest.Txn {
		return txntest.Txn{Type: "appl", ApprovalProgram: "int 1", LocalStateSchema: schema, GlobalStateSchema: schema,
			ClearStateProgram: `byte "g"; int 7; app_global_put; int 0; byte "l"; int 7; app_local_put; ` + end}
	}
	keeper := txntest.Txn{Type: "appl", ApprovalProgram: strings.Replace(appSource, "BOX\n", "", 1), GlobalStateSchema: basics.StateSchema{NumByteSlice: 2}, LocalStateSchema: basics.StateSchema{NumByteSlice: 2}}
	resize := func(from basics.Address, ints uint64, pages uint32) txntest.Txn {
		tx := call(from, w.next, transactions.UpdateApplicationOC)
		tx.GlobalStateSchema, tx.ExtraProgramPages = basics.StateSchema{NumUint: ints, NumByteSlice: 1}, pages
		return tx
	}
	sharing := txntest.Txn{Type: "appl", ApprovalProgram: "txn ApplicationID; bz end; int 1; app_params_set AppForeignBoxReads; int 1; app_params_set AppFamilyBoxAccess; end: int 1"}
	// The application gets a program for its box "one" of 100 zeros.
	boxing := call(a, app, transactions.UpdateApplicationOC)
	boxing.ApprovalProgram = `txna ApplicationArgs 0; byte "put"; ==; bnz put; txna ApplicationArgs 0; byte "make"; ==; bnz make; txna ApplicationArgs 0; box_del; pop; int 1; return
make: byte "one"; int 5; box_create; return
put: byte "one"; int 0; txna ApplicationArgs 1; box_replace; int 1`
	boxing.ClearStateProgram = "int 1"
	box := func(args ...string) txntest.Txn {
		tx := call(b, app, transactions.NoOpOC, args...)
		tx.Boxes = []transactions.BoxRef{{Name: []byte("one")}, {Name: []byte("two")}}
		return tx
	}
	leased := fund
	leased.Lease = [32]byte{7}
	for _, s := range []struct {
		name  string
		since int // the first version of the AVM that has it
		txns  []txntest.Txn
	}{
		{"asset-created-destroyed", 0, []txntest.Txn{{Type: "acfg", AssetParams: basics.AssetParams{Total: 3, Manager: a}}, {Type: "acfg", ConfigAsset: basics.AssetIndex(w.next)}}},
		{"asset-destroyed-by-manager", 0, []txntest.Txn{{Type: "acfg", AssetParams: basics.AssetParams{Total: 3, Manager: b}},
			{Type: "acfg", Sender: b, ConfigAsset: basics.AssetIndex(w.next), AssetParams: basics.AssetParams{Manager: c}}, {Type: "acfg", Sender: c, ConfigAsset: basics.AssetIndex(w.next)}}},
		{"asset-left-and-back", 0, []txntest.Txn{xfer(b, x, 0, a, a), xfer(b, x, 0, b, none), xfer(a, x, 1, b, none)}},
		{"asset-left", 0, []txntest.Txn{xfer(d, x, 0, d, none), xfer(b, x, 0, a, a), xfer(d, x, 0, a, a)}},
		{"creator-gone-and-back", 0, []txntest.Txn{fund, {Type: "acfg", Sender: poor, AssetParams: basics.AssetParams{Total: 3, Manager: poor}},
			{Type: "acfg", Sender: poor, ConfigAsset: basics.AssetIndex(w.next + 1)}, {Type: "pay", Sender: poor, CloseRemainderTo: b}, fund}},
		{"leases", 0, []txntest.Txn{leased, {Type: "pay", Sender: b, Receiver: a, Lease: [32]byte{7}}, {Type: "pay", RekeyTo: b}}},
		{"no-key-to-delete", 2, []txntest.Txn{call(b, app, transactions.NoOpOC, "gdel", "missing")}},
		{"same-value", 2, []txntest.Txn{call(b, app, transactions.NoOpOC, "gput", "k", "v"), call(b, app, transactions.NoOpOC, "lput", "k", "v")}},
		{"reads-only", 2, []txntest.Txn{call(b, app, transactions.NoOpOC)}},
		{"creator-in-and-out", 2, []txntest.Txn{call(a, app, transactions.OptInOC, "lput", "k", "v"), call(b, app, transactions.NoOpOC, "gput", "k", "w"),
			call(a, app, transactions.CloseOutOC), call(b, app, transactions.NoOpOC, "gput", "k", "z")}},
		{"keys-in-turn", 2, []txntest.Txn{call(b, app, transactions.NoOpOC, "gput", "k", "w"), call(b, app, transactions.NoOpOC, "gput", "k2", "w"), call(b, app, transactions.NoOpOC, "gput", "k", "w"),
			call(b, app, transactions.NoOpOC, "gdel", "k2"), call(b, app, transactions.NoOpOC, "gdel", "k"), call(c, app, transactions.NoOpOC, "gdel", "k"), call(a, app, transactions.UpdateApplicationOC)}},
		{"keys-of-new-state", 2, []txntest.Txn{call(d, app, transactions.OptInOC, "lput", "k", "v"), call(d, app, transactions.NoOpOC, "lput", "k", "w"), call(d, app, transactions.CloseOutOC),
			call(d, app, transactions.OptInOC), call(d, app, transactions.NoOpOC, "gone")}},
		{"keys-of-new-app", 2, []txntest.Txn{keeper, call(b, w.next, transactions.NoOpOC, "gput", "k", "w"), call(b, w.next, transactions.NoOpOC, "gput", "k2", "w"), call(b, w.next, transactions.OptInOC, "lput", "k", "w")}},
		{"app-gone-then-cleared", 2, []txntest.Txn{call(b, app, transactions.NoOpOC, "lput", "k", "w"), call(a, app, transactions.DeleteApplicationOC), call(b, app, transactions.ClearStateOC)}},
		{"app-created-deleted", 2, []txntest.Txn{clears("int 1"), call(a, w.next, transactions.DeleteApplicationOC)}},
		{"app-resized-by-another", 13, []txntest.Txn{clears("int 1"), resize(b, 5, 1)}},
		{"app-resized-in-turn", 13, []txntest.Txn{clears("int 1"), resize(b, 5, 1), resize(c, 4, 0), resize(a, 3, 2)}},
		{"app-shares-boxes", 13, []txntest.Txn{sharing, call(b, w.next, transactions.NoOpOC)}},
		{"box-changed", 8, []txntest.Txn{boxing, box("put", "x"), box("put", "y")}},
		{"box-same-value", 8, []txntest.Txn{boxing, box("put", "\x00")}},
		{"box-changed-and-back", 8, []txntest.Txn{boxing, box("put", "x"), box("put", "\x00")}},
		{"box-deleted", 8, []txntest.Txn{boxing, box("one")}},
		{"box-changed-deleted", 8, []txntest.Txn{boxing, box("put", "x"), box("one")}},
		{"box-deleted-made", 8, []txntest.Txn{boxing, box("one"), box("make"), box("put", "x")}},
		{"box-made-deleted", 8, []txntest.Txn{boxing, box("one"), box("make"), box("one")}},
		{"box-missing-deleted", 8, []txntest.Txn{boxing, box("two")}},
		{"clear-writes", 2, []txntest.Txn{clears("int 1"), call(b, w.next, transactions.OptInOC), call(b, w.next, transactions.ClearStateOC)}},
		{"clear-writes-then-rejects", 2, []txntest.Txn{clears("int 0"), call(b, w.next, transactions.OptInOC), call(b, w.next, transactions.ClearStateOC)}},
		{"clear-writes-then-errs", 2, []txntest.Txn{clears("err"), call(b, w.next, transactions.OptInOC), call(b, w.next, transactions.ClearStateOC)}},
		{"clear-pays-then-rejects", 6, []txntest.Txn{clears("itxn_begin; int pay; itxn_field TypeEnum; txn Sender; itxn_field Receiver; int 5; itxn_field Amount; itxn_submit; int 0"),
			{Type: "pay", Receiver: basics.AppIndex(w.next).Address(), Amount: 1_000_000}, call(b, w.next, transactions.OptInOC), call(b, w.next, transactions.ClearStateOC)}},
	} {
		if s.since > int(w.params.LogicSigVersion) {
			continue
		}
		var group []transactions.SignedTxn
		var alone [][]transactions.SignedTxnWithAD
		for i := range s.txns {
			if s.txns[i].OnCompletion == transactions.UpdateApplicationOC && s.txns[i].ApprovalProgram == nil {
				s.txns[i].ApprovalProgram, s.txns[i].ClearStateProgram = "int 1", "int 1"
			}
			tx := w.header(&s.txns[i], i)
			group = append(group, tx)
			alone = append(alone, together([]transactions.SignedTxn{tx}))
		}
		for _, failure := range []string{w.deltasOfBlock(s.name, together(group)), w.deltasOfBlock(s.name+"-alone", alone...)} {
			if failure != "" {
				must(fmt.Errorf("%s: %s", s.name, failure))
			}
		}
	}
}
