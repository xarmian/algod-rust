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
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/protocol"
)

// pastLine is a group simulated on the state after a round.
type pastLine struct {
	Round basics.Round `json:"round"`
	groupLine
}

// keeperSource keeps what it is told to and logs what it has.
const keeperSource = `
txn ApplicationID; bz ok
txn NumAppArgs; bz ok
txna ApplicationArgs 0; byte "gput"; ==; bnz gput
txna ApplicationArgs 0; byte "gint"; ==; bnz gint
txna ApplicationArgs 0; byte "gdel"; ==; bnz gdel
txna ApplicationArgs 0; byte "lput"; ==; bnz lput
txna ApplicationArgs 0; byte "ldel"; ==; bnz ldel
txna ApplicationArgs 0; byte "bput"; ==; bnz bput
txna ApplicationArgs 0; byte "bdel"; ==; bnz bdel
BOXES
ok: int 1; return
gput: txna ApplicationArgs 1; txna ApplicationArgs 2; app_global_put; int 1; return
gint: txna ApplicationArgs 1; txna ApplicationArgs 2; btoi; app_global_put; int 1; return
gdel: txna ApplicationArgs 1; app_global_del; int 1; return
lput: int 0; txna ApplicationArgs 1; txna ApplicationArgs 2; app_local_put; int 1; return
ldel: int 0; txna ApplicationArgs 1; app_local_del; int 1; return
bput: txna ApplicationArgs 1; txna ApplicationArgs 2; box_put; int 1; return
bdel: txna ApplicationArgs 1; box_del; return
show: itob; swap; concat; log; retsub
`

// past prints what programs find that read everything, on the state after each
// round of a ledger whose blocks make, change, remove and make again accounts,
// assets, applications, local states and boxes.
func (w *world) past() {
	accounts := []basics.Address{a, b, c, d, poor, online, stranger}
	call := func(from basics.Address, id basics.AppIndex, on transactions.OnCompletion, args ...string) txntest.Txn {
		tx := *(&txntest.Txn{Type: "appl", Sender: from, ApplicationID: id, OnCompletion: on}).Args(args...)
		if len(args) > 1 && args[0][0] == 'b' {
			tx.Boxes = []transactions.BoxRef{{Name: []byte(args[1])}}
		}
		return tx
	}
	xfer := func(from basics.Address, id basics.AssetIndex, amount uint64, to, closeTo basics.Address) txntest.Txn {
		return txntest.Txn{Type: "axfer", Sender: from, XferAsset: id, AssetAmount: amount, AssetReceiver: to, AssetCloseTo: closeTo}
	}
	noop, optIn := transactions.NoOpOC, transactions.OptInOC
	var showBoxes string
	for _, name := range []string{"one", "two", "three"} {
		showBoxes += fmt.Sprintf("byte %q; box_get; callsub show\n", name)
	}
	source := strings.Replace(keeperSource, "BOXES\n", showBoxes, 1)
	keeper, coin := basics.AppIndex(w.next), basics.AssetIndex(w.next+1)
	w.block(
		txntest.Txn{Type: "appl", ApprovalProgram: source,
			GlobalStateSchema: basics.StateSchema{NumUint: 2, NumByteSlice: 2}, LocalStateSchema: basics.StateSchema{NumByteSlice: 2}},
		txntest.Txn{Type: "acfg", AssetParams: basics.AssetParams{Total: 50, Decimals: 2, Manager: a, Reserve: b, UnitName: "coin"}},
		txntest.Txn{Type: "pay", Receiver: keeper.Address(), Amount: 5_000_000},
	)
	w.block(
		call(b, keeper, optIn, "lput", "k", "v"), call(c, keeper, optIn),
		call(a, keeper, noop, "gput", "k", "v"), call(a, keeper, noop, "gint", "n", "\x03"),
		call(a, keeper, noop, "bput", "one", "first"), call(b, keeper, noop, "bput", "two", "second"),
		xfer(b, coin, 0, b, none), xfer(a, coin, 20, b, none),
	)
	w.block(
		call(a, keeper, noop, "gput", "k", "w"), call(a, keeper, noop, "gdel", "n"), call(a, keeper, noop, "gput", "k2", "x"),
		call(b, keeper, noop, "lput", "k", "w"), call(c, keeper, noop, "lput", "k2", "y"), call(a, keeper, noop, "bput", "one", "FIRST"),
		txntest.Txn{Type: "acfg", ConfigAsset: coin, AssetParams: basics.AssetParams{Manager: b}},
		txntest.Txn{Type: "afrz", Sender: c, FreezeAsset: w.x, FreezeAccount: b, AssetFrozen: true},
		txntest.Txn{Type: "afrz", Sender: c, FreezeAsset: w.x, FreezeAccount: c},
	)
	update := call(a, keeper, transactions.UpdateApplicationOC)
	update.ApprovalProgram, update.ClearStateProgram = source+"int 7", "int 0"
	w.block(
		update, call(b, keeper, noop, "ldel", "k"), call(c, keeper, transactions.CloseOutOC),
		call(a, keeper, noop, "bdel", "two"), call(a, keeper, noop, "bput", "three", ""),
		xfer(b, coin, 0, a, a), xfer(d, w.x, 0, a, a), xfer(c, w.y, 4, a, none),
		txntest.Txn{Type: "pay", Sender: d, RekeyTo: b},
	)
	w.block(
		txntest.Txn{Type: "acfg", Sender: b, ConfigAsset: coin},
		call(a, keeper, noop, "bdel", "one"), call(c, keeper, optIn, "lput", "k", "again"), call(b, w.app, transactions.ClearStateOC),
		txntest.Txn{Type: "pay", Sender: poor, CloseRemainderTo: b}, txntest.Txn{Type: "pay", Receiver: stranger, Amount: 300_000},
		txntest.Txn{Type: "keyreg", Sender: online},
	)
	w.block(
		call(b, w.app2, transactions.DeleteApplicationOC), call(a, keeper, noop, "bput", "one", "back"),
		txntest.Txn{Type: "acfg", Sender: b, AssetParams: basics.AssetParams{Total: 9}},
		txntest.Txn{Type: "pay", Receiver: poor, Amount: 1_000_000}, call(a, w.app, noop, "gdel", "k"),
	)
	again := basics.AssetIndex(w.next - 3)
	w.block(call(a, keeper, transactions.DeleteApplicationOC), xfer(c, again, 0, c, none))
	w.block()
	print(w.line)

	// Each logs a value and whether there is one.
	show := "b end; show: itob; swap; itob; concat; log; retsub; bytes: bnz some; pop; byte \"none\"; some: log; retsub; end: int 1"
	reads := func(lines ...string) txntest.Txn {
		return txntest.Txn{Type: "appl", ApprovalProgram: strings.Join(append(lines, show), "; "), ExtraProgramPages: 3}
	}
	var holdings, assets, apps, globals, locals, balances []txntest.Txn
	for _, id := range []basics.AssetIndex{w.x, w.y, w.z, coin, again} {
		var of, params []string
		for _, at := range accounts {
			for _, field := range []string{"AssetBalance", "AssetFrozen"} {
				of = append(of, fmt.Sprintf("addr %s; int %d; asset_holding_get %s; callsub show", at, id, field))
			}
		}
		for _, field := range []string{"AssetTotal", "AssetDecimals", "AssetDefaultFrozen"} {
			params = append(params, fmt.Sprintf("int %d; asset_params_get %s; callsub show", id, field))
		}
		for _, field := range []string{"AssetUnitName", "AssetName", "AssetURL", "AssetMetadataHash", "AssetManager", "AssetReserve", "AssetFreeze", "AssetClawback", "AssetCreator"} {
			params = append(params, fmt.Sprintf("int %d; asset_params_get %s; callsub bytes", id, field))
		}
		holdings, assets = append(holdings, reads(of...)), append(assets, reads(params...))
	}
	for _, id := range []basics.AppIndex{w.app, w.app2, keeper} {
		var params, of []string
		for _, field := range []string{"AppGlobalNumUint", "AppGlobalNumByteSlice", "AppLocalNumUint", "AppLocalNumByteSlice", "AppExtraProgramPages"} {
			params = append(params, fmt.Sprintf("int %d; app_params_get %s; callsub show", id, field))
		}
		for _, field := range []string{"AppCreator", "AppAddress"} {
			params = append(params, fmt.Sprintf("int %d; app_params_get %s; callsub bytes", id, field))
		}
		for _, field := range []string{"AppApprovalProgram", "AppClearStateProgram"} {
			params = append(params, fmt.Sprintf("int %d; app_params_get %s; bnz h%s; pop; byte \"none\"; h%s: sha256; log", id, field, field, field))
		}
		for _, key := range []string{"k", "k2"} {
			of = append(of, fmt.Sprintf("int %d; byte %q; app_global_get_ex; callsub bytes", id, key))
		}
		of = append(of, fmt.Sprintf("int %d; byte \"n\"; app_global_get_ex; callsub show", id))
		apps, globals = append(apps, reads(params...)), append(globals, reads(of...))
		of = nil
		for _, at := range accounts {
			of = append(of, fmt.Sprintf("addr %s; int %d; app_opted_in; itob; log", at, id))
			for _, key := range []string{"k", "k2"} {
				of = append(of, fmt.Sprintf("addr %s; int %d; app_opted_in; bz no%s%.4s; addr %s; int %d; byte %q; app_local_get_ex; callsub bytes; no%s%.4s:", at, id, key, at, at, id, key, key, at))
			}
		}
		locals = append(locals, reads(of...))
	}
	for _, at := range append(accounts, keeper.Address(), w.app.Address()) {
		of := []string{fmt.Sprintf("addr %s; acct_params_get AcctAuthAddr; callsub bytes", at)}
		for _, field := range []string{"AcctBalance", "AcctMinBalance", "AcctTotalNumUint", "AcctTotalNumByteSlice", "AcctTotalExtraAppPages", "AcctTotalAppsCreated",
			"AcctTotalAppsOptedIn", "AcctTotalAssetsCreated", "AcctTotalAssets", "AcctTotalBoxes", "AcctTotalBoxBytes", "AcctIncentiveEligible", "AcctLastProposed", "AcctLastHeartbeat"} {
			of = append(of, fmt.Sprintf("addr %s; acct_params_get %s; callsub show", at, field))
		}
		balances = append(balances, reads(of...))
	}
	header := reads("global Round; itob; log; global LatestTimestamp; itob; log; online_stake; itob; log; global Round; int 2; -; block BlkTimestamp; itob; log; global CurrentApplicationID; itob; log")
	writes := []txntest.Txn{
		{Type: "acfg", AssetParams: basics.AssetParams{Total: 1}}, {Type: "appl", ApprovalProgram: "int 1"},
		{Type: "pay", Receiver: b, Amount: 5}, {Type: "pay", Sender: b, Receiver: poor, Amount: 100_000}, {Type: "pay", Sender: c, Receiver: a, Amount: 1},
	}
	for round := basics.Round(1); round <= w.l.Latest(); round++ {
		header.FirstValid = round
		for _, s := range []struct {
			name string
			txns []txntest.Txn
		}{
			{"holdings", holdings}, {"assets", assets}, {"apps", apps}, {"locals", locals}, {"accounts", balances},
			{"globals of app", globals[:1]}, {"globals of app2", globals[1:2]}, {"globals of keeper", globals[2:]},
			{"boxes", []txntest.Txn{call(b, keeper, noop, "show")}},
			{"header", []txntest.Txn{header}},
			{"writes", writes},
			{"put", []txntest.Txn{call(b, keeper, noop, "gput", "k", "w"), call(b, keeper, noop, "bput", "one", "FIRST"), call(c, keeper, noop, "lput", "k", "v")}},
			{"spend coin", []txntest.Txn{xfer(b, coin, 20, a, none)}},
			{"spend coin more", []txntest.Txn{xfer(b, coin, 21, a, none)}},
			{"poor pays", []txntest.Txn{{Type: "pay", Sender: poor, Receiver: b, Amount: 40_000}}},
			{"destroy", []txntest.Txn{{Type: "acfg", Sender: b, ConfigAsset: coin}}},
			{"destroy as in a block", []txntest.Txn{{Type: "acfg", Sender: b, ConfigAsset: coin, Note: []byte{0}}}},
		} {
			w.simulateAt(round, s.name, s.txns)
		}
	}
}

func (w *world) simulateAt(round basics.Round, name string, txns []txntest.Txn) {
	txns, calls := slices.Clone(txns), false
	for i := range txns {
		calls = calls || txns[i].Type == "appl"
		if txns[i].Note == nil {
			txns[i].Note = fmt.Appendf(nil, "past %d", i)
		}
	}
	if calls {
		// These leave room for the resources of the others.
		for len(txns) < 16 {
			txns = append(txns, txntest.Txn{Type: "appl", ApprovalProgram: "int 1"})
		}
	}
	var group []transactions.SignedTxn
	for i := range txns {
		group = append(group, w.header(&txns[i], i))
	}
	for i, tx := range together(group) {
		group[i] = tx.SignedTxn
	}
	line := pastLine{Round: round, groupLine: groupLine{Group: name, Unnamed: calls}}
	for i := range group {
		line.Txns += hex.EncodeToString(protocol.Encode(&group[i]))
	}
	res, err := simulation.MakeSimulator(w.l, true).Simulate(simulation.Request{
		Round:                 round,
		TxnGroups:             [][]transactions.SignedTxn{group},
		AllowEmptySignatures:  true,
		AllowUnnamedResources: calls,
	})
	must(err)
	if res.LastRound != round {
		must(fmt.Errorf("simulated at %d, not at %d", res.LastRound, round))
	}
	g := res.TxnGroups[0]
	line.Failure, line.FailedAt = g.FailureMessage, g.FailedAt
	if calls {
		line.Added = append(line.Added, added(g.UnnamedResourcesAccessed))
	}
	for i := range g.Txns {
		applied := transactions.SignedTxnWithAD{ApplyData: g.Txns[i].Txn.ApplyData}
		line.ApplyData = append(line.ApplyData, hex.EncodeToString(protocol.Encode(&applied)))
		if calls {
			line.Added = append(line.Added, added(g.Txns[i].UnnamedResourcesAccessed))
		}
	}
	print(line)
}
