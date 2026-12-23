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
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/protocol"
)

// call is one of a group: that of an application of the ledger.
type call struct {
	// version and body are the program of the application.
	version int
	body    string
	// again is the call whose application this one calls, if it has no body.
	again int
	// idle applications are not called by the group.
	idle bool
	// algos the application has besides the usual.
	algos uint64
	// access is the access list of the call.
	access []transactions.ResourceRef
}

type scenario struct {
	name  string
	calls []call
	// state asks for the initial states and the trace too.
	state bool
}

// simulateLine is a groupLine with what a simulation says besides.
type simulateLine struct {
	groupLine
	State bool `json:"state,omitempty"`
	// Initial are the initial states, a line each.
	Initial []string `json:"initial,omitempty"`
	// Trace is what every opcode did, a line each.
	Trace []string `json:"trace,omitempty"`
	// Max are the limits of the resources added, for the group and each
	// transaction: accounts, assets, apps, boxes, all, cross products.
	Max [][6]int `json:"max,omitempty"`
}

// source is the program of an application that has the state "k" and "n", if
// it is called for that, and runs the body otherwise.
func (c call) source() string {
	boxes := ""
	if c.version >= 8 {
		boxes = `byte "k"; byte "boxed"; box_put; `
	}
	return fmt.Sprintf(`#pragma version %d; txn ApplicationID; bz create; txn OnCompletion; int OptIn; ==; bnz optin; txn NumAppArgs; bnz boxes
%s; int 1; return
create: byte "k"; byte "v"; app_global_put; byte "n"; int 7; app_global_put; int 1; return
optin: txn Sender; byte "k"; byte "w"; app_local_put; txn Sender; byte "n"; int 8; app_local_put; int 1; return
boxes: %sint 1; return`, c.version, strings.TrimSuffix(strings.TrimSpace(c.body), ";"), boxes)
}

func (w *world) scenarios() (all []scenario) {
	unnamed := func(name string, calls ...call) { all = append(all, scenario{name: name, calls: calls}) }
	state := func(name string, calls ...call) { all = append(all, scenario{name: name, calls: calls, state: true}) }
	run := func(version int, body ...string) call { return call{version: version, body: strings.Join(body, "; ")} }

	account := fmt.Sprintf("addr %s; balance; pop", d)
	asset := fmt.Sprintf("int %d; asset_params_get AssetTotal; pop; pop", w.z)
	app := fmt.Sprintf("int %d; app_params_get AppCreator; pop; pop", w.app2)
	appAccount := fmt.Sprintf("addr %s; balance; pop", w.app2.Address())
	three := account + "; " + asset + "; " + app
	holding := fmt.Sprintf("addr %s; int %d; asset_holding_get AssetBalance; pop; pop", b, w.x)
	local := fmt.Sprintf(`addr %s; int %d; byte "k"; app_local_get_ex; pop; pop`, b, w.app)
	// inner calls the application of call i of the scenario.
	inner := func(i int) string {
		return fmt.Sprintf("itxn_begin; int appl; itxn_field TypeEnum; int APP%d; itxn_field ApplicationID; int 0; itxn_field Fee; itxn_submit", i)
	}

	for _, v := range []int{5, 6, 7, 8, 9, 11} {
		name := func(what string) string { return fmt.Sprintf("v%d %s", v, what) }
		unnamed(name("account, asset and app"), run(v, three))
		unnamed(name("app, then its account"), run(v, app, appAccount))
		unnamed(name("account, then its app"), run(v, appAccount, app))
		unnamed(name("account, its app, account again"), run(v, account, appAccount, app, appAccount))
		unnamed(name("holding"), run(v, holding))
		unnamed(name("local state"), run(v, local))
		unnamed(name("account, then failure"), run(v, three, "err"), run(v, appAccount))
		unnamed(name("9 accounts"), run(v, manyAccounts(9)...))
		unnamed(name("9 assets"), run(v, manyAssets(9)...))
		unnamed(name("9 apps"), run(v, manyApps(9)...))
		unnamed(name("8 accounts, one that of an app, and the app"), run(v, append(manyAccounts(7), appAccount, app)...))
		unnamed(name("8 accounts and an app"), run(v, append(manyAccounts(8), app)...))
		unnamed(name("4 of each"), run(v, append(append(manyAccounts(4), manyAssets(4)...), app)...))
		if v >= 8 {
			boxes := run(v, `byte "k"; box_len; pop; pop; byte "new"; int 3000; box_create; pop; byte "none"; box_len; pop; pop`, account)
			boxes.algos = 2
			unnamed(name("boxes"), boxes)
			unnamed(name("box, then failure"), run(v, `byte "k"; box_len; pop; pop; err`))
		}
		for _, u := range []int{6, 8, 9, 11} {
			both := func(what string) string { return fmt.Sprintf("v%d and v%d %s", v, u, what) }
			unnamed(both("use the same"), run(v, three), run(u, three))
			unnamed(both("use an app and its account"), run(v, app), run(u, appAccount))
			unnamed(both("use an account and its app"), run(v, appAccount), run(u, app))
			unnamed(both("use others"), run(v, account, asset), run(u, app, holding, local))
			callee := run(u, three)
			callee.idle = true
			if v >= 6 {
				unnamed(both("in an inner call"), run(v, inner(1)), callee)
				unnamed(both("before an inner call"), run(v, three, inner(1)), callee)
				unnamed(both("after an inner call"), run(v, inner(1), three), callee)
			}
		}
		unnamed(name("group that fills up"), run(11, manyAccounts(110)...), run(v, manyAccounts(7)...), run(8, manyAssets(7)...), run(v, manyApps(7)...))
		unnamed(name("group that is full"), run(11, manyAccounts(127)...), run(v, account), run(8, asset))
		unnamed(name("three times the same"), run(v, three), run(11, three), run(8, three))
	}
	for _, access := range [][]transactions.ResourceRef{
		{{Address: d}},
		{{Box: transactions.BoxRef{Name: []byte("k")}}, {}},
		{{Asset: w.z}, {App: w.app2}, {Box: transactions.BoxRef{Index: 2, Name: []byte("k")}}},
	} {
		listed := run(11, three, `byte "k"; box_len; pop; pop; byte "new"; int 5000; box_create; pop`)
		listed.algos, listed.access = 3, access
		unnamed(fmt.Sprintf("with an access list of %d", len(access)), listed, run(8, account), run(11, `byte "none"; box_len; pop; pop`))
	}
	rich := run(11, `int 0; store 0
fill: load 0; itob; int 32768; box_create; pop; load 0; int 1; +; dup; store 0; int 8; <; bnz fill
byte "one more"; box_len; pop; pop; byte "two more"; box_len; pop; pop`)
	rich.algos = 120
	unnamed("boxes in place of empty references", rich)

	const (
		get  = `byte "%s"; app_global_get; pop`
		ex   = `int 0; byte "%s"; app_global_get_ex; pop; pop`
		put  = `byte "%s"; byte "put"; app_global_put`
		del  = `byte "%s"; app_global_del`
		lget = `txn Sender; byte "%s"; app_local_get; pop`
		lex  = `txn Sender; int 0; byte "%s"; app_local_get_ex; pop; pop`
		lput = `txn Sender; byte "%s"; int 3; app_local_put`
		ldel = `txn Sender; byte "%s"; app_local_del`
		blen = `byte "%s"; box_len; pop; pop`
		bget = `byte "%s"; box_get; pop; pop`
		bput = `byte "%s"; byte "boxed"; box_put`
		bdel = `byte "%s"; box_del; pop`
		bnew = `byte "%s"; int 5; box_create; pop`
	)
	kinds := []struct {
		name string
		from int
		ops  []string
	}{
		{"global", 5, []string{get, ex, put, del}},
		{"local", 5, []string{lget, lex, lput, ldel}},
		{"box", 8, []string{blen, bget, bput, bdel, bnew}},
	}
	on := func(op, key string) string { return fmt.Sprintf(op, key) }
	for _, kind := range kinds {
		for i, first := range kind.ops {
			for _, key := range []string{"k", "n", "none", ""} {
				if key == "" && kind.name == "box" {
					continue // It does not assemble.
				}
				state(fmt.Sprintf("%s %d of %q", kind.name, i, key), run(11, on(first, key)))
			}
			for j, second := range kind.ops {
				for _, key := range []string{"k", "none"} {
					name := fmt.Sprintf("%s %d, then %d of %q", kind.name, i, j, key)
					state(name, run(max(kind.from, 8), on(first, key), on(second, key)))
					state(name+" in another transaction", run(11, "txn GroupIndex; bnz second; "+on(first, key)+"; int 1; return; second: "+on(second, key)), call{again: 0})
					state(name+" after a failure", run(11, on(first, key), "err; "+on(second, key)))
				}
			}
		}
	}
	other := func(at basics.Address, id any, key string) string {
		return fmt.Sprintf(`addr %s; int %v; byte "%s"; app_local_get_ex; pop; pop`, at, id, key)
	}
	for _, v := range []int{8, 11} {
		state(fmt.Sprintf("v%d locals of others", v), run(v, other(b, w.app, "k"), other(b, w.app, "none"), other(d, w.app, "k")))
		state(fmt.Sprintf("v%d locals of no app", v), run(v, other(b, 999_999, "k")))
		state(fmt.Sprintf("v%d globals of others", v), run(v, fmt.Sprintf(`int %d; byte "k"; app_global_get_ex; pop; pop; int %d; byte "none"; app_global_get_ex; pop; pop; int 999999; byte "k"; app_global_get_ex; pop; pop`, w.app, w.app2)))
		state(fmt.Sprintf("v%d local of one not opted in", v), run(v, fmt.Sprintf(`addr %s; byte "k"; app_local_get; pop; addr %s; byte "k"; int 1; app_local_put`, d, d)))
		callee := run(v, on(get, "none"), on(del, "k"), on(put, "new"), on(get, "new"))
		callee.idle = true
		state(fmt.Sprintf("v%d in an inner call", v), run(v, inner(1), on(get, "none"), inner(1)), callee)
		state(fmt.Sprintf("v%d of an app that an inner call makes", v), run(v, `itxn_begin; int appl; itxn_field TypeEnum; byte 0x0880016b81016780017a64488101; itxn_field ApprovalProgram; byte 0x088101; itxn_field ClearStateProgram; int 1; itxn_field GlobalNumUint; int 0; itxn_field Fee; itxn_submit; `+
			`itxn CreatedApplicationID; byte "k"; app_global_get_ex; pop; pop; itxn CreatedApplicationID; byte "none"; app_global_get_ex; pop; pop`))
	}
	for _, v := range []int{5, 8, 11, 13} {
		if v > int(w.params.LogicSigVersion) {
			continue
		}
		traced := func(name string, ops ...string) {
			// An opcode that follows shows what the one before has left.
			state(fmt.Sprintf("v%d %s", v, name), run(v, append(append([]string{"\n#pragma typetrack false\nint 9"}, ops...), "int 4; pop")...))
		}
		traced("wrong types", "int 5; app_global_get; pop")
		traced("long key", `int 65; bzero; byte "x"; app_global_put`)
		traced("long local key", `txn Sender; int 65; bzero; byte "x"; app_local_put`)
		traced("long value", `byte "k"; int 200; bzero; app_global_put`)
		traced("local of an account that is not available", fmt.Sprintf(`addr %s; byte "k"; int 1; app_local_put`, d))
		traced("delete of an account that is not available", fmt.Sprintf(`addr %s; byte "k"; app_local_del`, d))
		traced("read of an account that is not available", fmt.Sprintf(`addr %s; byte "k"; app_local_get`, d))
		traced("local of an account that is none", `byte "abc"; byte "k"; int 1; app_local_put`)
		traced("local of account 1", `int 1; byte "k"; app_local_get`)
		traced("local of account 0", `int 0; byte "k"; app_local_get; pop; int 0; byte "k"; int 1; app_local_put; int 0; byte "k"; app_local_del`)
		traced("global of app 0 and 1", `int 0; byte "k"; app_global_get_ex; pop; pop; int 1; byte "k"; app_global_get_ex; pop; pop`)
		traced("values that stay the same", "int 1; int 1; ==; int 0; int 0; +; dup; swap; dup2; select; assert")
		traced("order", "int 1; int 2; int 3; dig 2; cover 2; uncover 1; dig 0; pop; pop; pop; pop; pop")
		traced("scratch", "int 7; store 3; int 7; store 3; int 0; store 4; load 3; gload 0 3; pop; pop; int 5; int 0; stores; int 5; loads; pop")
		traced("subroutine", "int 3; callsub f; pop; b after; f: int 1; +; retsub; after: int 1; bnz next; err; next: int 0; bz last; err; last:")
		traced("failure", "int 3; int 0; /")
		traced("wide", `int 5; int 6; mulw; pop; pop; int 1; int 2; int 0; int 3; divmodw; pop; pop; pop; pop; byte "ab"; byte "cd"; concat; int 1; int 2; extract3; len; pop; txna ApplicationArgs 0`)
		if v < 8 {
			continue
		}
		traced("frames", "int 3; int 4; callsub f; pop; pop; b after; f: proto 2 2; int 1; frame_dig -1; frame_bury -2; int 8; frame_bury 0; int 6; int 7; retsub; after:")
		traced("many", "int 1; dupn 3; popn 2; int 2; bury 1; int 1; switch zero one; zero: err; one: pushints 1 2; popn 2; pushbytess \"a\" \"b\"; popn 2; int 1; int 2; int 1; match first second; first: int 1; second: pop; pop")
		traced("long name", "int 65; bzero; box_len")
		traced("write of a long name", "int 65; bzero; int 3; box_create")
		traced("empty name", `byte ""; box_get`)
		traced("wrong size", `byte "k"; byte "longer than it is"; box_put`)
		traced("another size", `byte "k"; int 50; box_create`)
		traced("beyond the end", `byte "k"; int 3; byte "xyz"; box_replace`)
		traced("parts", `byte "k"; int 1; int 2; box_extract; pop; byte "k"; int 1; byte "XY"; box_replace; byte "k"; box_get; pop; pop`)
		traced("box that is not there", `byte "none"; int 1; byte "XY"; box_replace`)
		traced("inner payments", "itxn_begin; int pay; itxn_field TypeEnum; int 0; itxn_field Fee; itxn_next; int pay; itxn_field TypeEnum; int 0; itxn_field Fee; itxn_submit; itxn_begin; int pay; itxn_field TypeEnum; itxn_submit")
		if v < 11 {
			continue
		}
		traced("resize", `byte "k"; int 9; box_resize; byte "k"; int 1; int 2; byte "abc"; box_splice; byte "k"; int 0; box_resize`)
		if v < 13 {
			continue
		}
		boxes := run(v, `byte "k"; byte "BOXED"; box_put; int APP1; byte "k"; app_box_get; pop; pop; int APP1; byte "k"; app_box_len; pop; pop; int APP1; byte "k"; int 1; int 2; app_box_extract; pop
int APP1; byte "k"; byte "other"; app_box_put; int APP1; byte "new"; int 4; app_box_create; pop; int APP1; byte "new"; app_box_del; pop`)
		callee := run(v, "int 1; pop")
		callee.idle = true
		state(fmt.Sprintf("v%d boxes of others", v), boxes, callee)
		state(fmt.Sprintf("v%d boxes of no app", v), run(v, `int 999999; byte "k"; app_box_get`))
		for i, op := range []string{"byte \"other\"; app_box_put", "int 4; app_box_create", "app_box_del", "int 1; byte \"x\"; app_box_replace", "int 0; int 1; byte \"x\"; app_box_splice", "int 7; app_box_resize"} {
			state(fmt.Sprintf("v%d write %d of a box of another", v, i), run(v, `int APP1; byte "k"; `+op), callee)
			state(fmt.Sprintf("v%d write %d of its own box", v, i), run(v, `global CurrentApplicationID; byte "k"; `+op))
		}
	}
	return
}

// trace appends a line for every opcode that the program of t, and of those it
// called, have run.
func trace(out []string, path string, t *simulation.TransactionTrace) []string {
	if t == nil {
		return out
	}
	value := func(tv basics.TealValue) string { return fmt.Sprintf("%d %x %d", tv.Type, tv.Bytes, tv.Uint) }
	program := func(name string, units []simulation.OpcodeTraceUnit) {
		for _, u := range units {
			line := fmt.Sprintf("%s %s %d:", path, name, u.PC)
			if u.StackPopCount > 0 {
				line += fmt.Sprintf(" pops %d", u.StackPopCount)
			}
			for _, tv := range u.StackAdded {
				line += " adds " + value(tv)
			}
			for _, c := range u.ScratchSlotChanges {
				line += fmt.Sprintf(" stores %d = %s", c.Slot, value(c.NewValue))
			}
			for _, i := range u.SpawnedInners {
				line += fmt.Sprintf(" calls %d", i)
			}
			for _, c := range u.StateChanges {
				op := map[logic.AppStateOpEnum]string{logic.AppStateWrite: "writes", logic.AppStateDelete: "deletes"}[c.AppStateOp]
				kind := map[logic.AppStateEnum]string{logic.GlobalState: "global", logic.LocalState: "local " + c.Account.String(), logic.BoxState: "box"}[c.AppState]
				line += fmt.Sprintf(" %s app %d %s %x = %s", op, c.AppID, kind, c.Key, value(c.NewValue))
			}
			out = append(out, line)
		}
	}
	program("approval", t.ApprovalProgramTrace)
	program("clear", t.ClearStateProgramTrace)
	for i := range t.InnerTraces {
		out = trace(out, fmt.Sprintf("%s.%d", path, i), &t.InnerTraces[i])
	}
	return out
}

// simulations prints what go's simulator says of the calls of the scenarios.
func (w *world) simulations() {
	var create, fund, optIn, box []txntest.Txn
	all := w.scenarios()
	apps := make([][]basics.AppIndex, len(all))
	next := basics.AppIndex(w.next)
	for i, s := range all {
		var ids []string
		for j, c := range s.calls {
			if c.version > 0 {
				ids = append(ids, fmt.Sprintf("APP%d", j), fmt.Sprint(next))
				apps[i] = append(apps[i], next)
				next++
			} else {
				apps[i] = append(apps[i], apps[i][c.again])
			}
		}
		for j, c := range s.calls {
			if c.version == 0 {
				continue
			}
			c.body = strings.NewReplacer(ids...).Replace(c.body)
			tx := txntest.Txn{Type: "appl", ApprovalProgram: c.source(), ClearStateProgram: fmt.Sprintf("#pragma version %d; int 1", c.version),
				GlobalStateSchema: basics.StateSchema{NumUint: 2, NumByteSlice: 3}, LocalStateSchema: basics.StateSchema{NumUint: 2, NumByteSlice: 3}}
			if len(c.body) > 1500 {
				tx.ExtraProgramPages = 3
			}
			create = append(create, tx)
			fund = append(fund, txntest.Txn{Type: "pay", Sender: b, Receiver: apps[i][j].Address(), Amount: 700_000 + c.algos*1_000_000})
			optIn = append(optIn, txntest.Txn{Type: "appl", ApplicationID: apps[i][j], OnCompletion: transactions.OptInOC})
			if c.version >= 8 {
				box = append(box, txntest.Txn{Type: "appl", ApplicationID: apps[i][j], ApplicationArgs: [][]byte{[]byte("box")}, Boxes: []transactions.BoxRef{{Name: []byte("k")}}})
			}
		}
	}
	for _, txns := range [][]txntest.Txn{create, slices.Concat(fund, optIn, box)} {
		for i := range txns {
			txns[i].Note = fmt.Append(nil, i)
		}
		w.block(txns...)
	}
	print(w.line)
	for i, s := range all {
		var group []transactions.SignedTxn
		for j, c := range s.calls {
			if !c.idle {
				group = append(group, w.header(&txntest.Txn{Type: "appl", ApplicationID: apps[i][j], Fee: 10 * w.params.MinTxnFee, Access: c.access}, j))
			}
		}
		for i, tx := range together(group) {
			group[i] = tx.SignedTxn
		}
		for _, unnamed := range []bool{true, false} {
			if !unnamed && !s.state {
				continue
			}
			w.simulation(s, group, unnamed)
		}
	}
}

func (w *world) simulation(s scenario, group []transactions.SignedTxn, unnamed bool) {
	res, err := simulation.MakeSimulator(w.l, true).Simulate(simulation.Request{
		TxnGroups:             [][]transactions.SignedTxn{group},
		AllowEmptySignatures:  true,
		AllowUnnamedResources: unnamed,
		TraceConfig:           simulation.ExecTraceConfig{Enable: s.state, Stack: s.state, Scratch: s.state, State: s.state},
	})
	must(err)
	g := res.TxnGroups[0]
	line := simulateLine{State: s.state, groupLine: groupLine{Group: s.name, Unnamed: unnamed, Failure: g.FailureMessage, FailedAt: g.FailedAt}}
	limits := func(r *simulation.ResourceTracker) {
		line.Added = append(line.Added, added(r))
		var most [6]int
		if r != nil {
			most = [6]int{r.MaxAccounts, r.MaxAssets, r.MaxApps, r.MaxBoxes, r.MaxTotalRefs, r.MaxCrossProductReferences}
		}
		line.Max = append(line.Max, most)
	}
	if unnamed {
		limits(g.UnnamedResourcesAccessed)
	}
	for i := range g.Txns {
		line.Txns += hex.EncodeToString(protocol.Encode(&group[i]))
		applied := transactions.SignedTxnWithAD{ApplyData: g.Txns[i].Txn.ApplyData}
		line.ApplyData = append(line.ApplyData, hex.EncodeToString(protocol.Encode(&applied)))
		if unnamed {
			limits(g.Txns[i].UnnamedResourcesAccessed)
		}
	}
	if s.state {
		for i, txn := range g.Txns {
			line.Trace = trace(line.Trace, fmt.Sprint(i), txn.Trace)
		}
		for id, app := range res.InitialStates.AllAppsInitialStates {
			line.Initial = append(line.Initial, fmt.Sprintf("app %d", id))
			values := func(of string, kvs simulation.AppKVPairs) {
				for key, tv := range kvs {
					line.Initial = append(line.Initial, fmt.Sprintf("app %d %s %x = %d %x %d", id, of, key, tv.Type, tv.Bytes, tv.Uint))
				}
			}
			values("global", app.AppGlobals)
			values("box", app.AppBoxes)
			for at, kvs := range app.AppLocals {
				line.Initial = append(line.Initial, fmt.Sprintf("app %d local %s", id, at))
				values("local "+at.String(), kvs)
			}
		}
		slices.Sort(line.Initial)
	}
	print(line)
}
