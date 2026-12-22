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

// Application opcode oracle: go-algorand oracle for issue #2875.
//
// One generated program per row, run through go's unmodified `Simulator` as the
// approval program of the last call of a template group: every field of every
// *_params_get, *_holding_get, `global`, `itxn` and `gitxn`, every field of
// `itxn_field` with values of each shape, and every application opcode over
// typed and mistyped stacks. Values reach the row through `log`. The rows go to
// crates/core/algo-ledger/tests/fixtures/simulate_app_ops/oracle.jsonl; the Rust
// side is crates/core/algo-ledger/tests/simulation_app_ops_oracle_test.rs.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/protocol"
)

const appOpsGenesisID = "app-ops-oracle-v1"

type appOpsHeader struct {
	Comment string `json:"_comment"`
	oneAccountLedger
	// The groups; the last transaction gets the program of a row.
	Templates [][]string `json:"templates"`
	// Code that some rows start with, in hex, without a version byte.
	Prefixes []string `json:"prefixes"`
}

type appOpsRow struct {
	Template int      `json:"t,omitempty"`
	Version  int      `json:"v"`
	Prefix   int      `json:"x,omitempty"` // 1-based
	Program  string   `json:"p"`
	Error    string   `json:"e,omitempty"` // the id of the failing transaction is TXID
	FailedAt []uint64 `json:"f,omitempty"`
	Logs     []string `json:"l,omitempty"`
	Cost     uint64   `json:"c,omitempty"`
}

type appOps struct {
	sim       *simulation.Simulator
	templates [][]transactions.Transaction
	prefixes  [][]byte
	enc       *json.Encoder
	rows      int
}

// opsAsm assembles source without constant blocks, so the code can be joined.
func opsAsm(source string) []byte {
	ops, err := logic.AssembleString("#pragma version 14\n#pragma typetrack false\n#pragma autosalt false\n" + strings.ReplaceAll(source, "; ", "\n"))
	if err != nil {
		panic(fmt.Sprintf("%s: %v", source, ops.Errors))
	}
	return ops.Program[1:]
}

func finishGroup(txns []transactions.Transaction) []transactions.SignedTxn {
	var tg transactions.TxGroup
	group := make([]transactions.SignedTxn, len(txns))
	for i := range txns {
		txns[i].Group = crypto.Digest{}
		tg.TxGroupHashes = append(tg.TxGroupHashes, crypto.HashObj(txns[i]))
	}
	for i := range txns {
		group[i].Txn = txns[i]
		if len(txns) > 1 {
			group[i].Txn.Group = crypto.HashObj(tg)
		}
	}
	return group
}

func (o *appOps) run(template, version, prefix int, code []byte) appOpsRow {
	txns := append([]transactions.Transaction{}, o.templates[template]...)
	program := []byte{byte(version)}
	if prefix > 0 {
		program = append(program, o.prefixes[prefix-1]...)
	}
	last := &txns[len(txns)-1]
	last.ApprovalProgram = append(program, code...)
	last.ClearStateProgram = []byte{byte(version), 0x20, 1, 1, 0x22}
	group := finishGroup(txns)
	res, err := o.sim.Simulate(simulation.Request{
		TxnGroups:            [][]transactions.SignedTxn{group},
		AllowEmptySignatures: true,
	})
	must(err)
	g := res.TxnGroups[0]
	row := appOpsRow{Template: template, Version: version, Prefix: prefix, Program: hex.EncodeToString(code), Error: g.FailureMessage}
	for i := range group {
		row.Error = strings.ReplaceAll(row.Error, group[i].Txn.ID().String(), fmt.Sprintf("TXID%d", i))
	}
	for _, pos := range g.FailedAt {
		row.FailedAt = append(row.FailedAt, uint64(pos))
	}
	final := g.Txns[len(g.Txns)-1]
	if row.Error == "" {
		for _, l := range final.Txn.ApplyData.EvalDelta.Logs {
			row.Logs = append(row.Logs, hex.EncodeToString([]byte(l)))
		}
	}
	row.Cost = uint64(final.AppBudgetConsumed)
	return row
}

func (o *appOps) emit(row appOpsRow) {
	// What ledger/apply/asset.go says is not the application's.
	for _, text := range []string{"does not exist or has been deleted", "should be issued by the manager", "cannot close asset holding", "missing from", "freeze not allowed"} {
		if strings.Contains(row.Error, text) {
			return
		}
	}
	must(o.enc.Encode(row))
	o.rows++
}

func (o *appOps) raw(template, version, prefix int, code ...byte) {
	o.emit(o.run(template, version, prefix, code))
}

func (o *appOps) src(template int, source string) {
	o.raw(template, 14, 0, opsAsm(source)...)
}

var (
	opsLog     = []byte{0xb0}
	opsItobLog = []byte{0x16, 0xb0}
	opsOne     = []byte{0x81, 1}
)

func opsCat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return
}

func opsInt(u uint64) []byte { return binary.AppendUvarint([]byte{0x81}, u) }
func opsBytes(b []byte) []byte {
	return append(binary.AppendUvarint([]byte{0x80}, uint64(len(b))), b...)
}

// value emits the row of code, which leaves one value: logged as it is, or as
// itob when it is an integer.
func (o *appOps) value(template, version, prefix int, code []byte) {
	row := o.run(template, version, prefix, opsCat(code, opsLog, opsOne))
	if strings.Contains(row.Error, "log arg 0 wanted") {
		row = o.run(template, version, prefix, opsCat(code, opsItobLog, opsOne))
	}
	o.emit(row)
}

func appOpsOracle() {
	key := crypto.GenerateSignatureSecrets(crypto.Seed{0x28, 0x75})
	sender := basics.Address(key.SignatureVerifier)
	l, genesisHash, desc := newOneAccountLedgerAt(protocol.ConsensusFuture, appOpsGenesisID, sender)
	defer l.Close()

	other := basics.Address{1, 2, 3}
	helper := opsAsm(`txn NumAppArgs; pushint 0; ==; bnz create
txna ApplicationArgs 0; log
pushbytes "second"; log; pushint 1; return
create:
pushbytes "hello"; log; pushbytes "gk"; pushint 7; app_global_put; pushbytes "gb"; pushbytes "gv"; app_global_put; txn Sender; pushbytes "lk"; pushint 9; app_local_put; pushint 77; store 3; pushbytes "sb"; store 4; pushint 1`)
	helper = append([]byte{14}, helper...)
	clear := []byte{14, 0x81, 1}
	schema := basics.StateSchema{NumUint: 3, NumByteSlice: 3}
	create := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			OnCompletion: transactions.OptInOC, ApprovalProgram: helper, ClearStateProgram: clear,
			GlobalStateSchema: schema, LocalStateSchema: schema, ExtraProgramPages: 1,
		},
	}
	pay := func(app basics.AppIndex) transactions.Transaction {
		return transactions.Transaction{Type: protocol.PaymentTx, PaymentTxnFields: transactions.PaymentTxnFields{
			Receiver: app.Address(), Amount: basics.MicroAlgos{Raw: 50_000_000}}}
	}
	fullAsset := transactions.Transaction{Type: protocol.AssetConfigTx, AssetConfigTxnFields: transactions.AssetConfigTxnFields{
		AssetParams: basics.AssetParams{Total: 100, Decimals: 3, DefaultFrozen: true, UnitName: "UN", AssetName: "a name", URL: "http://x",
			MetadataHash: [32]byte{9, 8, 7}, Manager: sender, Reserve: other, Freeze: basics.Address{4}, Clawback: basics.Address{5}}}}
	bareAsset := transactions.Transaction{Type: protocol.AssetConfigTx}

	// Ids are the transaction counter: the ledger starts it at 1000.
	rich := create
	rich.Accounts = []basics.Address{other, {}}
	rich.ForeignApps = []basics.AppIndex{1004}
	rich.ApplicationArgs = [][]byte{[]byte("arg")}
	rich.Boxes = []transactions.BoxRef{{Index: 0, Name: []byte("b")}, {Index: 1, Name: []byte("b")}, {}, {}, {}}
	withAccess := create
	withAccess.Access = []transactions.ResourceRef{{Address: other}, {App: 1002}, {Asset: 1001}, {Holding: transactions.HoldingRef{Address: 1, Asset: 3}},
		{Locals: transactions.LocalsRef{Address: 0, App: 2}}, {Box: transactions.BoxRef{Index: 0, Name: []byte("b")}}}
	// Names an asset and an application apart from the account of the payment
	// after it: each is available, the holding and local state are not.
	unjoined := create
	unjoined.ForeignAssets = []basics.AssetIndex{5555}
	unjoined.ForeignApps = []basics.AppIndex{7777}
	groups := [][]transactions.Transaction{
		{pay(1005), fullAsset, bareAsset, create, rich},
		{create, pay(1003), create},
		{fullAsset, create, withAccess},
		{unjoined, pay(1004), {Type: protocol.PaymentTx, PaymentTxnFields: transactions.PaymentTxnFields{Receiver: other}}, create},
	}
	// Payments below the minimum balance.
	for _, receiver := range []basics.Address{other, {}, transactions.StateProofSender} {
		groups = append(groups, []transactions.Transaction{
			{Type: protocol.PaymentTx, PaymentTxnFields: transactions.PaymentTxnFields{Receiver: receiver, Amount: basics.MicroAlgos{Raw: 7}}}, create})
	}
	// Updates and calls of the application that the group creates.
	approve := opsAsm("pushint 1")
	call := func(edit func(*transactions.ApplicationCallTxnFields)) transactions.Transaction {
		t := transactions.Transaction{Type: protocol.ApplicationCallTx}
		t.ApplicationID, t.ApplicationArgs = 1001, [][]byte{[]byte("arg")}
		edit(&t.ApplicationCallTxnFields)
		return t
	}
	update := func(approval, clear []byte) transactions.Transaction {
		return call(func(f *transactions.ApplicationCallTxnFields) {
			f.OnCompletion, f.ApprovalProgram, f.ClearStateProgram = transactions.UpdateApplicationOC, approval, clear
		})
	}
	program := func(version byte, code []byte) []byte { return append([]byte{version}, code...) }
	good := update(program(14, approve), clear)
	rejecting := create
	rejecting.ApprovalProgram = program(14, opsAsm("txn ApplicationID; !"))
	for _, group := range [][]transactions.Transaction{
		{create, good, good},
		{create, update(program(13, approve), program(13, approve))},
		{create, update(program(14, approve), program(13, approve))},
		{create, update(program(14, []byte{0xff}), clear)},
		{create, update(program(14, approve), program(14, []byte{0xff}))},
		{create, update(nil, clear)},
		{create, update(program(14, approve), nil)},
		{create, update(program(15, approve), program(15, approve))},
		// The program refuses the update too: what is said first?
		{rejecting, good},
		{rejecting, update(program(13, approve), program(13, approve))},
		{rejecting, update(program(14, []byte{0xff}), clear)},
	} {
		groups = append(groups, append(group, create))
	}
	for version := uint64(0); version < 4; version++ {
		for _, oc := range []transactions.OnCompletion{transactions.NoOpOC, transactions.ClearStateOC} {
			groups = append(groups, []transactions.Transaction{create, good, good, call(func(f *transactions.ApplicationCallTxnFields) {
				f.OnCompletion, f.RejectVersion = oc, version
			}), create})
		}
	}
	o := &appOps{sim: simulation.MakeSimulator(&data.Ledger{Ledger: l}, false)}
	head := appOpsHeader{Comment: "Generated by tools/simulate-rewards-oracle (appops.go, issue #2875); do not edit by hand.", oneAccountLedger: desc}
	for i, txns := range groups {
		group := makeGroup(fmt.Sprintf("app-ops-%d", i), sender, appOpsGenesisID, genesisHash, txns)
		var template []transactions.Transaction
		var encoded []string
		for _, stxn := range group {
			template = append(template, stxn.Txn)
			encoded = append(encoded, b64(protocol.Encode(&stxn.SignedTxn)))
		}
		o.templates = append(o.templates, template)
		head.Templates = append(head.Templates, encoded)
	}

	const innerPay = `itxn_begin; pushint 1; itxn_field TypeEnum; global CurrentApplicationAddress; itxn_field Receiver; pushint 5; itxn_field Amount; pushbytes "n"; itxn_field Note`
	createInner := `pushint 6; itxn_field TypeEnum; pushbytes 0x` + hex.EncodeToString(helper) + `; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; pushint 3; itxn_field GlobalNumUint; pushint 3; itxn_field GlobalNumByteSlice; pushint 3; itxn_field LocalNumUint; pushint 1; itxn_field OnCompletion`
	group6 := innerPay +
		"; itxn_next; " + createInner +
		`; itxn_next; pushint 3; itxn_field TypeEnum; pushint 10; itxn_field ConfigAssetTotal; pushbytes "IN"; itxn_field ConfigAssetUnitName; global CurrentApplicationAddress; itxn_field ConfigAssetFreeze` +
		`; itxn_next; pushint 2; itxn_field TypeEnum` +
		`; itxn_next; pushint 4; itxn_field TypeEnum; pushint 1003; itxn_field XferAsset; global CurrentApplicationAddress; itxn_field AssetReceiver` +
		`; itxn_submit`
	for _, p := range []string{group6, innerPay + "; itxn_submit", "itxn_begin; "} {
		o.prefixes = append(o.prefixes, opsAsm(strings.TrimSuffix(p, "; ")))
	}
	for _, p := range o.prefixes {
		head.Prefixes = append(head.Prefixes, hex.EncodeToString(p))
	}

	path := filepath.Join("..", "..", "crates", "core", "algo-ledger", "tests", "fixtures", "simulate_app_ops", "oracle.jsonl")
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	file, err := os.Create(path)
	must(err)
	w := bufio.NewWriter(file)
	o.enc = json.NewEncoder(w)
	o.enc.SetEscapeHTML(false)
	must(o.enc.Encode(head))

	for t := range o.templates {
		row := o.run(t, 14, 0, opsOne)
		if t > 3 {
			o.emit(row)
		} else if row.Error != "" {
			panic(fmt.Sprintf("template %d: %s", t, row.Error))
		}
	}
	o.fieldRows(sender, other)
	o.innerRows()
	o.opcodeRows()
	o.submitRows()
	for template, programs := range appOpsSources {
		for _, p := range strings.Split(strings.TrimSpace(programs), "\n") {
			o.src(template, p)
		}
	}
	must(w.Flush())
	must(file.Close())
	fmt.Println("wrote", path, o.rows, "rows")
}

// fieldRows reads every field of every getter.
func (o *appOps) fieldRows(sender, other basics.Address) {
	for f := byte(0); f <= 25; f++ {
		o.value(0, 14, 0, []byte{0x32, f}) // global
		for _, v := range []int{1, 3, 5, 6, 9, 11} {
			o.raw(1, v, 0, 0x32, f, 0x48, 0x20, 1, 1, 0x22)
		}
	}
	exists := opsCat(opsItobLog) // the flag on top
	get := func(op byte, fields int, args ...[]byte) {
		for f := 0; f <= fields; f++ {
			o.value(0, 14, 0, opsCat(opsCat(args...), []byte{op, byte(f)}, exists))
		}
	}
	addr := func(a basics.Address) []byte { return opsBytes(a[:]) }
	get(0x71, 12, opsInt(1002)) // asset_params_get
	get(0x71, 12, opsInt(1003))
	get(0x70, 3, addr(sender), opsInt(1002)) // asset_holding_get
	get(0x70, 3, addr(other), opsInt(1002))
	get(0x72, 20, opsInt(1004)) // app_params_get
	get(0x72, 20, opsInt(0))
	get(0x72, 1, opsInt(1))
	get(0x73, 20, addr(sender)) // acct_params_get
	get(0x73, 20, addr(other))
	get(0x73, 20, []byte{0x32, 10})
	get(0x74, 3, addr(sender)) // voter_params_get
	get(0x74, 3, addr(other))
	get(0x74, 3, opsBytes([]byte("short")))
	get(0x73, 1, opsBytes([]byte("short")))
	for f := byte(0); f <= 14; f++ {
		o.value(0, 14, 0, []byte{0x81, 0, 0xd1, f}) // block
		o.value(0, 14, 0, []byte{0x81, 1, 0xd1, f})
	}
	// What an earlier transaction did, and what the caller may not read.
	for _, f := range []byte{3, 59, 60, 61, 62, 70} {
		for i := byte(0); i < 6; i++ {
			o.value(0, 14, 0, []byte{0x33, i, f})
		}
		for _, v := range []int{4, 5, 6, 7} {
			o.raw(1, v, 0, 0x33, 0, f, 0x48, 0x20, 1, 1, 0x22)
			o.raw(1, v, 0, 0x33, 2, f, 0x48, 0x20, 1, 1, 0x22)
			o.raw(1, v, 0, 0x33, 3, f, 0x48, 0x20, 1, 1, 0x22)
		}
	}
	for _, v := range []int{4, 5, 6, 14} {
		for i := byte(0); i < 4; i++ {
			o.raw(1, v, 0, 0x37, i, 58, 0, 0x48, 0x20, 1, 1, 0x22)
		}
		o.raw(1, v, 0, 0x37, 0, 58, 1, 0x48, 0x20, 1, 1, 0x22)
	}
}

// innerRows reads every field of inner transactions of each type, and sets
// every field to values of each shape.
func (o *appOps) innerRows() {
	for f := byte(0); f <= 69; f++ {
		for i := byte(0); i < 5; i++ {
			o.value(0, 14, 1, []byte{0xb7, i, f})
		}
		o.value(0, 14, 1, []byte{0xb7, 5, f})
		o.value(0, 14, 2, []byte{0xb4, f})
		o.raw(1, 5, 2, 0xb4, f, 0x48, 0x20, 1, 1, 0x22)
		o.value(0, 14, 0, []byte{0xb4, f})
	}
	for _, f := range []byte{0, 26, 28, 48, 50, 58, 64, 66, 70} {
		for _, i := range []byte{0, 1, 2} {
			o.value(0, 14, 1, []byte{0xb8, 1, f, i})
			o.value(0, 14, 1, opsCat(opsInt(uint64(i)), []byte{0xc6, 1, f}))
			o.value(0, 14, 1, []byte{0xb5, f, i})
			o.value(0, 14, 1, opsCat(opsInt(uint64(i)), []byte{0xc5, f}))
		}
	}
	self := []byte{0x32, 10}
	values := [][]byte{opsInt(0), opsInt(1), opsInt(1 << 40), opsBytes(nil), opsBytes([]byte("pay")), self,
		opsBytes(make([]byte, 64)), opsCat(opsInt(1100), []byte{0xaf})}
	for f := byte(0); f <= 69; f++ {
		for _, v := range values {
			o.raw(0, 14, 3, opsCat(v, []byte{0xb2, f}, opsOne)...)
		}
		for _, v := range []int{5, 6, 7} {
			o.raw(1, v, 3, opsCat(opsInt(1), []byte{0xb2, f}, opsOne)...)
		}
	}
	for t := uint64(0); t <= 9; t++ {
		for _, v := range []int{5, 6, 14} {
			o.raw(1, v, 3, opsCat(opsInt(t), []byte{0xb2, 16}, opsOne)...)
		}
	}
	for _, t := range []string{"pay", "keyreg", "acfg", "axfer", "afrz", "appl", "stpf", "hb", ""} {
		for _, v := range []int{5, 6, 14} {
			o.raw(1, v, 3, opsCat(opsBytes([]byte(t)), []byte{0xb2, 15}, opsOne)...)
		}
	}
}

// submitRows submits an inner transaction of each type with one field of each
// type, set to its zero value and to another one.
func (o *appOps) submitRows() {
	self := []byte{0x32, 10}
	hash := opsBytes(bytes.Repeat([]byte{7}, 32))
	zero := opsBytes(make([]byte, 32))
	fields := []struct {
		field      byte
		zero, some []byte
	}{
		{0, zero, self}, {5, opsBytes(nil), opsBytes([]byte("n"))}, {32, zero, hash},
		{7, zero, self}, {8, opsInt(0), opsInt(1)}, {9, zero, self},
		{10, zero, hash}, {11, zero, hash}, {63, opsBytes(make([]byte, 64)), opsBytes(bytes.Repeat([]byte{7}, 64))},
		{12, opsInt(0), opsInt(1)}, {13, opsInt(0), opsInt(1)}, {14, opsInt(0), opsInt(1)}, {57, opsInt(0), opsInt(1)},
		{34, opsInt(0), opsInt(1)}, {35, opsInt(0), opsInt(1)}, {36, opsInt(0), opsInt(1)}, {33, opsInt(0), opsInt(1003)},
		{38, opsBytes(nil), opsBytes([]byte("n"))}, {40, zero, hash}, {41, zero, hash}, {44, zero, hash},
		{17, opsInt(0), opsInt(1003)}, {18, opsInt(0), opsInt(1)}, {19, zero, self}, {20, zero, self}, {21, zero, self},
		{45, opsInt(0), opsInt(1003)}, {46, zero, self}, {47, opsInt(0), opsInt(1)},
		{24, opsInt(0), opsInt(1004)}, {25, opsInt(0), opsInt(4)}, {30, opsBytes(nil), opsBytes([]byte{14, 0x81, 1})},
		{31, opsBytes(nil), opsBytes([]byte{14, 0x81, 1})}, {64, opsBytes(nil), opsBytes([]byte{14, 0x81, 1})},
		{52, opsInt(0), opsInt(1)}, {55, opsInt(0), opsInt(1)}, {56, opsInt(0), opsInt(1)}, {68, opsInt(0), opsInt(1)},
		{26, opsBytes(nil), opsBytes([]byte("a"))}, {28, zero, self}, {48, opsInt(1002), opsInt(1003)}, {50, opsInt(1004), opsInt(1004)},
	}
	for t := uint64(0); t <= 6; t++ {
		begin := []byte{0xb1}
		if t > 0 {
			begin = opsCat(begin, opsInt(t), []byte{0xb2, 16})
		}
		for _, f := range fields {
			for _, v := range [][]byte{f.zero, f.some} {
				o.raw(0, 14, 0, opsCat(begin, v, []byte{0xb2, f.field, 0xb3}, opsOne)...)
			}
		}
	}
}

// opcodeRows runs the application opcodes over typed and mistyped stacks.
func (o *appOps) opcodeRows() {
	consts := []byte{0x20, 4, 1, 2, 0xea, 7, 0xec, 7, 0x26, 2, 1, 'b', 0} // ints 1 2 1002 1004, bytes "b" ""
	stacks := [][]byte{
		{},
		{0x22, 0x22, 0x22, 0x22, 0x22},
		{0x28, 0x28, 0x28, 0x28, 0x28},
		{0x22, 0x28, 0x22, 0x28, 0x22},
		{0x28, 0x22, 0x28, 0x22, 0x28},
		{0x25, 0x28, 0x28},
		{0x25, 0x28, 0x23, 0x22},
		{0x25, 0x28, 0x23, 0x22, 0x28},
		{0x28, 0x24},
		{0x28, 0x25, 0x28},
		{0x28, 0x24, 0x28, 0x24},
	}
	for _, spec := range logic.OpcodesByVersion(14) {
		op := spec.Opcode
		if spec.SubOpcode != 0 || spec.Modes&logic.ModeSig != 0 && op != 0xd1 {
			continue
		}
		for _, st := range stacks {
			o.raw(0, 14, 0, opsCat(consts, st, []byte{op, 1, 1, 1})...)
		}
		for _, st := range stacks[:4] {
			o.raw(1, 8, 0, opsCat(consts, st, []byte{op, 0, 0, 0})...)
		}
	}
	for sub := byte(0); sub <= 12; sub++ {
		for _, st := range stacks {
			o.raw(0, 14, 0, opsCat(consts, st, []byte{0xd4, sub, 0x22})...)
		}
	}
}

// appOpsSources: one program per line, by the template it runs in. Template 0
// is a creation with accounts, assets, boxes and a funded account; 1 has no
// references; 2 has an access list.
var appOpsSources = []string{
	0: opsBoxSources + opsStateSources,
	1: opsStateSources,
	2: opsStateSources + opsBoxSources + opsSubmitSources,
	3: opsUnjoinedSources,
}

// What `itxn_submit` checks before it performs anything.
const opsSubmitSources = `
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; pushint 1; itxn_field RejectVersion; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x058101; itxn_field ApprovalProgram; pushbytes 0x068101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x058101; itxn_field ApprovalProgram; pushbytes 0x048101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x038101; itxn_field ApprovalProgram; pushbytes 0x048101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x058101; itxn_field ApprovalProgram; pushbytes 0x038101; itxn_field ClearStateProgram; pushint 1; itxn_field OnCompletion; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x808080808080808080808001; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x80; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushbytes 0x0e8101; itxn_field ApprovalProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 1; itxn_field GlobalNumUint; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 1; itxn_field LocalNumByteSlice; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 1; itxn_field ExtraProgramPages; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 4; itxn_field OnCompletion; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 4; itxn_field OnCompletion; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushint 3; itxn_field OnCompletion; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e; pushint 2100; bzero; concat; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e; pushint 4095; bzero; concat; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; pushint 1; itxn_field ExtraProgramPages; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 40; itxn_field GlobalNumUint; pushint 40; itxn_field GlobalNumByteSlice; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 10; itxn_field LocalNumUint; pushint 10; itxn_field LocalNumByteSlice; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e81; itxn_field ApprovalProgramPages; pushbytes 0x01; itxn_field ApprovalProgramPages; pushbytes 0x0e8101; itxn_field ClearStateProgramPages; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e81; itxn_field ApprovalProgramPages; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e81; itxn_field ApprovalProgram; pushbytes 0x01; itxn_field ApprovalProgramPages; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushbytes "pay"; itxn_field Type; pushint 2; itxn_field TypeEnum; global CurrentApplicationAddress; itxn_field Receiver; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; pushbytes "pay"; itxn_field Type; global CurrentApplicationAddress; itxn_field Receiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 1001; itxn_field XferAsset; global CurrentApplicationAddress; dup; dup; itxn_field AssetSender; itxn_field AssetCloseTo; itxn_field AssetReceiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 1; itxn_field AssetAmount; itxn_submit; pushint 1
itxn_begin; pushint 5; itxn_field TypeEnum; pushint 1001; itxn_field FreezeAsset; itxn_submit; pushint 1
itxn_begin; pushint 5; itxn_field TypeEnum; global CurrentApplicationAddress; itxn_field FreezeAssetAccount; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; global CurrentApplicationAddress; itxn_field CloseRemainderTo; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; pushint 32; bzero; pushbytes 0x01; b|; itxn_field VotePK; pushint 9; itxn_field VoteKeyDilution; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; pushint 9; itxn_field VoteFirst; pushint 8; itxn_field VoteLast; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; pushint 5000; dup; itxn_field VoteFirst; itxn_field VoteLast; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; pushint 50; itxn_field VoteLast; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; pushint 50; itxn_field VoteLast; pushint 1; itxn_field Nonparticipation; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; pushint 50; itxn_field VoteLast; txn Sender; dup; concat; itxn_field StateProofPK; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; itxn_field VotePK; itxn_field SelectionPK; pushint 9; itxn_field VoteKeyDilution; pushint 0xffffffffff; itxn_field VoteLast; txn Sender; dup; concat; itxn_field StateProofPK; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; txn Sender; dup; concat; itxn_field StateProofPK; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; itxn_next; pushint 6; itxn_field TypeEnum; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; global CurrentApplicationID; itxn_field ApplicationID; itxn_next; pushint 1; itxn_field TypeEnum; pushint 1; itxn_field VoteLast; itxn_submit; pushint 1
`

// Resources that are available apart, but not joined.
const opsUnjoinedSources = `
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 5555; itxn_field XferAsset; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field AssetReceiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 5555; itxn_field XferAsset; txn Sender; itxn_field AssetReceiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 5555; itxn_field XferAsset; txn Sender; itxn_field AssetSender; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field AssetReceiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 5555; itxn_field XferAsset; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field AssetSender; txn Sender; itxn_field AssetReceiver; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 5555; itxn_field XferAsset; txn Sender; itxn_field AssetReceiver; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field AssetCloseTo; itxn_submit; pushint 1
itxn_begin; pushint 5; itxn_field TypeEnum; pushint 5555; itxn_field FreezeAsset; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field FreezeAssetAccount; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x068101; dup; itxn_field ApprovalProgram; itxn_field ClearStateProgram; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field Accounts; pushint 5555; itxn_field Assets; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x068101; dup; itxn_field ApprovalProgram; itxn_field ClearStateProgram; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field Accounts; pushint 7777; itxn_field Applications; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x098101; dup; itxn_field ApprovalProgram; itxn_field ClearStateProgram; pushbytes 0x0102030000000000000000000000000000000000000000000000000000000000; itxn_field Accounts; pushint 7777; itxn_field Applications; pushint 5555; itxn_field Assets; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 7777; itxn_field ApplicationID; itxn_submit; pushint 1
`

const opsBoxSources = `
pushint 1; pushint 1; bnz end; pushint 0; pushbytes "b"; app_box_del; end:
pushint 1; b end; pushint 0; pushbytes "b"; pushbytes "x"; app_box_put; end:
pushint 0; pushbytes "b"; pushbytes "x"; app_box_put; pushint 1; pushint 0; bz end; pushint 0; pushbytes "b"; app_box_len; end:
pushbytes "b"; pushint 24; box_create; itob; log; pushbytes "b"; pushint 24; box_create; itob; log; pushbytes "b"; box_len; itob; log; itob; log; pushint 1
pushbytes "b"; pushint 24; box_create; pop; pushbytes "b"; pushint 25; box_create; pop; pushint 1
pushbytes "b"; pushint 24; box_create; pop; pushbytes "b"; pushbytes "123"; box_put; pushint 1
pushbytes "b"; pushbytes "123"; box_put; pushbytes "b"; box_get; itob; log; log; pushbytes "b"; pushbytes "1234"; box_put; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 2; pushint 3; box_extract; log; pushbytes "b"; pushint 2; pushint 7; box_extract; log; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 7; pushbytes "ab"; box_replace; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 1; pushbytes "ab"; box_replace; pushbytes "b"; box_get; pop; log; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 1; pushint 3; pushbytes "ab"; box_splice; pushbytes "b"; box_get; pop; log; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 9; pushint 3; pushbytes "ab"; box_splice; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 1; pushint 1; pushbytes "abcd"; box_splice; pushbytes "b"; box_get; pop; log; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 0; pushint 100; pushbytes ""; box_splice; pushbytes "b"; box_get; pop; log; pushint 1
pushbytes "b"; pushint 0; pushint 1; pushbytes ""; box_splice; pushint 1
pushbytes "b"; pushbytes "12345678"; box_put; pushbytes "b"; pushint 3; box_resize; pushbytes "b"; box_get; pop; log; pushbytes "b"; pushint 5; box_resize; pushbytes "b"; box_get; pop; log; pushint 1
pushbytes "b"; pushbytes "1"; box_put; pushbytes "b"; pushint 32769; box_resize; pushint 1
pushbytes "b"; pushbytes "1"; box_put; pushbytes "b"; pushint 7000; box_resize; pushint 1
pushbytes "b"; box_del; itob; log; pushbytes "b"; pushbytes "1"; box_put; pushbytes "b"; box_del; itob; log; pushbytes "b"; box_len; itob; log; itob; log; pushint 1
pushbytes "b"; box_get; itob; log; log; pushint 1
pushbytes "zz"; box_get; itob; log; log; pushint 1
pushbytes "zz"; pushint 1; box_create; pushint 1
pushbytes "c"; pushint 5000; box_create; pushint 1; return
pushbytes "c"; pushint 5000; box_create; pop; pushbytes "c"; box_get; pop; pop; pushint 1
pushbytes "c"; pushint 5000; box_create; pop; pushbytes "c"; pushint 0; pushint 4097; box_extract; pop; pushint 1
pushbytes "b"; pushint 0; box_create; pop; pushbytes "b"; box_get; itob; log; log; pushint 1
pushbytes "b"; pushint 0xffffffffffffffff; box_create; pop; pushint 1
pushbytes "b"; pushbytes "12"; box_put; pushbytes "b"; pushint 0xffffffffffffffff; pushint 1; box_extract; pop; pushint 1
pushbytes "b"; pushbytes "12"; box_put; pushbytes "b"; pushint 1; pushint 0xffffffffffffffff; box_extract; pop; pushint 1
pushint 1004; pushbytes "b"; app_box_get; pop; pop; pushint 1
pushint 1004; pushbytes "b"; app_box_len; pop; pop; pushint 1
pushint 1004; pushbytes "b"; pushint 5; app_box_create; pop; pushint 1
pushint 0; pushbytes "b"; pushint 5; app_box_create; itob; log; pushint 0; pushbytes "b"; app_box_get; itob; log; log; pushint 1
pushint 0; pushbytes "b"; pushbytes "abcdef"; app_box_put; pushint 0; pushbytes "b"; pushint 1; pushint 2; app_box_extract; log; pushint 0; pushbytes "b"; app_box_len; itob; log; itob; log; pushint 1
pushint 0; pushbytes "b"; pushbytes "abcdef"; app_box_put; pushint 0; pushbytes "b"; pushint 1; pushbytes "XY"; app_box_replace; pushint 0; pushbytes "b"; pushint 0; pushint 1; pushbytes "qq"; app_box_splice; pushint 0; pushbytes "b"; pushint 4; app_box_resize; pushbytes "b"; box_get; pop; log; pushint 1
pushint 0; pushbytes "b"; app_box_del; itob; log; pushint 1
pushint 999; pushbytes "b"; app_box_del; itob; log; pushint 1
pushint 1; app_params_set AppForeignBoxReads; pushint 1; app_params_set AppFamilyBoxAccess; pushint 0; app_params_get AppForeignBoxReads; itob; log; itob; log; pushint 1
`

const opsStateSources = `
pushbytes "k"; pushint 1; app_global_put; pushbytes "k"; app_global_get; itob; log; pushint 1
pushbytes "k"; app_global_get; itob; log; pushint 1
pushbytes "k"; pushbytes "v"; app_global_put; pushbytes "k"; app_global_del; pushbytes "k"; app_global_del; pushint 0; pushbytes "k"; app_global_get_ex; itob; log; itob; log; pushint 1
pushint 1; app_global_get_ex; pushint 1
pushint 1; pushbytes "gk"; app_global_get_ex; itob; log; itob; log; pushint 1
pushint 1004; pushbytes "gk"; app_global_get_ex; itob; log; itob; log; pushint 1
pushint 1004; pushbytes "gb"; app_global_get_ex; itob; log; log; pushint 1
pushint 1002; pushbytes "gb"; app_global_get_ex; itob; log; pop; pushint 1
pushint 1001; pushbytes "gb"; app_global_get_ex; itob; log; pop; pushint 1
txn Sender; pushint 1004; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
txn Sender; pushint 1002; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
txn Sender; pushint 1001; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
txn Sender; pushint 1; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
pushint 0; pushint 0; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
pushint 1; pushint 0; pushbytes "lk"; app_local_get_ex; itob; log; itob; log; pushint 1
pushint 0; pushbytes "k"; pushint 1; app_local_put; pushint 0; pushbytes "k"; app_local_get; itob; log; pushint 0; pushbytes "k"; app_local_del; pushint 0; pushbytes "k"; app_local_get; itob; log; pushint 1
pushint 0; pushbytes "k"; app_local_get; itob; log; pushint 1
pushint 1; pushbytes "k"; app_local_get; itob; log; pushint 1
pushint 1; pushbytes "k"; pushint 1; app_local_put; pushint 1
pushint 1; pushbytes "k"; app_local_del; pushint 1
pushint 3; pushbytes "k"; app_local_del; pushint 1
pushint 0; pushint 65; bzero; pushint 1; app_local_put; pushint 1
pushint 0; pushbytes "k"; pushint 129; bzero; app_local_put; pushint 1
pushint 0; pushint 64; bzero; pushint 65; bzero; app_local_put; pushint 1
pushbytes "a"; pushint 1; app_global_put; pushbytes "b"; pushint 1; app_global_put; pushbytes "c"; pushint 1; app_global_put; pushbytes "d"; pushint 1; app_global_put; pushint 1
pushbytes "a"; dup; app_global_put; pushbytes "b"; dup; app_global_put; pushbytes "c"; dup; app_global_put; pushbytes "d"; dup; app_global_put; pushint 1
pushint 0; pushbytes "a"; dup; app_local_put; pushint 0; pushbytes "b"; dup; app_local_put; pushint 0; pushbytes "c"; dup; app_local_put; pushint 0; pushbytes "d"; dup; app_local_put; pushint 1
pushint 0; pushint 0; app_opted_in; itob; log; pushint 0; pushint 1; app_opted_in; itob; log; pushint 1
pushint 1; pushint 0; app_opted_in; itob; log; pushint 1
txn Sender; pushint 1004; app_opted_in; itob; log; pushint 1
txn Sender; pushint 1002; app_opted_in; itob; log; pushint 1
txn Sender; pushint 1001; app_opted_in; itob; log; pushint 1
pushint 0; balance; itob; log; pushint 1; balance; itob; log; pushint 2; balance; itob; log; pushint 1
pushint 0; min_balance; itob; log; global CurrentApplicationAddress; min_balance; itob; log; pushint 1
global CurrentApplicationAddress; balance; itob; log; pushint 1
pushint 3; balance; pop; pushint 1
pushbytes "short"; balance; pop; pushint 1
pushbytes 0x0909090909090909090909090909090909090909090909090909090909090909; balance; pop; pushint 1
pushbytes 0x0909090909090909090909090909090909090909090909090909090909090909; pushint 1; pushbytes "k"; app_local_get_ex; pop; pop; pushint 1
pushint 0; pushint 0; asset_holding_get AssetBalance; itob; log; itob; log; pushint 1
pushint 0; pushint 1; asset_holding_get AssetFrozen; itob; log; itob; log; pushint 1
pushint 1; pushint 0; asset_holding_get AssetBalance; itob; log; itob; log; pushint 1
pushint 0; pushint 9; asset_holding_get AssetBalance; itob; log; itob; log; pushint 1
pushint 0; pushint 1001; asset_holding_get AssetBalance; itob; log; itob; log; pushint 1
pushint 0; asset_params_get AssetTotal; itob; log; itob; log; pushint 1
pushint 9; asset_params_get AssetTotal; itob; log; itob; log; pushint 1
pushint 1001; asset_params_get AssetTotal; itob; log; itob; log; pushint 1
online_stake; itob; log; pushint 1
gload 3 3; itob; log; gload 3 4; log; pushint 1
gload 0 3; itob; log; pushint 1
gload 1 3; itob; log; pushint 1
gload 9 3; pop; pushint 1
gload 4 3; pop; pushint 1
pushint 3; gloads 3; itob; log; pushint 3; pushint 4; gloadss; log; pushint 1
pushint 0; pushint 3; gloadss; itob; log; pushint 1
pushint 0; pushint 256; gloadss; pop; pushint 1
pushint 3; pushint 256; gloadss; pop; pushint 1
pushint 300; pushint 0; gloadss; pop; pushint 1
pushint 300; gloads 0; pop; pushint 1
gaid 0; itob; log; pushint 1
gaid 1; itob; log; pushint 1
gaid 2; itob; log; pushint 1
gaid 3; itob; log; pushint 1
pushint 1; gaids; itob; log; pushint 1
pushint 300; gaids; itob; log; pushint 1
pushbytes "x"; dupn 31; ` + "log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log; log" + `; pushint 1
pushint 1024; bzero; log; pushint 1
pushint 1024; bzero; log; pushbytes "x"; log; pushint 1
pushbytes ""; log; pushint 1
pushint 1; app_params_set AppForeignBoxReads; pushint 1
pushint 2; app_params_set AppForeignBoxReads; pushint 1
pushint 1; app_params_set AppFamilyBoxAccess; pushint 1
pushint 0; app_params_set AppFamilyBoxAccess; pushint 0; app_params_get AppFamilyBoxAccess; itob; log; itob; log; pushint 1
itxn_begin; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; itxn_submit; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; pushint 60000000; itxn_field Amount; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; pushint 10; itxn_field Fee; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; txn Sender; itxn_field Sender; itxn_submit; pushint 1
itxn_begin; pushint 1; itxn_field TypeEnum; txn Sender; itxn_field CloseRemainderTo; itxn_submit; global CurrentApplicationAddress; balance; itob; log; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; pushint 1; itxn_field Nonparticipation; itxn_submit; pushint 1
itxn_begin; pushint 2; itxn_field TypeEnum; pushint 32; bzero; itxn_field VotePK; itxn_submit; pushint 1
itxn_begin; pushint 4; itxn_field TypeEnum; pushint 1002; itxn_field XferAsset; pushint 1; itxn_field AssetAmount; itxn_submit; pushint 1
itxn_begin; pushint 5; itxn_field TypeEnum; pushint 1002; itxn_field FreezeAsset; txn Sender; itxn_field FreezeAssetAccount; itxn_submit; pushint 1
itxn_begin; pushint 3; itxn_field TypeEnum; pushint 1002; itxn_field ConfigAsset; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1004; itxn_field ApplicationID; pushbytes "in"; itxn_field ApplicationArgs; itxn_submit; itxn NumLogs; itob; log; itxn LastLog; log; itxna Logs 0; log; itxn FirstValidTime; itob; log; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 1002; itxn_field ApplicationID; pushbytes "in"; itxn_field ApplicationArgs; itxn_submit; itxn NumLogs; itob; log; itxn LastLog; log; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; global CurrentApplicationID; itxn_field ApplicationID; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushint 999; itxn_field ApplicationID; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e; itxn_field ApprovalProgram; pushbytes 0x0e8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x058101; itxn_field ApprovalProgram; pushbytes 0x058101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e8101; itxn_field ApprovalProgram; pushbytes 0x0d8101; itxn_field ClearStateProgram; itxn_submit; pushint 1
itxn_begin; pushint 6; itxn_field TypeEnum; pushbytes 0x0e8101; itxn_field ApprovalProgram; itxn_submit; pushint 1
`
