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
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/data/txntest"
)

// random is the number of random groups of each kind.
const random = 12

func pick[T any](rng *rand.Rand, of ...T) T { return of[rng.Intn(len(of))] }

// probes are two calls that log what the accounts and assets have become.
func (w *world) probes() []txntest.Txn {
	if w.params.LogicSigVersion < 8 {
		return nil
	}
	accounts := []basics.Address{b, c, d, poor}
	var acct, asset strings.Builder
	get := func(to *strings.Builder, args, what, convert string) {
		fmt.Fprintf(to, "%s; %s; itob; swap; %s; concat; concat; ", args, what, convert)
	}
	for i := 0; i <= len(accounts); i++ {
		for _, f := range []string{"AcctBalance", "AcctMinBalance", "AcctAuthAddr", "AcctTotalNumUint", "AcctTotalNumByteSlice",
			"AcctTotalExtraAppPages", "AcctTotalAppsCreated", "AcctTotalAppsOptedIn", "AcctTotalAssetsCreated", "AcctTotalAssets"} {
			convert := "itob"
			if f == "AcctAuthAddr" {
				convert = `byte ""; concat`
			}
			get(&acct, fmt.Sprintf("txna Accounts %d", i), "acct_params_get "+f, convert)
		}
		for id := 0; id < 3; id++ {
			at := fmt.Sprintf("txna Accounts %d; txna Assets %d", i, id)
			get(&asset, at, "asset_holding_get AssetBalance", "itob")
			get(&asset, at, "asset_holding_get AssetFrozen", "itob")
		}
	}
	for id := 0; id < 2; id++ {
		at := fmt.Sprintf("txna Assets %d", id)
		get(&asset, at, "asset_params_get AssetTotal", "itob")
		for _, f := range []string{"AssetManager", "AssetReserve", "AssetFreeze", "AssetClawback", "AssetUnitName"} {
			get(&asset, at, "asset_params_get "+f, `byte ""; concat`)
		}
	}
	probe := func(source string, assets ...basics.AssetIndex) txntest.Txn {
		return txntest.Txn{Type: "appl", Accounts: accounts, ForeignAssets: assets, ApprovalProgram: `byte ""; ` + source + "log; int 1", ClearStateProgram: "int 1", Note: "probe" + source[:15]}
	}
	return []txntest.Txn{probe(acct.String()), probe(asset.String(), w.x, w.y, w.z)}
}

// Random transactions, near enough to good ones for many to succeed.

func (w *world) axfer(rng *rand.Rand) txntest.Txn {
	id := pick(rng, w.x, w.x, w.x, w.y, w.y, w.z, 0, 999_999)
	return txntest.Txn{Type: "axfer", XferAsset: id,
		Sender:        pick(rng, a, b, c, d, poor),
		AssetAmount:   pick(rng, uint64(0), 0, 1, 5, 50, 101, 2000, math.MaxUint64),
		AssetReceiver: pick(rng, a, b, c, d, poor, none),
		AssetCloseTo:  pick(rng, none, none, none, a, b, c, poor),
		AssetSender:   pick(rng, none, none, none, none, a, b, c, poor),
	}
}

func (w *world) acfg(rng *rand.Rand) txntest.Txn {
	tx := txntest.Txn{Type: "acfg", ConfigAsset: pick(rng, 0, w.x, w.x, w.y, w.z, 999_999), Sender: pick(rng, a, a, a, b, poor)}
	if rng.Intn(3) > 0 {
		tx.AssetParams = basics.AssetParams{Total: pick(rng, uint64(0), 10, 1000, math.MaxUint64), Decimals: pick(rng, uint32(0), 2, 19, 20),
			DefaultFrozen: rng.Intn(3) == 0, UnitName: pick(rng, "", "unit", "123456789"), AssetName: pick(rng, "", "name", strings.Repeat("n", 33)),
			URL: pick(rng, "", "url", strings.Repeat("u", 97)), Manager: pick(rng, none, a, b), Reserve: pick(rng, none, a, b),
			Freeze: pick(rng, none, a, b), Clawback: pick(rng, none, a, b)}
		if rng.Intn(3) > 0 {
			tx.AssetParams.Decimals, tx.AssetParams.UnitName, tx.AssetParams.AssetName, tx.AssetParams.URL = 0, "u", "n", ""
		}
	}
	return tx
}

func (w *world) afrz(rng *rand.Rand) txntest.Txn {
	return txntest.Txn{Type: "afrz", FreezeAsset: pick(rng, 0, w.x, w.x, w.x, w.y, w.z, w.z, 999_999),
		Sender: pick(rng, a, c, c, c), FreezeAccount: pick(rng, none, a, b, c, d, poor), AssetFrozen: rng.Intn(2) == 0}
}

func (w *world) keyreg(rng *rand.Rand) txntest.Txn {
	tx := txntest.Txn{Type: "keyreg", Sender: pick(rng, a, online, poor), Nonparticipation: rng.Intn(4) == 0}
	if rng.Intn(4) > 0 {
		tx.VotePK = crypto.OneTimeSignatureVerifier{byte(rng.Intn(5))}
		tx.SelectionPK = crypto.VRFVerifier{byte(rng.Intn(5))}
		tx.StateProofPK = merklesignature.Commitment{byte(rng.Intn(3))}
		tx.VoteFirst = pick(rng, basics.Round(0), 1, 4, 5, 6, 50)
		tx.VoteLast = pick(rng, basics.Round(1), 3, 4, 5, 1000, 1000, 1000, 1<<30)
		tx.VoteKeyDilution = pick(rng, uint64(0), 1, 100, 100, 100)
		if rng.Intn(4) == 0 {
			tx.Fee = 2_000_000
		}
	}
	return tx
}

func (w *world) pay(rng *rand.Rand) txntest.Txn {
	return txntest.Txn{Type: "pay", Sender: pick(rng, a, b, c, d, poor, poor, poor, online, sink),
		Receiver:         pick(rng, none, a, b, poor, poor, sink, stranger, pool),
		Amount:           pick(rng, uint64(0), 1, 40_000, 100_000, 1_000_000_000, math.MaxUint64),
		CloseRemainderTo: pick(rng, none, none, none, a, b, sink, stranger, poor),
		RekeyTo:          pick(rng, none, none, none, none, b, poor)}
}

func (w *world) appl(rng *rand.Rand) txntest.Txn {
	tx := txntest.Txn{Type: "appl", ApplicationID: pick(rng, 0, 0, w.app, w.app, w.app, w.app, w.app2, 999_999),
		Sender: pick(rng, a, a, b, c, d, poor), OnCompletion: transactions.OnCompletion(rng.Intn(6))}
	switch rng.Intn(6) {
	case 0:
		tx.ApplicationArgs = [][]byte{[]byte("reject")}
	case 1:
		tx.ApplicationArgs = [][]byte{[]byte("err")}
	case 2:
		tx.ApplicationArgs = [][]byte{[]byte(pick(rng, "lput", "gput")), []byte(pick(rng, "k", "k2", "", strings.Repeat("k", 65))), []byte(pick(rng, "v", "", strings.Repeat("v", 120)))}
	case 3:
		tx.ApplicationArgs = [][]byte{[]byte("gdel"), []byte(pick(rng, "k", "k2"))}
	}
	if tx.ApplicationID == 0 || tx.OnCompletion == transactions.UpdateApplicationOC {
		programs := []any{"int 1", "int 1", "int 1", "int 0", "#pragma version 1\nint 1", "#pragma version 5\nint 1", "#pragma version 6\nint 1",
			[]byte{}, []byte{5}, []byte{200, 1}, []byte{0x02, 0xff}}
		if rng.Intn(4) == 0 {
			programs = []any{bigProgram(w, 900), bigProgram(w, 1024), bigProgram(w, 1025), bigProgram(w, 2048), bigProgram(w, 2500), bigProgram(w, 8000)}
		}
		tx.ApprovalProgram, tx.ClearStateProgram = pick(rng, programs...), pick(rng, programs...)
	}
	if rng.Intn(3) == 0 {
		n := func() uint64 { return pick(rng, uint64(0), 1, 3, 16, 17, 64, 65) }
		tx.GlobalStateSchema = basics.StateSchema{NumUint: n(), NumByteSlice: n()}
		if tx.ApplicationID == 0 {
			tx.LocalStateSchema = basics.StateSchema{NumUint: n(), NumByteSlice: n()}
		}
	}
	if rng.Intn(4) == 0 {
		tx.ExtraProgramPages = uint32(rng.Intn(5))
	}
	return tx
}

func bigProgram(w *world, size int) []byte {
	program := []byte{byte(min(w.params.LogicSigVersion, 10)), 0x20, 1, 1} // intcblock 1
	for len(program) < size-1 {
		program = append(program, 0x22, 0x48) // intc_0; pop
	}
	return append(program[:size-1], 0x22)
}

func (w *world) transactions() {
	rng := rand.New(rand.NewSource(1))
	kinds := []struct {
		name string
		make func(*rand.Rand) txntest.Txn
	}{{"axfer", w.axfer}, {"acfg", w.acfg}, {"afrz", w.afrz}, {"keyreg", w.keyreg}, {"pay", w.pay}, {"appl", w.appl}}
	if !w.params.Application {
		kinds = kinds[:len(kinds)-1]
	}
	for _, kind := range kinds {
		for i := 0; i < random; i++ {
			w.simulate(fmt.Sprintf("%s-%d", kind.name, i), append([]txntest.Txn{kind.make(rng)}, w.probes()...))
		}
	}
	for i := 0; i < 2*random; i++ {
		var group []txntest.Txn
		for n := 2 + rng.Intn(3); n > 0; n-- {
			group = append(group, pick(rng, kinds...).make(rng))
		}
		w.simulate(fmt.Sprintf("group-%d", i), append(group, w.probes()...))
	}

	axfer := func(from basics.Address, id basics.AssetIndex, amount uint64, to, closeTo basics.Address) txntest.Txn {
		return txntest.Txn{Type: "axfer", Sender: from, XferAsset: id, AssetAmount: amount, AssetReceiver: to, AssetCloseTo: closeTo}
	}
	call := func(from basics.Address, id basics.AppIndex, on transactions.OnCompletion, args ...string) txntest.Txn {
		return *(&txntest.Txn{Type: "appl", Sender: from, ApplicationID: id, OnCompletion: on}).Args(args...)
	}
	created := func(at int) basics.AppIndex { return basics.AppIndex(w.next + uint64(at)) }
	one := []byte{2, 0x20, 1, 1, 0x22}
	// long is a program of n bytes, all but nine of them one constant.
	long := func(n int) []byte {
		size := binary.AppendUvarint(nil, uint64(n-9))
		return slices.Concat([]byte{2, 0x26, 1}, size, make([]byte, n-9), one[1:])
	}
	update := func(approval, clear []byte) txntest.Txn {
		return txntest.Txn{Type: "appl", ApplicationID: w.app, OnCompletion: transactions.UpdateApplicationOC, ApprovalProgram: approval, ClearStateProgram: clear}
	}
	current := []byte{byte(w.params.LogicSigVersion), 0x81, 1} // pushint 1
	fund := txntest.Txn{Type: "pay", Receiver: poor, Amount: 5_000_000}
	poorCreates := txntest.Txn{Type: "appl", Sender: poor, GlobalStateSchema: basics.StateSchema{NumUint: 1}, ExtraProgramPages: 1}
	poorCloses := txntest.Txn{Type: "pay", Sender: poor, CloseRemainderTo: a}
	for _, s := range []struct {
		name  string
		group []txntest.Txn
	}{
		{"collect-and-destroy", []txntest.Txn{axfer(b, w.x, 0, a, a), {Type: "axfer", Sender: d, XferAsset: w.x, AssetAmount: 50, AssetSender: c, AssetReceiver: a},
			{Type: "acfg", ConfigAsset: w.x}, axfer(b, w.x, 0, b, none), axfer(c, w.x, 0, a, a)}},
		{"close-frozen", []txntest.Txn{axfer(c, w.x, 0, a, a)}},
		{"close-frozen-to-other", []txntest.Txn{axfer(c, w.x, 0, b, b)}},
		{"close-by-clawback", []txntest.Txn{{Type: "axfer", Sender: d, XferAsset: w.x, AssetSender: b, AssetReceiver: a, AssetCloseTo: a}}},
		{"close-to-self", []txntest.Txn{axfer(b, w.x, 0, b, b)}},
		{"close-to-self-empty", []txntest.Txn{axfer(d, w.x, 0, d, d)}},
		{"close-only", []txntest.Txn{poorCloses}},
		{"close-to-stranger", []txntest.Txn{axfer(b, w.x, 1, a, stranger)}},
		{"creator-closes", []txntest.Txn{axfer(a, w.x, 0, b, b)}},
		{"close-to-frozen", []txntest.Txn{axfer(b, w.x, 0, a, c)}},
		{"create-destroy", []txntest.Txn{{Type: "acfg", AssetParams: basics.AssetParams{Total: 3, Manager: a}}, {Type: "acfg", ConfigAsset: basics.AssetIndex(w.next)}}},
		{"overflowing-holding", []txntest.Txn{{Type: "acfg", AssetParams: basics.AssetParams{Total: math.MaxUint64, Manager: a}},
			axfer(b, basics.AssetIndex(w.next), 0, b, none), axfer(a, basics.AssetIndex(w.next), math.MaxUint64, b, none), axfer(b, basics.AssetIndex(w.next), 1, b, none)}},
		{"creator-of-app-closes", []txntest.Txn{fund, poorCreates, poorCloses}},
		{"app-deleted-then-closes", []txntest.Txn{fund, poorCreates, call(poor, created(1), transactions.DeleteApplicationOC), poorCloses}},
		{"opt-in-twice", []txntest.Txn{call(d, w.app, transactions.OptInOC), call(d, w.app, transactions.OptInOC)}},
		{"opt-in-close-clear", []txntest.Txn{call(d, w.app, transactions.OptInOC), call(d, w.app, transactions.CloseOutOC), call(d, w.app, transactions.ClearStateOC)}},
		{"delete-then-use", []txntest.Txn{call(a, w.app, transactions.DeleteApplicationOC), call(b, w.app, transactions.ClearStateOC), call(c, w.app, transactions.CloseOutOC), call(a, w.app, transactions.NoOpOC)}},
		{"delete-then-opt-in", []txntest.Txn{call(a, w.app, transactions.DeleteApplicationOC), call(d, w.app, transactions.OptInOC)}},
		{"clear-rejects", []txntest.Txn{call(b, w.app, transactions.ClearStateOC, "x")}},
		{"clear-errs", []txntest.Txn{call(b, w.app, transactions.ClearStateOC, "err")}},
		{"clear-rewrites", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "lput", "k", "w"), call(b, w.app, transactions.ClearStateOC)}},
		{"update-long-approval", []txntest.Txn{update(long(2049), one)}},
		{"update-long-clear", []txntest.Txn{update(one, long(2049))}},
		{"update-long-together", []txntest.Txn{update(one, long(2047))}},
		{"keyreg-too-early", []txntest.Txn{{Type: "keyreg", Sender: online, VotePK: crypto.OneTimeSignatureVerifier{1}, SelectionPK: crypto.VRFVerifier{1},
			StateProofPK: merklesignature.Commitment{1}, VoteFirst: 400, VoteLast: 1000, VoteKeyDilution: 10}}},
		{"put-same", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "lput", "k", "v"), call(b, w.app, transactions.NoOpOC, "gput", "k", "v")}},
		{"put-back", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "back")}},
		{"put-then-gone", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "gone")}},
		{"reject-version-ahead", []txntest.Txn{update(current, current), call(b, w.app, transactions.NoOpOC)}},
		{"reject-version-reached", []txntest.Txn{update(current, current), call(b, w.app, transactions.NoOpOC)}},
		{"reject-version-on-clear", []txntest.Txn{update(current, current), call(b, w.app, transactions.ClearStateOC)}},
		{"reject-version-on-update", []txntest.Txn{update(current, current), update(current, current)}},
		{"pay-nothing-to-zero", []txntest.Txn{{Type: "pay"}}},
		{"pay-little-to-zero", []txntest.Txn{{Type: "pay", Amount: 1}}},
		{"pay-nothing-to-stranger", []txntest.Txn{{Type: "pay", Receiver: stranger}}},
		{"over-local-schema", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "lput", "k", "w"), call(b, w.app, transactions.NoOpOC, "lput", "j", "w")}},
		{"over-global-schema", []txntest.Txn{call(b, w.app, transactions.NoOpOC, "gput", "i", "w"), call(b, w.app, transactions.NoOpOC, "gput", "j", "w")}},
		{"too-many-assets", []txntest.Txn{fund, axfer(poor, w.x, 0, poor, none), axfer(poor, w.y, 0, poor, none), poorCloses}},
		{"heartbeat-unchallenged", []txntest.Txn{{Type: "hb", Fee: 0, HbAddress: online, HbVoteID: crypto.OneTimeSignatureVerifier{1}, HbKeyDilution: 100, HbSeed: [32]byte{1},
			HbProof: crypto.HeartbeatProof{Sig: [64]byte{1}}}}},
		{"heartbeat-paid", []txntest.Txn{{Type: "hb", HbAddress: online, HbVoteID: crypto.OneTimeSignatureVerifier{1}, HbKeyDilution: 100, HbSeed: [32]byte{1},
			HbProof: crypto.HeartbeatProof{Sig: [64]byte{1}}}}},
		{"heartbeat-offline", []txntest.Txn{{Type: "hb", Fee: 0, HbAddress: a, HbVoteID: crypto.OneTimeSignatureVerifier{1}, HbKeyDilution: 100, HbSeed: [32]byte{1},
			HbProof: crypto.HeartbeatProof{Sig: [64]byte{1}}}}},
	} {
		if s.group[len(s.group)-1].Type == "appl" && !w.params.Application {
			continue
		}
		// The group updates the application to version 1 first.
		w.rejectVersion = 0
		if s.name == "reject-version-ahead" {
			w.rejectVersion = 2
		} else if strings.HasPrefix(s.name, "reject-version") {
			w.rejectVersion = 1
		}
		w.simulate(s.name, append(s.group, w.probes()...))
	}
}

// created simulates the creation of an application whose approval program is
// body. The application holds Algos, and references what most bodies need.
func (w *world) created(name, body string) (failure string) {
	if w.params.LogicSigVersion < 5 {
		return "no inner transactions"
	}
	id := basics.AppIndex(w.next + 1)
	create := txntest.Txn{Type: "appl", FirstValid: 4, ApprovalProgram: body, ClearStateProgram: "int 1", ExtraProgramPages: 1,
		Accounts: []basics.Address{b, c}, ForeignAssets: []basics.AssetIndex{w.x, w.y}, ForeignApps: []basics.AppIndex{w.app},
		GlobalStateSchema: basics.StateSchema{NumByteSlice: 2, NumUint: 2}}
	if w.params.LogicSigVersion >= 8 {
		create.Boxes = []transactions.BoxRef{{Name: []byte("b")}, {Name: []byte("\x00\xff")}, {Index: 1, Name: []byte("one")}}
	}
	return w.simulate(name, []txntest.Txn{{Type: "pay", Receiver: id.Address(), Amount: 3_000_000}, create})
}

func (w *world) programs() {
	inner := func(fields ...string) string {
		var s strings.Builder
		s.WriteString("itxn_begin; ")
		for i := 0; i < len(fields); i += 2 {
			fmt.Fprintf(&s, "%s; itxn_field %s; ", fields[i+1], fields[i])
		}
		return s.String() + "itxn_submit; "
	}
	self := "global CurrentApplicationAddress"
	acct := func(at basics.Address) string { return "addr " + at.String() }
	id := func(n any) string { return fmt.Sprintf("int %d", n) }
	closeSelf := inner("TypeEnum", "int pay", "CloseRemainderTo", acct(b))
	optIn := func(asset basics.AssetIndex) string {
		return inner("TypeEnum", "int axfer", "XferAsset", id(asset), "AssetReceiver", self)
	}
	createAsset := inner("TypeEnum", "int acfg", "ConfigAssetTotal", "int 10", "ConfigAssetManager", self, "ConfigAssetFreeze", self, "ConfigAssetClawback", self)
	made := "itxn CreatedAssetID"
	programCall := func(source string) string {
		ops, err := logic.AssembleStringWithVersion(lines(source), min(w.params.LogicSigVersion, 10))
		if err != nil {
			return "byte 0x0581"
		}
		return fmt.Sprintf("byte 0x%x", ops.Program)
	}
	createApp := func(source string, more ...string) string {
		return inner(append([]string{"TypeEnum", "int appl", "ApprovalProgram", programCall(source), "ClearStateProgram", programCall("int 1")}, more...)...)
	}
	b1 := `byte "b"`
	for _, s := range []struct{ name, body string }{
		// Boxes.
		{"box-create-put-get", `box_create|b1; int 10; box_create; assert; b1; byte 0x01020304050607080910; box_put; b1; box_get; assert; log; b1; box_len; assert; itob; log; int 1`},
		{"box-create-again", `b1; int 10; box_create; assert; b1; int 10; box_create; !`},
		{"box-create-other-size", `b1; int 10; box_create; assert; b1; int 11; box_create`},
		{"box-put-wrong-size", `b1; int 10; box_create; assert; b1; byte "123"; box_put; int 1`},
		{"box-put-new", `b1; byte "123"; box_put; b1; box_del; b1; box_del; !; &&`},
		{"box-put-after-del", `b1; byte "123"; box_put; b1; box_del; pop; b1; byte "1234"; box_put; int 1`},
		{"box-kept-close", b1 + `; byte "123"; box_put; ` + closeSelf + "int 1"},
		{"box-del-close", b1 + `; byte "123"; box_put; ` + closeSelf + "int 1"},
		{"box-other-name", `byte 0x00ff; int 10; box_create`},
		{"box-unnamed", `byte "zz"; int 10; box_create`},
		{"box-unnamed-long", `byte 0x00010203ff; int 3000; box_create`},
		{"box-unnamed-many", strings.Repeat(`global LatestTimestamp; itob; dup; pop; pop; `, 1) + `byte "k1"; int 3000; box_create; byte "k2"; int 3000; box_create; byte "k3"; int 3000; box_create; pop; pop; pop; byte "k1"; box_del; pop; byte "k2"; int 1000; box_resize; int 1`},
		{"box-over-budget", `b1; int 7000; box_create`},
		{"box-over-size", `b1; int 32769; box_create`},
		{"box-extract", `b1; int 10; box_create; pop; b1; int 2; int 8; box_extract; len; int 8; ==`},
		{"box-extract-beyond", `b1; int 10; box_create; pop; b1; int 3; int 8; box_extract; len`},
		{"box-extract-start-beyond", `b1; int 10; box_create; pop; b1; int 11; int 0; box_extract; len`},
		{"box-extract-overflow", `b1; int 10; box_create; pop; b1; int 18446744073709551615; int 2; box_extract; len`},
		{"box-extract-large", `b1; int 5000; box_create; pop; b1; int 0; int 4097; box_extract; len`},
		{"box-extract-missing", `byte 0x00ff; int 0; int 1; box_extract; len`},
		{"box-replace", `b1; int 10; box_create; pop; b1; int 9; byte "x"; box_replace; b1; box_get; pop; log; int 1`},
		{"box-replace-beyond", `b1; int 10; box_create; pop; b1; int 9; byte "xy"; box_replace; int 1`},
		{"box-replace-start-beyond", `b1; int 10; box_create; pop; b1; int 11; byte ""; box_replace; int 1`},
		{"box-replace-missing", `byte 0x00ff; int 0; byte "x"; box_replace; int 1`},
		{"box-resize-grow", `b1; byte "1234"; box_put; b1; int 7; box_resize; b1; box_get; pop; log; int 1`},
		{"box-resize-shrink", `b1; byte "1234"; box_put; b1; int 2; box_resize; b1; box_get; pop; log; int 1`},
		{"box-resize-large", `b1; byte "1234"; box_put; b1; int 32769; box_resize; int 1`},
		{"box-resize-missing", `byte 0x00ff; int 7; box_resize; int 1`},
		{"box-splice-shorter", `b1; byte "0123456789"; box_put; b1; int 2; int 5; byte "xy"; box_splice; b1; box_get; pop; log; int 1`},
		{"box-splice-longer", `b1; byte "0123456789"; box_put; b1; int 2; int 1; byte "wxyz"; box_splice; b1; box_get; pop; log; int 1`},
		{"box-splice-to-end", `b1; byte "0123456789"; box_put; b1; int 8; int 2; byte "xy"; box_splice; b1; box_get; pop; log; int 1`},
		{"box-splice-too-long", `b1; byte "0123456789"; box_put; b1; int 8; int 0; byte "xyz"; box_splice; int 1`},
		{"box-splice-start-beyond", `b1; byte "0123456789"; box_put; b1; int 11; int 0; byte ""; box_splice; int 1`},
		{"box-splice-end-beyond", `b1; byte "0123456789"; box_put; b1; int 9; int 2; byte ""; box_splice; int 1`},
		{"box-splice-overflow", `b1; byte "0123456789"; box_put; b1; int 9; int 18446744073709551615; byte ""; box_splice; int 1`},
		{"box-splice-missing", `byte 0x00ff; int 0; int 0; byte ""; box_splice; int 1`},
		// Inner transactions.
		{"inner-pay", inner("TypeEnum", "int pay", "Receiver", acct(b), "Amount", "int 5") + "itxn Amount; int 5; =="},
		{"inner-pay-stranger", inner("TypeEnum", "int pay", "Receiver", acct(stranger), "Amount", "int 100000") + "int 1"},
		{"inner-pay-below-min", inner("TypeEnum", "int pay", "Receiver", acct(b), "Amount", "int 2950000") + "int 1"},
		{"inner-pay-overspend", inner("TypeEnum", "int pay", "Receiver", acct(b), "Amount", "int 5000000") + "int 1"},
		{"inner-pay-fee-short", inner("TypeEnum", "int pay", "Receiver", acct(b), "Fee", "int 0") + strings.Repeat(inner("TypeEnum", "int pay", "Fee", "int 0"), 9) + "int 1"},
		{"inner-close", closeSelf + "int 1"},
		{"inner-close-with-asset", optIn(w.x) + closeSelf + "int 1"},
		{"inner-close-as-creator", createAsset + closeSelf + "int 1"},
		{"inner-close-with-app", createApp("int 1") + closeSelf + "int 1"},
		{"inner-other-sender", inner("TypeEnum", "int pay", "Sender", acct(b)) + "int 1"},
		{"inner-rekey", inner("TypeEnum", "int pay", "RekeyTo", acct(b)) + closeSelf + "int 1"},
		{"inner-rekey-back", inner("TypeEnum", "int pay", "RekeyTo", self) + closeSelf + "int 1"},
		{"inner-group", strings.Replace(inner("TypeEnum", "int pay", "Amount", "int 1")+inner("TypeEnum", "int axfer", "XferAsset", id(w.x), "AssetReceiver", self), "itxn_submit; itxn_begin", "itxn_next", 1) + "gitxn 1 XferAsset"},
		{"inner-too-many", strings.Repeat(inner("TypeEnum", "int pay"), 33) + "int 1"},
		{"inner-axfer-in-and-out", optIn(w.x) + inner("TypeEnum", "int axfer", "XferAsset", id(w.x), "AssetCloseTo", acct(a)) + "int 1"},
		{"inner-axfer-unnamed", optIn(w.z) + "int 1"},
		{"inner-axfer-not-opted-in", inner("TypeEnum", "int axfer", "XferAsset", id(w.x), "AssetReceiver", acct(b), "AssetAmount", "int 1") + "int 1"},
		{"inner-acfg-roundtrip", createAsset + inner("TypeEnum", "int acfg", "ConfigAsset", made) + "int 1"},
		{"inner-acfg-drops-roles", createAsset + inner("TypeEnum", "int acfg", "ConfigAsset", made, "ConfigAssetManager", self) + "int 1; return"},
		{"inner-acfg-drops-roles-seen", createAsset + "itxn CreatedAssetID; store 1; " + inner("TypeEnum", "int acfg", "ConfigAsset", "load 1", "ConfigAssetManager", self) +
			"load 1; asset_params_get AssetFreeze; pop; log; load 1; asset_params_get AssetManager; pop; log; int 1"},
		{"inner-acfg-freeze", createAsset + inner("TypeEnum", "int afrz", "FreezeAsset", made, "FreezeAssetAccount", self, "FreezeAssetFrozen", "int 1") + "int 1"},
		{"inner-acfg-other-manager", inner("TypeEnum", "int acfg", "ConfigAsset", id(w.x)) + "int 1"},
		{"inner-acfg-destroy-held", createAsset + inner("TypeEnum", "int axfer", "XferAsset", made, "AssetReceiver", acct(b), "AssetAmount", "int 1") + "int 1"},
		{"inner-afrz-not-allowed", inner("TypeEnum", "int afrz", "FreezeAsset", id(w.x), "FreezeAssetAccount", acct(b), "FreezeAssetFrozen", "int 1") + "int 1"},
		{"inner-keyreg", inner("TypeEnum", "int keyreg", "Nonparticipation", "int 1") + "int 1"},
		{"inner-keyreg-online", inner("TypeEnum", "int keyreg", "VotePK", "int 32; bzero; int 0; int 1; setbyte", "SelectionPK", "int 32; bzero; int 0; int 1; setbyte", "StateProofPK", "int 64; bzero; int 0; int 1; setbyte",
			"VoteFirst", "int 1", "VoteLast", "int 1000", "VoteKeyDilution", "int 10") + "int 1"},
		{"inner-create-app", createApp(`byte "from inside"; log; int 1`) + "itxn LastLog; log; itxn CreatedApplicationID"},
		{"inner-create-app-schema", createApp(`byte "k"; int 1; app_global_put; int 1`, "GlobalNumUint", "int 1", "GlobalNumByteSlice", "int 2", "LocalNumUint", "int 3", "LocalNumByteSlice", "int 4", "ExtraProgramPages", "int 1") + "int 1"},
		{"inner-create-app-rejects", createApp("int 0") + "int 1"},
		{"inner-create-app-errs", createAsset + createApp(createAsset+createApp("int 1")+"err") + "int 1"},
		{"inner-create-app-fails-late", strings.Replace(createApp(createApp("int 1", "OnCompletion", "int OptIn")+"int 1")+inner("TypeEnum", "int pay", "Amount", "int 90000000", "Receiver", acct(b)), "itxn_submit; itxn_begin", "itxn_next", 1) + "int 1"},
		{"inner-create-app-opts-in", createApp("int 1", "OnCompletion", "int OptIn") + "int 1"},
		{"inner-create-app-deletes", createApp("int 1", "OnCompletion", "int DeleteApplication") + "int 1"},
		{"inner-create-app-updates", createApp("int 1", "OnCompletion", "int UpdateApplication") + "int 1"},
		{"inner-create-app-clears", createApp("int 1", "OnCompletion", "int ClearState") + "int 1"},
		{"inner-create-app-version", createApp("#pragma version 3\nint 1") + "int 1"},
		{"inner-call", inner("TypeEnum", "int appl", "ApplicationID", id(w.app)) + "int 1"},
		{"inner-call-opt-in", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "OnCompletion", "int OptIn", "ApplicationArgs", `byte "lput"`, "ApplicationArgs", `byte "k"`, "ApplicationArgs", `byte "v"`) +
			inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "OnCompletion", "int ClearState") + "int 1"},
		{"inner-call-clear-not-opted-in", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "OnCompletion", "int ClearState") + "int 1"},
		{"inner-call-close-not-opted-in", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "OnCompletion", "int CloseOut") + "int 1"},
		{"inner-call-gput", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "ApplicationArgs", `byte "gput"`, "ApplicationArgs", `byte "new"`, "ApplicationArgs", `byte "v"`) + "int 1"},
		{"inner-call-err", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "ApplicationArgs", `byte "err"`) + "int 1"},
		{"inner-call-unnamed", inner("TypeEnum", "int appl", "ApplicationID", id(w.app2)) + "int 1"},
		{"inner-call-missing", inner("TypeEnum", "int appl", "ApplicationID", "int 999999") + "int 1"},
		{"inner-call-self", inner("TypeEnum", "int appl", "ApplicationID", "global CurrentApplicationID") + "int 1"},
		{"inner-call-resources", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "Accounts", acct(c), "Assets", id(w.y), "Applications", id(w.app)) + "int 1"},
		{"inner-call-reject-version", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "RejectVersion", "int 1") + "int 1"},
		{"inner-call-delete", inner("TypeEnum", "int appl", "ApplicationID", id(w.app), "OnCompletion", "int DeleteApplication") + "txna Applications 1; app_params_get AppCreator; !; assert; pop; int 1"},
		{"inner-type-twice", inner("TypeEnum", "int pay", "Type", `byte "axfer"`, "XferAsset", id(w.x)) + "itxn TypeEnum; itob; log; int 1"},
		{"inner-program-and-pages", inner("TypeEnum", "int appl", "ApprovalProgram", "byte 0x0a81", "ApprovalProgramPages", "byte 0x01", "ClearStateProgram", "byte 0x0a8101") + "int 1"},
		{"inner-pages-too-long", inner("TypeEnum", "int appl", "ApprovalProgramPages", "int 4096; bzero", "ApprovalProgramPages", "int 4096; bzero", "ApprovalProgramPages", "int 4096; bzero",
			"ApprovalProgramPages", "int 4096; bzero", "ApprovalProgramPages", "int 4096; bzero") + "int 1"},
		{"inner-note-of-int", inner("TypeEnum", "int pay", "Note", "int 1") + "int 1"},
		{"inner-pages", inner("TypeEnum", "int appl", "ApprovalProgramPages", "byte 0x0a", "ApprovalProgramPages", "byte 0x8101", "ClearStateProgramPages", "byte 0x0a81", "ClearStateProgramPages", "byte 0x01") + "int 1"},
		// Unnamed resources.
		{"unnamed-account", acct(d) + "; balance"},
		{"unnamed-accounts", acct(d) + "; min_balance; " + acct(poor) + "; balance; pop; pop; " + acct(online) + "; acct_params_get AcctBalance; pop"},
		{"unnamed-asset", id(w.z) + "; asset_params_get AssetTotal; pop"},
		{"unnamed-app", id(w.app2) + "; app_params_get AppCreator; pop; len"},
		{"unnamed-holding", acct(d) + "; " + id(w.z) + "; asset_holding_get AssetBalance; pop; pop; int 1"},
		{"unnamed-holding-of-named", acct(b) + "; " + id(w.x) + "; asset_holding_get AssetBalance; pop"},
		{"unnamed-local", acct(d) + "; " + id(w.app2) + `; byte "k"; app_local_get_ex; pop; pop; int 1`},
		{"unnamed-local-of-named", acct(b) + "; " + id(w.app) + `; byte "k"; app_local_get_ex; assert; len`},
		{"unnamed-opted-in", acct(d) + "; " + id(w.app2) + "; app_opted_in; !"},
		{"unnamed-app-account", fmt.Sprintf("addr %s", w.app2.Address()) + "; balance; !"},
		{"unnamed-many", strings.Join(manyAccounts(20), "") + "int 1"},
		{"unnamed-too-many", strings.Join(manyAccounts(130), "") + "int 1"},
		{"unnamed-assets", strings.Join(manyAssets(130), "") + "int 1"},
		{"unnamed-apps", strings.Join(manyApps(130), "") + "int 1"},
		{"foreign-box-read", id(w.app) + `; byte "one"; app_box_get; pop; len`},
		{"foreign-box-write", id(w.app) + `; byte "one"; byte "x"; app_box_put; int 1`},
		{"mixed-order-locals", `txn Sender; byte "k"; int 1; app_local_put; int 1`},
	} {
		body := strings.TrimPrefix(s.body, "box_create|")
		w.created(s.name, strings.ReplaceAll(body, "b1; ", b1+"; "))
	}
}

// names lists the fields of an opcode.
func names[F interface {
	~int
	String() string
}]() (out []string) {
	for f := F(0); !strings.HasPrefix(f.String(), "invalid"); f++ {
		out = append(out, f.String())
	}
	return
}

// reads logs every field the global, block and *_params_get opcodes have, and
// uses the app_box opcodes on the application's own boxes.
func (w *world) reads() {
	value := func(name, get string) {
		if w.created(name, get+"; itob; log; int 1") == "does not assemble" {
			w.created(name, get+"; log; int 1")
		}
	}
	for _, field := range logic.GlobalFieldNames {
		value("global "+field, "global "+field)
	}
	for _, field := range names[logic.BlockField]() {
		value("block "+field, "int 2; block "+field)
	}
	for _, round := range []string{"int 0", "int 1", "int 4", "int 18446744073709551615"} {
		value("block of "+round, round+"; block BlkTimestamp")
	}
	for _, field := range names[logic.AppParamsField]() {
		value("app "+field, fmt.Sprintf("int %d; app_params_get %s; assert", w.app, field))
	}
	for _, field := range names[logic.AssetParamsField]() {
		value("asset "+field, fmt.Sprintf("int %d; asset_params_get %s; assert", w.x, field))
	}
	for _, field := range names[logic.AcctParamsField]() {
		value("account "+field, fmt.Sprintf("addr %s; acct_params_get %s; assert", b, field))
	}
	for _, at := range []string{"0", "1", "2"} {
		value("gaid "+at, "gaid "+at)
	}
	own := `global CurrentApplicationID; byte "b"; `
	made := own + "int 10; app_box_create; pop; "
	for _, s := range []struct{ name, body string }{
		{"app-box-len", made + own + "app_box_len; assert; itob; log; " + own + "app_box_del; pop; " + own + "app_box_len; !; assert; !"},
		{"app-box-extract", own + `byte "0123456789"; app_box_put; ` + own + "int 2; int 5; app_box_extract; log; int 1"},
		{"app-box-extract-beyond", made + own + "int 2; int 9; app_box_extract; log; int 1"},
		{"app-box-splice", own + `byte "0123456789"; app_box_put; ` + own + `int 2; int 5; byte "xy"; app_box_splice; ` + own + "app_box_get; assert; log; int 1"},
		{"app-box-replace", made + own + `int 9; byte "x"; app_box_replace; ` + own + "app_box_get; assert; log; int 1"},
		{"app-box-resize", made + own + "int 3; app_box_resize; " + own + "app_box_get; assert; log; int 1"},
	} {
		w.created(s.name, s.body)
	}
}

// checks creates and updates applications with programs that go's static check
// rejects or has to walk.
func (w *world) checks() {
	if !w.params.Application {
		return
	}
	v := byte(w.params.LogicSigVersion)
	repeat := func(version byte, n int, ops ...byte) []byte {
		program := []byte{version, 0x20, 1, 1} // intcblock 1
		for i := 0; i < n; i++ {
			program = append(program, ops...)
		}
		return append(program, 0x22)
	}
	sha := []byte{0x26, 1, 1, 'x', 0x28, 0x01, 0x48} // bytecblock "x"; bytec_0; sha256; pop
	push := func(version byte, ops ...byte) []byte { return append([]byte{version}, append(ops, 0x81, 1)...) }
	programs := map[string][]byte{
		"newest":             push(v),
		"beyond protocol":    push(v + 1),
		"beyond node":        push(200),
		"version 0":          push(0),
		"version 1":          push(1),
		"no program":         {},
		"cut version":        {0x80},
		"cut push":           {v, 0x81},
		"unknown opcode":     push(v, 0xff),
		"too new opcode":     push(2, 0x81, 1),
		"dead opcode":        push(v, 0x81, 1, 0x43, 0xfe),
		"v3 costly":          repeat(3, 20, sha...),
		"v3 too costly":      repeat(3, 200, sha...),
		"v4 costly":          repeat(4, 200, sha...),
		"unknown field":      push(v, 0x31, 250, 0x48),
		"unknown global":     push(v, 0x32, 250, 0x48),
		"dead unknown field": push(v, 0x81, 1, 0x43, 0x31, 250),
		"dead unknown curve": push(v, 0x81, 1, 0x43, 0xe0, 9),
		"dead unknown ecdsa": push(v, 0x81, 1, 0x43, 0x05, 9),
		"dead unknown json":  push(v, 0x81, 1, 0x43, 0x5f, 9),
		"dead unknown b64":   push(v, 0x81, 1, 0x43, 0x5e, 9),
		"dead unknown mimc":  push(v, 0x81, 1, 0x43, 0xe6, 9),
		"dead arg":           push(v, 0x81, 1, 0x43, 0x2c, 0),
		"dead branch out":    push(v, 0x81, 1, 0x43, 0x42, 0x10, 0),
		"dead branch back":   push(v, 0x81, 1, 0x43, 0x42, 0xff, 0xfb),
		"branch to end":      {v, 0x81, 1, 0x42, 0, 0},
		"dead switch":        push(v, 0x81, 1, 0x43, 0x8d, 2, 0, 0),
		"dead bytecblock":    push(v, 0x81, 1, 0x43, 0x26, 2, 1),
		"dead pushints":      push(v, 0x81, 1, 0x43, 0x83, 200),
	}
	for _, name := range slices.Sorted(maps.Keys(programs)) {
		program := programs[name]
		one := []byte{program0(program), 0x81, 1}
		if len(program) < 2 || program[0] < 3 {
			one = []byte{program0(program), 0x20, 1, 1, 0x22}
		}
		calls := map[string]txntest.Txn{
			"create approval": {ApprovalProgram: program, ClearStateProgram: one},
			"create clear":    {ApprovalProgram: one, ClearStateProgram: program},
			"update approval": {ApplicationID: w.app, OnCompletion: transactions.UpdateApplicationOC, ApprovalProgram: program, ClearStateProgram: one},
			"update clear":    {ApplicationID: w.app, OnCompletion: transactions.UpdateApplicationOC, ApprovalProgram: one, ClearStateProgram: program},
		}
		for _, on := range slices.Sorted(maps.Keys(calls)) {
			call := calls[on]
			call.Type = "appl"
			w.simulate("check "+on+" "+name, []txntest.Txn{call})
		}
	}
	// Access lists are closed to programs from before shared resources.
	for _, version := range []byte{8, 9} {
		w.simulate(fmt.Sprintf("check access v%d", version), []txntest.Txn{{Type: "appl", ApprovalProgram: push(version), ClearStateProgram: push(version),
			Access: []transactions.ResourceRef{{Address: b}}}})
	}
}

func program0(program []byte) byte {
	if len(program) == 0 {
		return 3
	}
	return program[0]
}

func manyAccounts(n int) (out []string) {
	for i := 0; i < n; i++ {
		var at basics.Address
		binary.BigEndian.PutUint64(at[:], uint64(i+1))
		out = append(out, "addr "+at.String()+"; balance; pop; ")
	}
	return
}

func manyAssets(n int) (out []string) {
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("int %d; asset_params_get AssetTotal; pop; pop; ", 5000+i))
	}
	return
}

func manyApps(n int) (out []string) {
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("int %d; app_params_get AppCreator; pop; pop; ", 5000+i))
	}
	return
}

// innerFields sets every field an inner transaction has to values of every
// shape, alone and in a transaction of each type.
func (w *world) innerFields() {
	if w.params.LogicSigVersion < 5 {
		return
	}
	values := []string{"int 0", "int 1", "int 3", "int 100", fmt.Sprintf("int %d", w.x), fmt.Sprintf("int %d", w.app), "int 18446744073709551615",
		`byte ""`, `byte "pay"`, "byte 0x0a8101", "addr " + b.String(), "addr " + d.String(), "global CurrentApplicationAddress",
		"int 32; bzero", "int 33; bzero", "int 64; bzero", "int 97; bzero", "int 1025; bzero", "int 4096; bzero"}
	for i := logic.TxnField(0); i <= logic.RejectVersion; i++ {
		name := i.String()
		if _, err := logic.AssembleStringWithVersion("itxn_begin\nint 1\nitxn_field "+name, w.params.LogicSigVersion); err != nil &&
			!strings.Contains(err.Error(), "wanted type") {
			continue
		}
		for _, value := range values {
			start := "#pragma version " + strconv.Itoa(int(w.params.LogicSigVersion)) + "\n#pragma typetrack false\nitxn_begin; "
			field := value + "; itxn_field " + name + "; "
			// A value the field does not take needs no transaction.
			if w.created("inner "+name+" "+value, start+field+"int 1") != "" || i == logic.TypeEnum || i == logic.Type {
				continue
			}
			for _, kind := range []string{"pay", "keyreg", "acfg", "axfer", "afrz", "appl"} {
				extra := ""
				if kind == "appl" && i != logic.ApplicationID && !strings.Contains(name, "Program") {
					extra = fmt.Sprintf("int %d; itxn_field ApplicationID; ", w.app)
				}
				w.created("inner "+kind+" "+name+" "+value, start+"int "+kind+"; itxn_field TypeEnum; "+extra+field+"itxn_submit; int 1")
			}
		}
	}
}
