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

// apply-data-equal-oracle alters a transaction's ApplyData in one place after
// the other and prints whether go-algorand's `ApplyData.Equal`
// (`data/transactions/transaction.go`), by which `BlockEvaluator.transaction`
// accepts the recorded ApplyData of a block, still finds it equal.
//
// Output, one line per value: `<altered field> <equal to the first line's>
// <hex of a block holding the transaction with that ApplyData>`.
//
// The `dt` lines before them say which EvalDeltas of a wrong shape go decodes:
// `dt <decodes> <hex>`.
//
// Copy to ../go-algorand/cmd/apply-data-equal-oracle/, `make libsodium`, then
//
//	go run ./cmd/apply-data-equal-oracle | gzip -9n > \
//	  <algod-rust>/crates/core/algo-ledger/tests/fixtures/apply_data_equal_go.txt.gz
package main

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"sort"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/msgp/msgp"
)

func addr(b byte) (a basics.Address) {
	a[0], a[31] = b, b
	return
}

func deltas() basics.StateDelta {
	return basics.StateDelta{
		"set":     {Action: basics.SetBytesAction, Bytes: "\xff\x00"},
		"int":     {Action: basics.SetUintAction, Uint: 7},
		"\xfe":    {Action: basics.DeleteAction},
		"int\x00": {Action: basics.SetUintAction},
	}
}

func inner(tx transactions.Transaction, ad transactions.ApplyData) transactions.SignedTxnWithAD {
	return transactions.SignedTxnWithAD{SignedTxn: transactions.SignedTxn{Txn: tx}, ApplyData: ad}
}

// recorded is built anew for every alteration, which may then share nothing.
func recorded() transactions.ApplyData {
	header := transactions.Header{Sender: addr(9), Fee: basics.MicroAlgos{Raw: 1000}, FirstValid: 1, LastValid: 9, Note: []byte("n")}
	pay := transactions.Transaction{Type: protocol.PaymentTx, Header: header,
		PaymentTxnFields: transactions.PaymentTxnFields{Receiver: addr(3), Amount: basics.MicroAlgos{Raw: 5}, CloseRemainderTo: addr(4)}}
	heartbeat := transactions.Transaction{Type: protocol.HeartbeatTx, Header: header,
		HeartbeatTxnFields: &transactions.HeartbeatTxnFields{HbAddress: addr(5), HbKeyDilution: 3}}
	call := transactions.Transaction{Type: protocol.ApplicationCallTx, Header: header,
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApplicationID:   8,
			ApplicationArgs: [][]byte{{1}, {}},
			Accounts:        []basics.Address{addr(1), addr(2)},
			ForeignApps:     []basics.AppIndex{3},
			ForeignAssets:   []basics.AssetIndex{4},
			Boxes:           []transactions.BoxRef{{Index: 1, Name: []byte("b")}, {}},
			Access:          []transactions.ResourceRef{{Address: addr(6)}, {Asset: 5}},
			ApprovalProgram: []byte{8, 0x81, 1}, ClearStateProgram: []byte{8, 0x81, 1},
		}}
	nested := transactions.ApplyData{ApplicationID: 31, EvalDelta: transactions.EvalDelta{
		LocalDeltas: map[uint64]basics.StateDelta{1: deltas()},
		Logs:        []string{"inner"},
		InnerTxns:   []transactions.SignedTxnWithAD{inner(pay, transactions.ApplyData{ClosingAmount: basics.MicroAlgos{Raw: 3}})},
	}}
	return transactions.ApplyData{
		ClosingAmount: basics.MicroAlgos{Raw: 1}, AssetClosingAmount: 2,
		SenderRewards: basics.MicroAlgos{Raw: 3}, ReceiverRewards: basics.MicroAlgos{Raw: 4}, CloseRewards: basics.MicroAlgos{Raw: 5},
		ConfigAsset: 6, ApplicationID: 7,
		EvalDelta: transactions.EvalDelta{
			GlobalDelta: deltas(),
			LocalDeltas: map[uint64]basics.StateDelta{0: deltas(), 1: {}, 3: {"k": {Action: basics.DeleteAction}}},
			SharedAccts: []basics.Address{addr(1), addr(2)},
			Logs:        []string{"", "a\xff", "b"},
			InnerTxns:   []transactions.SignedTxnWithAD{inner(pay, transactions.ApplyData{}), inner(call, nested), inner(heartbeat, transactions.ApplyData{})},
		},
	}
}

// walk visits every alteration of v: alter(name, f) runs f, which changes v.
func walk(name string, v reflect.Value, alter func(string, func())) {
	set := func(what string, to reflect.Value) {
		alter(name+what, func() { v.Set(to) })
	}
	if !v.IsZero() {
		set("=0", reflect.Zero(v.Type()))
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() {
				walk(name+"."+f.Name, v.Field(i), alter)
			}
		}
	case reflect.Pointer:
		if v.IsNil() {
			set("=new", reflect.New(v.Type().Elem()))
		} else {
			walk(name, v.Elem(), alter)
		}
	case reflect.Bool:
		alter(name+"=not", func() { v.SetBool(!v.Bool()) })
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		alter(name+"+1", func() { v.SetUint(v.Uint() + 1) })
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		alter(name+"+1", func() { v.SetInt(v.Int() + 1) })
	case reflect.String:
		alter(name+"+x", func() { v.SetString(v.String() + "\xfa") })
	case reflect.Array:
		alter(name+"^1", func() { b := v.Index(v.Len() - 1); b.Set(reflect.ValueOf(byte(b.Uint() ^ 1)).Convert(b.Type())) })
	case reflect.Slice:
		alter(name+"+[]", func() { v.Set(reflect.Append(v, reflect.Zero(v.Type().Elem()))) })
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := 0; i < v.Len(); i++ {
			walk(fmt.Sprintf("%s[%d]", name, i), v.Index(i), alter)
		}
		if v.Len() > 1 {
			alter(name+"=swapped", func() { reflect.Swapper(v.Interface())(0, 1) })
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, key := range keys {
			at := fmt.Sprintf("%s[%q]", name, fmt.Sprint(key))
			alter(at+"=gone", func() { v.SetMapIndex(key, reflect.Value{}) })
			element := reflect.New(v.Type().Elem()).Elem()
			element.Set(v.MapIndex(key))
			walk(at, element, func(what string, f func()) {
				alter(what, func() {
					f()
					v.SetMapIndex(key, element)
				})
			})
		}
		alter(name+"+{}", func() {
			if v.IsNil() {
				v.Set(reflect.MakeMap(v.Type()))
			}
			v.SetMapIndex(reflect.Zero(v.Type().Key()), reflect.Zero(v.Type().Elem()))
		})
	}
}

func show(what string, equal bool, ad transactions.ApplyData) {
	block := bookkeeping.Block{BlockHeader: bookkeeping.BlockHeader{Round: 5}}
	block.Payset = transactions.Payset{{SignedTxnWithAD: transactions.SignedTxnWithAD{
		SignedTxn: transactions.SignedTxn{
			Sig: crypto.Signature{1},
			Txn: transactions.Transaction{Type: protocol.ApplicationCallTx, Header: transactions.Header{Sender: addr(1)},
				ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{ApplicationID: 8}},
		},
		ApplyData: ad,
	}}}
	enc := protocol.Encode(&block)
	var decoded bookkeeping.Block
	if protocol.Decode(enc, &decoded) != nil {
		return // A required field is gone.
	}
	fmt.Println(what, equal, hex.EncodeToString(enc))
}

// alteration makes the n-th alteration of ad and returns its name.
func alteration(ad *transactions.ApplyData, n int) (name string) {
	type done struct{}
	defer func() {
		if r := recover(); r != nil && r != (done{}) {
			panic(r)
		}
	}()
	walk("", reflect.ValueOf(ad).Elem(), func(what string, f func()) {
		if n == 0 {
			f()
			name = what
			panic(done{})
		}
		n--
	})
	return ""
}

func main() {
	shapes()
	show("-", true, recorded())
	for n := 0; ; n++ {
		ad := recorded()
		name := alteration(&ad, n)
		if name == "" {
			return
		}
		show(name, recorded().Equal(ad), ad)
	}
}

// shapes prints which of many EvalDeltas, one part of each of the wrong type,
// go decodes: `dt <decodes> <hex>`.
func shapes() {
	key := func(k string, v []byte) []byte { return append(msgp.AppendString([]byte{0x81}, k), v...) }
	one := func(v []byte) []byte { return append([]byte{0x91}, v...) }
	index := func(v []byte) []byte { return append([]byte{0x81, 0x00}, v...) }
	values := [][]byte{{0xc0}, {0x01}, {0xff}, {0xa1, 'x'}, {0xc4, 1, 'x'}, {0x80}, {0x90}, {0xc3}, {0xca, 0, 0, 0, 0}}
	for _, v := range values {
		action := func(v []byte) []byte { return append(append([]byte{0x82, 0xa2, 'a', 't', 0x01}, 0xa2), v...) }
		for _, dt := range [][]byte{
			v,
			key("gd", v), key("gd", key("k", v)), key("gd", key("k", key("at", v))),
			key("gd", key("k", action(append([]byte("bs"), v...)))), key("gd", key("k", action(append([]byte("ui"), v...)))),
			key("gd", append(append([]byte{0x81}, v...), 0x81, 0xa2, 'a', 't', 0x01)),
			key("ld", v), key("ld", index(v)), key("ld", append(append([]byte{0x81}, v...), 0x80)),
			key("itx", v), key("lg", v), key("lg", one(v)), key("sa", v), key("sa", one(v)),
			append(append([]byte{0x81}, v...), 0x80),
		} {
			var decoded transactions.EvalDelta
			fmt.Println("dt", protocol.Decode(dt, &decoded) == nil, hex.EncodeToString(dt))
		}
	}
}
