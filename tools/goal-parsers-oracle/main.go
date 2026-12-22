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

// Command goal-parsers-oracle is the parity oracle of the parsers goal-rust
// has of its own (issue #2875). It makes a corpus for each of them, does with
// every body what go's `goal` does, and prints what go was left with:
//
//   - genesis: protocol.DecodeJSON into a bookkeeping.Genesis (goal's genesis
//     ID), "out" is Genesis.ID();
//   - consensus: json.NewDecoder.Decode into a config.ConsensusProtocols
//     (config.PreloadConfigurableConsensusProtocols), only "err";
//   - transcode: transcode.Transcode (`goal ledger block`), as is, with
//     --strict, with --b32 and with both;
//   - balance: protocol.Decode into a basics.AccountData
//     and the encodings of its BalanceRecord (`goal account dump`);
//   - appmodel: protocol.Decode into a v2.AccountApplicationModel, only "err";
//   - simulate: protocol.DecodeReflect into a v2.PreEncodedSimulateResponse and
//     protocol.EncodeJSON of it (`goal clerk simulate`);
//   - x509: Certificate.Verify of a server certificate that is a certificate
//     authority, as crypto/tls calls it, "in" holds the certificates.
//
// One JSON line per body: {"k": kind, "in": base64, "out"|"err": base64}. A
// body like an earlier one is {"b": its line, "at": offset, "del": bytes to
// leave out, "in": bytes to put there}, and "sha" is the SHA-256 of an answer
// that is long and not the first of its kind. The lines of transcode have an
// answer for each of the four kinds, left out when it is that of the first.
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/goal-parsers-oracle
//	cp tools/goal-parsers-oracle/main.go ../go-algorand/cmd/goal-parsers-oracle/
//	(cd ../go-algorand && go build -o /tmp/goal-parsers-oracle ./cmd/goal-parsers-oracle)
//	TZ=UTC /tmp/goal-parsers-oracle \
//	  | gzip -9n > crates/tools/goal-rust/tests/fixtures/goal_parsers.jsonl.gz
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"reflect"
	"time"

	"github.com/algorand/go-algorand/config"
	v2 "github.com/algorand/go-algorand/daemon/algod/api/server/v2"
	specv2 "github.com/algorand/go-algorand/daemon/algod/api/spec/v2"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/protocol/transcode"
)

type result struct {
	Out []byte `json:"out,omitempty"`
	Sha []byte `json:"sha,omitempty"`
	Err []byte `json:"err,omitempty"`
	// go goes through a map in any order: two keys with the same text
	Any bool `json:"any,omitempty"`
}

type row struct {
	Kind string `json:"k"`
	Base *int   `json:"b,omitempty"`
	At   int    `json:"at,omitempty"`
	Del  int    `json:"del,omitempty"`
	In   []byte `json:"in,omitempty"`
	result
	More []result `json:"more,omitempty"`
}

var enc *json.Encoder
var lines int
var seen = map[string]bool{}
var base = map[string]struct {
	line int
	body []byte
}{}

func outcome(run func([]byte) ([]byte, error), in []byte, whole bool) (r result) {
	done := make(chan bool, 1)
	go func() {
		out, err := run(in)
		if err != nil {
			r.Err = []byte(err.Error())
		} else if len(out) > 60 && !whole {
			sum := sha256.Sum256(out)
			r.Sha = sum[:]
		} else {
			r.Out = out
		}
		done <- true
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		fmt.Fprintf(os.Stderr, "go never finishes %q\n", in)
		os.Exit(1)
	}
	return
}

func steady(run func([]byte) ([]byte, error), in []byte, whole bool) result {
	r := outcome(run, in, whole)
	for i := 0; i < 12 && len(in) < 2000; i++ {
		if !reflect.DeepEqual(outcome(run, in, whole), r) {
			return result{Any: true}
		}
	}
	return r
}

// emit writes the line of a body. A body go never finishes with (a JSON array
// cut after a comma) must not be in the corpus.
func emit(kind string, in []byte, runs ...func([]byte) ([]byte, error)) {
	in = append([]byte{}, in...) // never nil, as what a file or an answer holds
	if seen[kind+string(in)] {
		return
	}
	seen[kind+string(in)] = true
	w := row{Kind: kind, In: in}
	b, ok := base[kind]
	at, tail := 0, 0
	for at < len(in) && at < len(b.body) && in[at] == b.body[at] {
		at++
	}
	for tail < len(in)-at && tail < len(b.body)-at && in[len(in)-1-tail] == b.body[len(b.body)-1-tail] {
		tail++
	}
	whole := !ok || at+tail < len(b.body)/2
	if whole {
		base[kind] = struct {
			line int
			body []byte
		}{lines, in}
	} else {
		w.Base, w.At, w.Del, w.In = &b.line, at, len(b.body)-tail-at, in[at:len(in)-tail]
	}
	w.result = steady(runs[0], in, whole)
	for i, run := range runs[1:] {
		o := steady(run, in, whole)
		if reflect.DeepEqual(o, w.result) {
			o = result{}
		}
		if w.More = append(w.More, o); i == len(runs)-2 && reflect.DeepEqual(w.More, make([]result, len(runs)-1)) {
			w.More = nil
		}
	}
	if err := enc.Encode(w); err != nil {
		panic(err)
	}
	lines++
}

func cat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return
}

// fill sets everything v can hold, pointers and slices down to depth.
type filler struct {
	n uint64
	// one element of each slice and map
	single bool
}

func (f *filler) count() int {
	if f.single {
		return 1
	}
	return 2
}

func (f *filler) next() uint64 { f.n++; return f.n }

func (f *filler) fill(v reflect.Value, depth int) {
	switch v.Kind() {
	case reflect.Ptr:
		if depth > 0 {
			v.Set(reflect.New(v.Type().Elem()))
			f.fill(v.Elem(), depth-1)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				f.fill(v.Field(i), depth)
			}
		}
	case reflect.Slice:
		if depth <= 0 {
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), f.count(), f.count()))
		for i := 0; i < f.count(); i++ {
			f.fill(v.Index(i), depth-1)
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			f.fill(v.Index(i), depth)
		}
	case reflect.Map:
		if depth <= 0 {
			return
		}
		v.Set(reflect.MakeMap(v.Type()))
		for i := 0; i < f.count(); i++ {
			k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			f.fill(k, depth-1)
			f.fill(e, depth-1)
			v.SetMapIndex(k, e)
		}
	case reflect.String:
		v.SetString(fmt.Sprintf("s%d", f.next()))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(f.next() % 120))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(f.next() % 250)
	}
}

func filled[T any](depth int) *T {
	v := new(T)
	(&filler{}).fill(reflect.ValueOf(v).Elem(), depth)
	return v
}

// ---- msgpack corpora -------------------------------------------------------

// msgpValues are msgpack values of every type, at the edges of each width.
var msgpValues = [][]byte{
	{0xc0}, {0xc1}, {0xc2}, {0xc3}, {0}, {0x7f}, {0xff}, {0xcc, 0x7f}, {0xcc, 0xff}, {0xcd, 1, 0}, {0xce, 0xff, 0xff, 0xff, 0xff},
	{0xcf, 1, 0, 0, 0, 0, 0, 0, 0}, {0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0xd0, 0x80}, {0xd0, 0x7f},
	{0xd1, 0x80, 0}, {0xd2, 0x80, 0, 0, 0}, {0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0}, {0xd3, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	{0xca, 0x3f, 0xc0, 0, 0}, {0xcb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}, {0xa0}, {0xa1, 'a'}, {0xa2, 0xff, '<'},
	{0xd9, 1, 'a'}, {0xda, 0, 1, 'a'}, {0xdb, 0, 0, 0, 1, 'a'}, {0xc4, 0}, {0xc4, 1, 'a'}, {0xc5, 0, 1, 'a'}, {0xc6, 0, 0, 0, 1, 'a'},
	append([]byte{0xc4, 32}, make([]byte, 32)...), append([]byte{0xc4, 33}, make([]byte, 33)...),
	{0x90}, {0x91, 1}, {0x91, 0x80}, {0x91, 0xc0}, {0x92, 0xa1, 'a', 0xc4, 1, 'b'}, {0xdc, 0, 1, 0xc0}, {0xdd, 0, 0, 0, 1, 0xc0},
	{0xdd, 0xff, 0xff, 0xff, 0xff}, {0x80}, {0x81, 1, 1}, {0x81, 0xa1, 'a', 0xc0}, {0x81, 0xc0, 0xc0}, {0xde, 0, 1, 0xa1, 'a', 1},
	{0xdf, 0, 0, 0, 1, 0xa1, 'a', 1}, {0xdf, 0xff, 0xff, 0xff, 0xff}, {0xc6, 0xff, 0xff, 0xff, 0xff}, {0xd4, 1, 0}, {0xc7, 1, 1, 0},
	{0xd6, 0xff, 0, 0, 0, 1},
}

type span struct {
	at, end int
	// a map entry: where its key starts, and the map's header
	key, head int
}

// spans are the values of the msgpack b, the entries of maps marked.
func spans(b []byte) (out []span) {
	var value func(at, key, head int) int
	value = func(at, key, head int) int {
		me := len(out)
		out = append(out, span{at: at, key: key, head: head})
		n, pos := 0, at+1
		entries := func(isMap bool, n int) {
			for i := 0; i < n; i++ {
				if isMap {
					k := pos
					pos = value(pos, -1, -1)
					pos = value(pos, k, at)
				} else {
					pos = value(pos, -1, -1)
				}
			}
		}
		be := func(w int) int {
			v := 0
			for i := 0; i < w; i++ {
				v = v<<8 | int(b[pos+i])
			}
			pos += w
			return v
		}
		switch c := b[at]; {
		case c < 0x80 || c >= 0xe0 || (c >= 0xc0 && c <= 0xc3):
		case c < 0x90:
			entries(true, int(c&15))
		case c < 0xa0:
			entries(false, int(c&15))
		case c < 0xc0:
			pos += int(c & 31)
		case c >= 0xc4 && c <= 0xc6:
			n = be(1 << (c - 0xc4))
			pos += n
		case c >= 0xcc && c <= 0xcf:
			pos += 1 << (c - 0xcc)
		case c >= 0xd0 && c <= 0xd3:
			pos += 1 << (c - 0xd0)
		case c == 0xca:
			pos += 4
		case c == 0xcb:
			pos += 8
		case c >= 0xd9 && c <= 0xdb:
			n = be(1 << (c - 0xd9))
			pos += n
		case c == 0xdc || c == 0xdd:
			entries(false, be(2<<(c-0xdc)))
		case c == 0xde || c == 0xdf:
			entries(true, be(2<<(c-0xde)))
		default:
			panic(fmt.Sprintf("spans: %x", c))
		}
		out[me].end = pos
		return pos
	}
	value(0, -1, -1)
	return
}

// mutate gives body with each of its values replaced by each of values, each
// entry of its maps left out, given twice and renamed, and body cut at each
// byte.
func mutate(body []byte, values [][]byte, each func([]byte)) {
	each(body)
	for _, s := range spans(body) {
		for _, v := range values {
			each(cat(body[:s.at], v, body[s.end:]))
		}
		if s.key < 0 || body[s.head]&0xf0 != 0x80 {
			continue
		}
		count := func(d int) []byte { return []byte{byte(int(body[s.head]) + d)} }
		entry := body[s.key:s.end]
		each(cat(body[:s.head], count(-1), body[s.head+1:s.key], body[s.end:]))
		if body[s.head] != 0x8f {
			each(cat(body[:s.head], count(1), body[s.head+1:s.end], entry, body[s.end:]))
			for _, v := range values {
				each(cat(body[:s.head], count(1), body[s.head+1:s.end], body[s.key:s.at], v, body[s.end:]))
			}
			each(cat(body[:s.head], count(1), body[s.head+1:s.end], []byte{0xa3, 'x', 'y', 'z', 1}, body[s.end:]))
		}
	}
	for i := range body {
		each(body[:i])
	}
	each(cat(body, []byte{0xc0}))
}

func transcodeAs(base32, strict bool) func([]byte) ([]byte, error) {
	return func(in []byte) ([]byte, error) {
		var out bytes.Buffer
		err := transcode.Transcode(true, base32, strict, bytes.NewReader(in), &out)
		return out.Bytes(), err
	}
}

func transcodes(in []byte) {
	emit("transcode", in, transcodeAs(false, false), transcodeAs(false, true), transcodeAs(true, false), transcodeAs(true, true))
}

func msgpackCorpora() {
	for i, v := range msgpValues {
		transcodes(v)
		for j, w := range msgpValues {
			if i%2 != 0 || j%2 != 0 {
				continue
			}
			transcodes(cat(v, w))
			transcodes(cat([]byte{0x81}, v, w))
			transcodes(cat([]byte{0x92}, v, w))
			// two keys: go's order of them
			transcodes(cat([]byte{0x82}, v, []byte{1}, w, []byte{2}))
			transcodes(cat([]byte{0x81, 0xa1, 'k', 0x92}, v, w))
			transcodes(cat([]byte{0x81, 0x92}, v, w, []byte{1}))
		}
	}
	for _, bits := range []uint64{0, 1 << 63, 0x3ff0000000000000, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 1, 0x7fefffffffffffff,
		0x444b1ae4d6e2ef50, 0x444b1ae4d6e2ef4f, 0x3eb0c6f7a0b5ed8d, 0x3e7ad7f29abcaf48, 0x4340000000000000, 0x3fd5555555555555, 0xc1cdcd6500000000} {
		f := append([]byte{0xcb}, binary.BigEndian.AppendUint64(nil, bits)...)
		transcodes(f)
		transcodes(cat([]byte{0x81}, f, []byte{1}))
	}
	for _, bits := range []uint32{0, 1 << 31, 0x3f800000, 0x7f800000, 0xff800000, 0x7fc00000, 1, 0x7f7fffff, 0x3dcccccd, 0x501502f9} {
		f := append([]byte{0xca}, binary.BigEndian.AppendUint32(nil, bits)...)
		transcodes(f)
		transcodes(cat([]byte{0x81}, f, []byte{1}))
	}
	// times: the 4, 8 and 12 byte forms, as value and as key
	for _, t := range []string{
		"d6ff00000000", "d6ffffffffff", "d6ff80000000", "d7ff0000000000000001", "d7ff0000000400000001", "d7ffee6b27fc00000000", "d7ffee6b280000000000",
		"d7ff001e848000000000", "d7fffffffffffffffffe", "c70cff000000000000000000000000", "c70cff3b9ac9ff00000000ffffffff", "c70cff00000000ffffffffffffffff",
		"c70cff00000000fffffff1886e0900", "c70cff000000000000003afff44180", "c70cff000000007fffffffffffffff", "c70cff000000008000000000000000",
		"c70cff0000000100000004000000000", "c705ff0000000000", "c700ff", "d5ff0000", "d4ff00", "d8ff00000000000000000000000000000000",
	} {
		var b []byte
		for i := 0; i+1 < len(t); i += 2 {
			var x byte
			fmt.Sscanf(t[i:i+2], "%02x", &x)
			b = append(b, x)
		}
		transcodes(b)
		transcodes(cat([]byte{0x81}, b, []byte{1}))
		transcodes(cat([]byte{0x81, 0xa1, 'k'}, b))
	}
	for _, r := range [][2]rune{{0, 0x100}, {0x2020, 0x2030}, {0xfffd, 0xffff}, {0x1f600, 0x1f602}} {
		s := string(func() (out []rune) {
			for c := r[0]; c < r[1]; c++ {
				out = append(out, c)
			}
			return
		}())
		transcodes(cat([]byte{0xda, byte(len(s) >> 8), byte(len(s))}, []byte(s)))
	}
	for b := 0; b < 256; b++ {
		transcodes([]byte{0xa4, 'x', byte(b), 0x80, 'y'})
	}
	// repeated keys: the second value is decoded into the first, of its type
	for i, v := range msgpValues {
		for _, w := range msgpValues {
			transcodes(cat([]byte{0x82, 1}, v, []byte{1}, w))
			if i%4 == 0 {
				transcodes(cat([]byte{0x83, 1}, []byte{0x92, 0xa1, 'x'}, v, []byte{1, 0x91}, w, []byte{1, 0x93, 0xc0, 0xc0, 0xc0}))
				transcodes(cat([]byte{0x82, 1, 0x82, 5}, v, []byte{6, 7, 1, 0x82, 5}, w, []byte{0xa1, 'n', 8}))
			}
		}
	}
	list := func(n int, v byte) []byte {
		return append([]byte{0xdd, 0, 0, byte(n >> 8), byte(n)}, bytes.Repeat([]byte{v}, n)...)
	}
	// longer than what go makes room for at once, then within its capacity
	for _, n := range []int{16384, 16385, 20992, 20993, 21500} {
		transcodes(cat([]byte{0x82, 1}, list(16385, 2), []byte{1}, list(n, 3)))
		transcodes(cat([]byte{0x83, 1}, list(16385, 2), []byte{1}, list(n, 3), []byte{1}, list(n, 0xc3)))
	}
	for _, depth := range []int{50, 1022, 1023, 1024, 1025} {
		transcodes(cat(bytes.Repeat([]byte{0x91}, depth), []byte{1}))
		transcodes(cat(bytes.Repeat([]byte{0x81, 1}, depth), []byte{1}))
	}
	mutate(protocol.EncodeReflect(filled[transactions.PaymentTxnFields](2)), msgpValues, transcodes)

	json := func(in []byte) ([]byte, error) {
		br := basics.BalanceRecord{Addr: basics.Address{1, 2, 3}}
		if err := protocol.Decode(in, &br.AccountData); err != nil {
			return nil, err
		}
		return protocol.EncodeJSONStrict(&br), nil
	}
	msgp := func(in []byte) ([]byte, error) {
		br := basics.BalanceRecord{Addr: basics.Address{1, 2, 3}}
		if err := protocol.Decode(in, &br.AccountData); err != nil {
			return nil, err
		}
		return protocol.Encode(&br), nil
	}
	balance := func(in []byte) { emit("balance", in, json, msgp) }
	ad := filled[basics.AccountData](4)
	balance(protocol.Encode(ad))
	one := func(set func(*basics.AccountData)) {
		var a basics.AccountData
		set(&a)
		mutate(protocol.Encode(&a), msgpValues, balance)
	}
	one(func(a *basics.AccountData) {
		*a = *ad
		a.AssetParams, a.Assets, a.AppLocalStates, a.AppParams = nil, nil, nil, nil
	})
	params := *filled[basics.AssetParams](2)
	one(func(a *basics.AccountData) { a.AssetParams = map[basics.AssetIndex]basics.AssetParams{7: params} })
	one(func(a *basics.AccountData) {
		a.Assets = map[basics.AssetIndex]basics.AssetHolding{7: {Amount: 5, Frozen: true}, 300: {}}
	})
	kv := basics.TealKeyValue{"k\xff": {Type: basics.TealBytesType, Bytes: "b\xfe"}, "u": {Type: basics.TealUintType, Uint: 9}}
	one(func(a *basics.AccountData) {
		a.AppLocalStates = map[basics.AppIndex]basics.AppLocalState{7: {Schema: basics.StateSchema{NumUint: 1, NumByteSlice: 2}, KeyValue: kv}, 8: {}}
	})
	app := *filled[basics.AppParams](2)
	app.GlobalState = kv
	one(func(a *basics.AccountData) { a.AppParams = map[basics.AppIndex]basics.AppParams{7: app} })
	for s := 0; s < 6; s++ {
		balance(protocol.Encode(&basics.AccountData{Status: basics.Status(s)}))
	}

	model := func(in []byte) ([]byte, error) {
		var m specv2.AccountApplicationModel
		return nil, protocol.Decode(in, &m)
	}
	local := basics.AppLocalState{Schema: basics.StateSchema{NumUint: 1}, KeyValue: kv}
	mutate(protocol.Encode(&specv2.AccountApplicationModel{AppLocalState: &local, AppParams: &app}), msgpValues,
		func(in []byte) { emit("appmodel", in, model) })

	simulate := func(in []byte) {
		emit("simulate", in, func(in []byte) ([]byte, error) {
			var r v2.PreEncodedSimulateResponse
			if err := protocol.DecodeReflect(in, &r); err != nil {
				return nil, err
			}
			return protocol.EncodeJSON(&r), nil
		})
	}
	for depth := 1; depth < 6; depth++ {
		simulate(protocol.EncodeReflect(filled[v2.PreEncodedSimulateResponse](depth)))
	}
	few := [][]byte{{0xc0}, {0}, {0xff}, {0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0xc3}, {0xa1, 'a'}, {0xc4, 1, 0xff}, {0x90}, {0x91, 1}, {0x91, 0xc0}, {0x80}, {0x81, 1, 0xc0}}
	mutate(simulateBody(), few, simulate)
}

// simulateBody is an answer with one transaction that has everything but the
// fields of the transaction itself.
func simulateBody() []byte {
	r := &v2.PreEncodedSimulateResponse{}
	(&filler{single: true}).fill(reflect.ValueOf(r).Elem(), 7)
	r.TxnGroups = r.TxnGroups[:1]
	g := &r.TxnGroups[0]
	g.Txns = g.Txns[:1]
	t := &g.Txns[0]
	t.Txn.Txn = transactions.SignedTxn{Txn: transactions.Transaction{Type: "pay"}}
	if t.Txn.Inners != nil {
		for i := range *t.Txn.Inners {
			(*t.Txn.Inners)[i].Txn = transactions.SignedTxn{}
			(*t.Txn.Inners)[i].Inners = nil
		}
	}
	return protocol.EncodeReflect(r)
}

// ---- JSON corpora ----------------------------------------------------------

var jsonValues = []string{
	`null`, `true`, `false`, `0`, `1`, `-1`, `1.5`, `1e3`, `1E+2`, `-0`, `01`, `255`, `256`, `65536`, `4294967296`, `9223372036854775807`,
	`9223372036854775808`, `18446744073709551615`, `18446744073709551616`, `1e400`, `1.0`, `""`, `"x"`, `"1"`, `"AA=="`, `"\u00e9\ud83d\ude00\ud83d"`,
	`"\x"`, "\"\x01\"", "\"\xff\"", `"a\nb"`, `[]`, `[1]`, `[null]`, `[[]]`, `["a", 2]`, `{}`, `{"a": 1}`, `{"id": "v"}`, `{"":{}}`, `nul`, `tru`, `-`, `.5`, `1.`, `1e`, `'a'`, ``, ` `, `NaN`,
}

type jsonSpan struct{ at, end int }

// jsonSpans are the values (and keys) of the JSON b.
func jsonSpans(b []byte) (out []jsonSpan) {
	var stack []int
	for i := 0; i < len(b); {
		switch c := b[i]; c {
		case '{', '[':
			stack = append(stack, i)
			i++
		case '}', ']':
			i++
			out = append(out, jsonSpan{stack[len(stack)-1], i})
			stack = stack[:len(stack)-1]
		case ',', ':', ' ', '\n':
			i++
		case '"':
			at := i
			for i++; b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			i++
			out = append(out, jsonSpan{at, i})
		default:
			at := i
			for i < len(b) && bytes.IndexByte([]byte("{}[],: \n\""), b[i]) < 0 {
				i++
			}
			out = append(out, jsonSpan{at, i})
		}
	}
	return
}

func mutateJSON(body []byte, each func([]byte)) {
	each(body)
	for _, s := range jsonSpans(body) {
		for _, v := range jsonValues {
			each(cat(body[:s.at], []byte(v), body[s.end:]))
		}
		each(cat(body[:s.end], []byte{','}, body[s.at:]))
	}
	for i := range body {
		each(body[:i])
		for _, c := range []byte("\"\\,:}] \x00\xffe1") {
			each(cat(body[:i], []byte{c}, body[i:]))
		}
		each(cat(body[:i], body[i+1:]))
	}
	for _, t := range []string{" ", "\n", "x", "{}", "]", ",", "\x00"} {
		each(cat(body, []byte(t)))
		each(cat([]byte(t), body))
	}
}

// endless: go-codec does not notice the end of the text inside an array after
// a comma, and appends to it until the memory is used up.
func endless(b []byte) bool {
	depth, str := []byte{}, false
	last := byte(0)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case str:
			if c == '\\' {
				i++
			} else if c == '"' {
				str = false
			}
		case c == '"':
			str = true
		case c == '[' || c == '{':
			depth = append(depth, c)
		case (c == ']' || c == '}') && len(depth) > 0:
			depth = depth[:len(depth)-1]
		}
		if c > ' ' {
			last = c
		}
	}
	return !str && last == ',' && len(depth) > 0 && depth[len(depth)-1] == '['
}

func jsonCorpora() {
	genesis := func(in []byte) {
		if endless(in) {
			return
		}
		emit("genesis", in, func(in []byte) ([]byte, error) {
			var g bookkeeping.Genesis
			// os.ReadFile leaves room after the end of the file
			in = append(make([]byte, 0, len(in)+1), in...)
			if err := protocol.DecodeJSON(in, &g); err != nil {
				return nil, err
			}
			return []byte(g.ID()), nil
		})
	}
	mutateJSON([]byte(`{"alloc": [{"addr": "A\u00e9", "comment": "c", "state": {"algo": 5, "onl": 1, "sel": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "voteKD": 3}}, {}],
 "comment": "", "devmode": true, "fees": "F", "id": "v1", "network": "net", "proto": "future", "rwd": "R", "timestamp": -7}`), genesis)
	state := reflect.TypeOf(bookkeeping.GenesisAccountData{})
	for i := 0; i < state.NumField(); i++ {
		tag := state.Field(i).Tag.Get("codec")
		for _, v := range append([]string{`"` + string(bytes.Repeat([]byte("A"), 85)) + `="`}, jsonValues...) {
			genesis([]byte(fmt.Sprintf(`{"alloc":[{"state":{"%s":%s}}]}`, tag, v)))
		}
	}
	top := reflect.TypeOf(bookkeeping.Genesis{})
	for i := 1; i < top.NumField(); i++ {
		tag, _, _ := bytes.Cut([]byte(top.Field(i).Tag.Get("codec")), []byte(","))
		for _, v := range jsonValues {
			genesis([]byte(fmt.Sprintf(`{"%s":%s,"id":"x"}`, tag, v)))
			genesis([]byte(fmt.Sprintf(`{"%s":%s}`, bytes.ToUpper(tag), v)))
		}
	}
	for _, v := range jsonValues {
		genesis([]byte(v))
	}

	consensus := func(in []byte) {
		emit("consensus", in, func(in []byte) ([]byte, error) {
			p := make(config.ConsensusProtocols)
			return nil, json.NewDecoder(bytes.NewReader(in)).Decode(&p)
		})
	}
	mutateJSON([]byte(`{"v\u0031": {"MinTxnFee": 7, "ApprovedUpgrades": {"v2": 3, "v3": 0}, "Application": true, "Payouts": {"Enabled": true, "Percent": 5},
 "Bonus": {"BaseAmount": 1}, "AgreementFilterTimeout": 9, "nosuch": [{"a": -1.5e3}, null]}, "v2": {}}`), consensus)
	var fields func(prefix, suffix string, t reflect.Type)
	fields = func(prefix, suffix string, t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			for _, v := range jsonValues {
				consensus([]byte(prefix + `"` + f.Name + `":` + v + suffix))
			}
			consensus([]byte(prefix + `"` + string(bytes.ToLower([]byte(f.Name))) + `":[]` + suffix))
			if f.Type.Kind() == reflect.Struct {
				fields(prefix+`"`+f.Name+`":{`, "}"+suffix, f.Type)
			}
		}
	}
	fields(`{"v":{`, "}}", reflect.TypeOf(config.ConsensusParams{}))
	for _, v := range jsonValues {
		consensus([]byte(v))
		consensus([]byte(`{"v":` + v + `}`))
		consensus([]byte(`{"v":{"ApprovedUpgrades":{"w":` + v + `}}}`))
		// the first type error is kept, a syntax error comes first
		consensus([]byte(`{"v":{"MinTxnFee":"a","Application":` + v + `}} x`))
	}
	for _, depth := range []int{9998, 9999, 10000, 10001} {
		consensus(bytes.Repeat([]byte("["), depth))
		consensus(cat([]byte(`{"v":{"x":`), bytes.Repeat([]byte("["), depth-2), bytes.Repeat([]byte("]"), depth-2), []byte("}}")))
	}
}

// ---- certificates ----------------------------------------------------------

// noRand makes every signature deterministic.
type noRand struct{}

func (noRand) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func ed(b byte) crypto.Signer { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }

func ec(c elliptic.Curve, b byte) crypto.Signer {
	size := (c.Params().BitSize + 7) / 8
	d := bytes.Repeat([]byte{b}, size)
	if size == 66 {
		d[0] = 0
	}
	k, err := ecdsa.ParseRawPrivateKey(c, d)
	if err != nil {
		panic(err)
	}
	return k
}

// rsaKey is a key of two primes that anyone can find from these numbers.
func rsaKey(bits int, seed int64) crypto.Signer {
	prime := func(n, top int64) *big.Int {
		p := new(big.Int).Lsh(big.NewInt(top), uint(bits/2-4))
		p.Add(p, new(big.Int).Lsh(big.NewInt(n), 100))
		p.SetBit(p, 0, 1)
		for e := big.NewInt(65537); ; p.Add(p, big.NewInt(2)) {
			m := new(big.Int).Sub(p, big.NewInt(1))
			if p.ProbablyPrime(20) && new(big.Int).GCD(nil, nil, m, e).Cmp(big.NewInt(1)) == 0 {
				return p
			}
		}
	}
	p, q := prime(seed*1000003, 15), prime(seed*7000003, 12)
	one := big.NewInt(1)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		D: new(big.Int).ModInverse(big.NewInt(65537), phi), Primes: []*big.Int{p, q}}
	k.Precompute()
	return k
}

var now = time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)

type cert struct {
	der []byte
	x   *x509.Certificate
	key crypto.Signer
}

// makeCert is a certificate authority named cn, signed by issuer (nil: itself).
func makeCert(cn string, key crypto.Signer, issuer *cert, change func(*x509.Certificate)) *cert {
	t := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.AddDate(-1, 0, 0),
		NotAfter:              now.AddDate(1, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames:              []string{"node.example"},
	}
	if change != nil {
		change(t)
	}
	parent, signer := t, key
	if issuer != nil {
		parent, signer = issuer.x, issuer.key
	}
	der, err := x509.CreateCertificate(noRand{}, t, parent, key.Public(), signer)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", cn, err))
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &cert{der, x, key}
}

type chain struct {
	Leaf   []byte   `json:"leaf"`
	Inters [][]byte `json:"inters"`
	Roots  [][]byte `json:"roots"`
	Host   string   `json:"host"`
	Now    int64    `json:"now"`
}

func verify(leaf *cert, inters, roots []*cert, host string, at time.Time) {
	c := chain{Leaf: leaf.der, Host: host, Now: at.Unix()}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: at, DNSName: host}
	for _, i := range inters {
		c.Inters = append(c.Inters, i.der)
		opts.Intermediates.AddCert(i.x)
	}
	for _, r := range roots {
		c.Roots = append(c.Roots, r.der)
		opts.Roots.AddCert(r.x)
	}
	in, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	emit("x509", in, func([]byte) ([]byte, error) {
		_, err := leaf.x.Verify(opts)
		return nil, err
	})
}

func x509Corpus() {
	const host = "node.example"
	list := func(c ...*cert) []*cert { return c }

	// names
	hosts := []string{"node.example", "NODE.example", "a.node.example", "b.a.node.example", "node.example.", "example", "127.0.0.1", "::1", "[::1]", "::ffff:127.0.0.1",
		"no_de.example", "-a.node.example", "a-.node.example", "x..y", "*.node.example", "n\u00f6de.example", "a:b", "1.2.3.4.5", "0x7f.1"}
	names := [][]string{nil, {"node.example"}, {"NODE.EXAMPLE"}, {"*.node.example"}, {"*"}, {"*.example"}, {"a.*.example"}, {"n*.example"}, {"node.example."}, {"a", "b.c", "*.d"},
		{"no_de.example"}, {"-a.node.example"}, {"*.node.example", "127.0.0.1"}, {""}, {"x..y"}, {"a b"}, {"a:b"}, {"*.*.example"}, {"."}}
	ips := [][]net.IP{nil, {net.IPv4(127, 0, 0, 1)}, {net.IPv6loopback, net.IPv4(10, 0, 0, 1)}, {net.IPv4(127, 0, 0, 1).To16()}}
	for _, n := range names {
		for _, ip := range ips {
			for _, cn := range []string{"", "node.example"} {
				c := makeCert(cn, ed(1), nil, func(t *x509.Certificate) { t.DNSNames, t.IPAddresses = n, ip })
				for _, h := range hosts {
					verify(c, nil, list(c), h, now)
				}
			}
		}
	}
	many := makeCert("many", ed(1), nil, func(t *x509.Certificate) {
		t.DNSNames = nil
		for i := 0; i < 120; i++ {
			t.DNSNames = append(t.DNSNames, fmt.Sprintf("n%d.example", i))
			t.IPAddresses = append(t.IPAddresses, net.IPv4(10, 0, 0, byte(i)))
		}
		t.EmailAddresses = []string{"a@example"}
	})
	for _, h := range hosts {
		verify(many, nil, list(many), h, now)
	}

	// periods, on both sides of the two forms of a time
	dates := []time.Time{time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(1999, 12, 31, 23, 59, 59, 0, time.UTC),
		time.Date(2024, 2, 29, 1, 2, 3, 0, time.UTC), time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2100, 3, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}
	for _, a := range dates {
		for _, b := range dates {
			c := makeCert("dates", ed(1), nil, func(t *x509.Certificate) { t.NotBefore, t.NotAfter = a, b })
			for _, n := range []time.Time{now, a, b, a.Add(-time.Second), b.Add(time.Second)} {
				verify(c, nil, list(c), host, n)
			}
		}
	}

	// every signature algorithm, for the root's signature of the leaf
	keys := []struct {
		key  crypto.Signer
		algs []x509.SignatureAlgorithm
	}{
		{ed(2), []x509.SignatureAlgorithm{0}},
		{ec(elliptic.P256(), 2), []x509.SignatureAlgorithm{x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}},
		{ec(elliptic.P384(), 2), []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}},
		{ec(elliptic.P521(), 2), []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}},
		{rsaKey(2048, 2), []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS}},
		{rsaKey(4096, 2), []x509.SignatureAlgorithm{x509.SHA256WithRSA}},
	}
	for _, k := range keys {
		root := makeCert("root", k.key, nil, nil)
		for _, alg := range k.algs {
			leaf := makeCert("leaf", ed(1), root, func(t *x509.Certificate) { t.SignatureAlgorithm = alg })
			verify(leaf, nil, list(root), host, now)
			// the signature is the last thing in the certificate
			for _, at := range []int{1, 30} {
				bad := bytes.Clone(leaf.der)
				bad[len(bad)-at] ^= 1
				if x, err := x509.ParseCertificate(bad); err == nil {
					verify(&cert{bad, x, nil}, nil, list(root), host, now)
				}
			}
			for _, other := range keys {
				verify(leaf, nil, list(makeCert("root", other.key, nil, nil)), host, now)
			}
		}
	}

	// what a certificate of the chain can have, as the leaf, as an
	// intermediate one and as the root
	oid := func(n ...int) asn1.ObjectIdentifier { return n }
	extension := func(id asn1.ObjectIdentifier, critical bool) func(*x509.Certificate) {
		return func(t *x509.Certificate) {
			t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{Id: id, Critical: critical, Value: []byte{5, 0}})
		}
	}
	changes := []func(*x509.Certificate){
		nil,
		func(t *x509.Certificate) { t.NotAfter = now.Add(-time.Hour) },
		func(t *x509.Certificate) { t.NotBefore = now.Add(time.Hour) },
		func(t *x509.Certificate) { t.IsCA = false },
		func(t *x509.Certificate) { t.BasicConstraintsValid, t.IsCA = false, false },
		func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageDigitalSignature },
		func(t *x509.Certificate) { t.KeyUsage = 0 },
		func(t *x509.Certificate) { t.MaxPathLenZero = true },
		func(t *x509.Certificate) { t.MaxPathLen = 1 },
		func(t *x509.Certificate) { t.MaxPathLen = 300 },
		func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} },
		func(t *x509.Certificate) {
			t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		},
		func(t *x509.Certificate) { t.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oid(1, 2, 3)} },
		extension(oid(1, 2, 3, 4), true),
		extension(oid(1, 2, 3, 4), false),
		func(t *x509.Certificate) { t.SubjectKeyId = []byte{1, 2, 3} },
		func(t *x509.Certificate) { t.Subject = pkix.Name{Organization: []string{"Org", "Two"}} },
		func(t *x509.Certificate) { t.Subject = pkix.Name{} },
		func(t *x509.Certificate) {
			t.Subject, t.SerialNumber = pkix.Name{}, new(big.Int).Lsh(big.NewInt(0x1234567), 100)
		},
		func(t *x509.Certificate) {
			t.Subject = pkix.Name{CommonName: "K\u00f6ln \"<1>\"", Country: []string{"DE"}}
		},
		func(t *x509.Certificate) {
			t.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oid(2, 5, 4, 3), Value: "second"}}
		},
		func(t *x509.Certificate) {
			t.CRLDistributionPoints, t.OCSPServer = []string{"http://a"}, []string{"http://b"}
		},
	}
	for i, change := range changes {
		root := makeCert("root", ed(2), nil, change)
		plain := makeCert("root", ed(2), nil, nil)
		otherRoot := makeCert("root", ed(3), nil, change)
		inter := makeCert("inter", ed(4), plain, change)
		inter2 := makeCert("inter2", ed(5), inter, nil)
		deep := makeCert("inter3", ed(6), makeCert("inter2", ed(5), root, nil), nil)
		for j, l := range changes {
			if i != 0 && j != 0 && i != j {
				continue
			}
			leaf := makeCert("leaf", ed(1), root, l)
			verify(leaf, nil, list(root), host, now)
			verify(leaf, nil, list(leaf), host, now)
			verify(leaf, list(root), nil, host, now)
			verify(leaf, nil, list(otherRoot), host, now)
			verify(leaf, nil, list(otherRoot, root), host, now)
			verify(leaf, nil, list(root, otherRoot), host, now)
			li := makeCert("leaf", ed(1), inter, l)
			verify(li, list(inter), list(plain), host, now)
			verify(li, nil, list(plain), host, now)
			verify(li, nil, list(inter), host, now)
			verify(li, list(makeCert("inter", ed(5), plain, change), inter), list(plain), host, now)
			verify(li, list(inter, inter), list(otherRoot), host, now)
			verify(makeCert("leaf", ed(1), inter2, l), list(inter, inter2), list(plain), host, now)
			verify(makeCert("leaf", ed(1), deep, l), list(deep, makeCert("inter2", ed(5), root, nil), leaf), list(root), host, now)
		}
	}

	// authorities that sign one another: go gives up a chain it has been on
	root := makeCert("root", ed(2), nil, nil)
	a := makeCert("a", ed(4), root, nil)
	b := makeCert("b", ed(5), a, nil)
	a2 := makeCert("a", ed(4), b, nil)
	leaf := makeCert("leaf", ed(1), a2, nil)
	verify(leaf, list(a2, b), list(root), host, now)
	verify(leaf, list(a2, b, a), list(root), host, now)
	verify(leaf, list(a, b, a2), list(makeCert("root", ed(3), nil, nil)), host, now)
	// more chains than the signature budget of go
	many2 := []*cert{a}
	for i := 0; i < 110; i++ {
		many2 = append(many2, makeCert("a", ed(byte(100+i)), root, func(t *x509.Certificate) { t.SubjectKeyId = []byte{} }))
	}
	plainLeaf := makeCert("leaf", ed(1), a, nil)
	verify(plainLeaf, many2, list(root), host, now)
	for i, j := 0, len(many2)-1; i < j; i, j = i+1, j-1 {
		many2[i], many2[j] = many2[j], many2[i]
	}
	verify(plainLeaf, many2, list(root), host, now)
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc = json.NewEncoder(out)
	msgpackCorpora()
	jsonCorpora()
	x509Corpus()
}
