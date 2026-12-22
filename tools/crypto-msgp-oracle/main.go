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

// Command crypto-msgp-oracle is the parity oracle of the msgpack decoders of
// algo-consensus-crypto (issue #2875): go's generated UnmarshalMsg on whole,
// cut, retyped, repeated and nil values of every type those decoders read from
// a participation, state-proof or catchpoint database or from gossip.
//
// Output, one JSON line per body:
//
//	{"t": type, "in": hex, "used": bytes read, "out": MarshalMsg hex}
//	{"t": type, "in": hex, "err": go's text}
//
// With the argument "keys" it decodes account.StateProofKeys instead, as the
// REST handler does (protocol.NewDecoder over the request body, go-codec):
//
//	{"in": hex, "keys": [[round, protocol.Encode of the key, hex or null]]}
//	{"in": hex, "err": go's text}
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/crypto-msgp-oracle
//	cp tools/crypto-msgp-oracle/main.go ../go-algorand/cmd/crypto-msgp-oracle/
//	(cd ../go-algorand && go build -o /tmp/crypto-msgp-oracle ./cmd/crypto-msgp-oracle)
//	/tmp/crypto-msgp-oracle | gzip -9n \
//	  > crates/core/algo-consensus-crypto/tests/fixtures/crypto_msgp_decode.jsonl.gz
//	/tmp/crypto-msgp-oracle keys | gzip -9n \
//	  > crates/core/algo-ledger/tests/fixtures/state_proof_keys_decode.jsonl.gz
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/account"
	"github.com/algorand/go-algorand/protocol"
)

type codec interface {
	msgp.Marshaler
	msgp.Unmarshaler
}

type kind struct {
	name  string
	fresh func() codec
	// a valid value of every field
	fields map[string][]byte
	// further values of a field, used for repeated keys
	more map[string][][]byte
}

func str(s string) []byte { return append([]byte{0xa0 | byte(len(s))}, s...) }

func cat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return
}

func bin(n int, b byte) []byte {
	body := bytes.Repeat([]byte{b}, n)
	switch {
	case n < 256:
		return cat([]byte{0xc4, byte(n)}, body)
	default:
		return cat([]byte{0xc5, byte(n >> 8), byte(n)}, body)
	}
}

func arr(elems ...[]byte) []byte { return cat([]byte{0x90 | byte(len(elems))}, cat(elems...)) }

func many(n int, elem ...byte) []byte {
	return cat([]byte{0xdc, byte(n >> 8), byte(n)}, bytes.Repeat(elem, n))
}

func object(kv ...any) []byte {
	out := []byte{0x80 | byte(len(kv)/2)}
	for i := 0; i < len(kv); i += 2 {
		out = cat(out, str(kv[i].(string)), kv[i+1].([]byte))
	}
	return out
}

func mapOf(fields map[string][]byte) []byte {
	var kv []any
	for _, k := range sorted(fields) {
		kv = append(kv, k, fields[k])
	}
	return object(kv...)
}

func sorted[V any](m map[string]V) (out []string) {
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// values are msgpack values of every type, at the edges of each width.
var values = []string{
	"c0", "c1", "c2", "c3", "00", "01", "02", "03", "04", "7f", "ff", "e0", "cc", "cc00", "cc01", "ccff",
	"cd", "cd0001", "cd0100", "cdffff", "ce", "ce00000001", "ce00010000", "ceffffffff",
	"cf", "cf0000000000000001", "cf0000000100000000", "cfffffffffffffffff",
	"d0", "d000", "d07f", "d080", "d1", "d10001", "d17fff", "d1ffff", "d2", "d200000002", "d280000000",
	"d3", "d30000000000000003", "d3ffffffffffffffff", "ca3f800000", "cb3ff0000000000000",
	"a0", "a161", "a2ff", "d9", "d90161", "da", "da000161", "db", "db0000000161",
	"c4", "c400", "c40161", "c5", "c5000161", "c6", "c60000000161", "c7010100", "d40100",
	"90", "9101", "9180", "9190", "91c0", "92c080", "920102", "91ccff", "91cd0100", "91d001", "91ff", "91a0",
	"dc", "dc0001c0", "dc000101", "dd", "dd00000001c0", "dd0000000101",
	"80", "810101", "81a161c0", "8101c0", "de", "de0000", "de00010203", "df", "df00000000", "df000000010203",
}

func kinds() []kind {
	hsh := func(t byte) []byte { return object("t", []byte{t}) }
	path := arr(bin(64, 1), []byte{0xc0}, bin(64, 2))
	paths := [][]byte{
		{0xc0}, {0x90}, arr(bin(32, 9)), arr(bin(3, 1), bin(4, 2), bin(5, 3), bin(6, 4)), arr([]byte{0xc4, 0}),
		arr(bin(65, 1)), arr([]byte{0x93, 1, 2, 3}), many(65, 1), {0xdc, 0x80, 0x01}, {0xdd, 0, 0, 0x80, 1},
		{0x81, 0xc4, 0, 0xc4, 1, 7},
	}
	hashes := [][]byte{{0xc0}, {0x80}, hsh(0), hsh(2), hsh(3), hsh(4), object("t", []byte{9}, "t", []byte{1}), object("t", []byte{1}, "t", []byte{9})}
	proof := map[string][]byte{"hsh": hsh(1), "pth": path, "td": {3}}
	proofMore := map[string][][]byte{"hsh": hashes, "pth": paths, "td": {{0xc0}, {0}, {16}, {0xcc, 255}, {0xcd, 1, 0}}}
	layer := func(ds ...[]byte) []byte { return arr(ds...) }
	tree := map[string][]byte{
		"hsh": hsh(1), "lvls": arr(layer(bin(64, 1), bin(64, 2)), layer(bin(64, 3))), "nl": {2}, "vc": {0xc3},
	}
	treeMore := map[string][][]byte{
		"hsh": hashes,
		"lvls": {
			{0xc0}, {0x90}, arr([]byte{0xc0}), arr([]byte{0x90}), arr(layer(bin(3, 7))), arr(layer(), layer(bin(1, 1), []byte{0xc0}, bin(2, 2))),
			arr(layer(bin(1, 1)), layer(bin(1, 2)), layer(bin(1, 3))), many(17, 0xc0), many(18, 0xc0), arr([]byte{0xdd, 0, 1, 0, 1}),
			arr(many(300, 0xc0)), arr(layer(bin(65, 1))), {0x81, 0xc0, 0x91, 0xc0},
		},
		"nl": {{0xc0}, {0}, {0xcf, 1, 2, 3, 4, 5, 6, 7, 8}},
		"vc": {{0xc0}, {0xc2}, {1}},
	}
	context := map[string][]byte{"fv": {0xcd, 1, 0}, "iv": {0xcd, 1, 0}, "tree": mapOf(tree)}
	contextMore := map[string][][]byte{
		"fv": {{0xc0}, {0}, {0xd0, 5}}, "iv": {{0xc0}, {0}, {0xce, 1, 2, 3, 4}},
		"tree": {{0xc0}, {0x80}, object("nl", []byte{7}), object("lvls", arr(layer(bin(1, 1)))), {0x90}},
	}
	const pk, sk = crypto.Falcon1024PublicKeySize, crypto.Falcon1024PrivateKeySize
	key := func(n int) [][]byte {
		return [][]byte{{0xc0}, {0xc4, 0}, bin(n-1, 7), bin(n+1, 8), bin(3, 9), many(n, 4), many(n+1, 5), {0x92, 6, 6}, {0xa2, 'h', 'i'}}
	}
	sigMore := [][]byte{{0xc0}, {0xc4, 0}, bin(1423, 1), bin(1424, 1), many(1424, 1), {0xa3, 1, 2, 3}, {0x82, 1, 2, 3, 4}}
	sub := func(b byte) []byte {
		return object("PK", bin(32, b), "PKSig", bin(64, b+1), "SK", bin(64, b+2), "sig2", bin(64, b+3))
	}
	subs := [][]byte{
		{0xc0}, {0x90}, arr(sub(20)), arr([]byte{0x80}), arr([]byte{0xc0}), arr(sub(1), sub(2), sub(3)),
		arr(object("PK", bin(32, 50)), object("SK", bin(3, 51))), arr(object("PK", bin(33, 1), "sig2", bin(63, 1), "PKSig", []byte{0xc0}, "SK", many(64, 3))),
		arr(object("SK", many(65, 3))), arr(object("PKsig", bin(64, 1))), arr(object("PK", []byte{1})), {0x81, 0x80, 0x80}, many(16, 0x80),
	}
	return []kind{
		{"HashFactory", func() codec { return &crypto.HashFactory{} }, map[string][]byte{"t": {1}},
			map[string][][]byte{"t": {{0xc0}, {0}, {3}, {4}, {0xd0, 2}, {0xcd, 0xff, 0xff}, {0xce, 0, 1, 0, 0}}}},
		{"Proof", func() codec { return &merklearray.Proof{} }, proof, proofMore},
		{"SingleLeafProof", func() codec { return &merklearray.SingleLeafProof{} }, proof, nil},
		{"Tree", func() codec { return &merklearray.Tree{} }, tree, treeMore},
		{"FalconSigner", func() codec { return &crypto.Falcon1024Signer{} },
			map[string][]byte{"pk": bin(pk, 1), "sk": bin(sk, 2)}, map[string][][]byte{"pk": key(pk), "sk": key(sk)}},
		{"FalconVerifier", func() codec { return &crypto.Falcon1024Verifier{} },
			map[string][]byte{"k": bin(pk, 1)}, map[string][][]byte{"k": key(pk)}},
		{"Verifier", func() codec { return &merklesignature.Verifier{} },
			map[string][]byte{"cmt": bin(64, 1), "lf": {0xcd, 1, 0}}, map[string][][]byte{"cmt": key(64), "lf": {{0xc0}, {0}, {0xd1, 1, 0}}}},
		{"Signature", func() codec { return &merklesignature.Signature{} },
			map[string][]byte{"idx": {5}, "prf": mapOf(proof), "sig": bin(100, 1), "vkey": object("k", bin(pk, 1))},
			map[string][][]byte{
				"idx": {{0xc0}, {0}}, "prf": {{0xc0}, {0x80}, object("td", []byte{9}), object("pth", paths[3]), {0x90}},
				"sig": sigMore, "vkey": {{0xc0}, {0x80}, object("k", []byte{0xc0}), object("k", []byte{0x91, 3})},
			}},
		{"SignerContext", func() codec { return &merklesignature.SignerContext{} }, context, contextMore},
		{"Secrets", func() codec { return &merklesignature.Secrets{} }, context, nil},
		{"OneTimeSignatureSecrets", func() codec { return &crypto.OneTimeSignatureSecretsPersistent{} },
			map[string][]byte{
				"First": {3}, "OneTimeSignatureVerifier": bin(32, 1), "Sub": arr(sub(1), sub(5)), "firstoff": {4},
				"offkeys": arr(sub(9)), "offpk2": bin(32, 2), "offpk2sig": bin(64, 3),
			},
			map[string][][]byte{
				"First": {{0xc0}, {0}, {0xd0, 1}, {0xff}}, "OneTimeSignatureVerifier": key(32), "Sub": subs, "firstoff": {{0xc0}, {0}, {0xc3}},
				"offkeys": subs, "offpk2": key(32), "offpk2sig": key(64),
			}},
	}
}

// cuts are the lengths to cut a body of n bytes at: all of a short one, the
// ends and a sample of a long one.
func cuts(n int) (out []int) {
	for i := 0; i < n; i++ {
		if n <= 300 || i < 60 || i > n-12 || i%131 == 0 {
			out = append(out, i)
		}
	}
	return
}

// bodies are the inputs made from the fields of one type.
func bodies(fields map[string][]byte, more map[string][][]byte) (out [][]byte) {
	add := func(b ...[]byte) { out = append(out, cat(b...)) }
	whole := mapOf(fields)
	names := sorted(fields)
	add(whole)
	add(whole, []byte{0xc1, 1, 2})
	add([]byte{0xde, 0, byte(len(fields))}, whole[1:])
	add([]byte{0xdf, 0, 0, 0, byte(len(fields))}, whole[1:])
	add([]byte{0x80 | byte(len(fields)+1)}, whole[1:], str("zz"), []byte{0xc0})
	add([]byte{0x80 | byte(len(fields)+1)}, whole[1:])
	for _, n := range cuts(len(whole)) {
		add(whole[:n])
	}
	for _, v := range values {
		add(unhex(v))
		add([]byte{0x81}, unhex(v), []byte{1})
	}
	// the fields next to the one that varies, the long keys cut to a few bytes
	beside := map[string][]byte{}
	for n, f := range fields {
		if beside[n] = f; len(f) > 500 {
			beside[n] = bin(5, 9)
		}
	}
	reversed := []byte{whole[0]}
	for i := len(names) - 1; i >= 0; i-- {
		reversed = cat(reversed, str(names[i]), fields[names[i]])
	}
	add(reversed)
	for _, k := range names {
		// the key in each string form, one letter off, and not UTF-8
		for _, form := range [][]byte{{0xd9}, {0xda, 0}, {0xdb, 0, 0, 0}, {0xc4}, {0xc5, 0}, {0xc6, 0, 0, 0}} {
			add([]byte{0x81}, form, []byte{byte(len(k))}, []byte(k), fields[k])
			add([]byte{0x81}, form)
		}
		add(object(k+"x", fields[k]))
		add([]byte{0x81, 0xa0 | byte(len(k)+1)}, []byte(k), []byte{0xff}, fields[k])
		add([]byte{0x81}, str(k))

		single := make([][]byte, 0, len(values)+len(more[k]))
		for _, v := range values {
			single = append(single, unhex(v))
		}
		list := fields[k][0]>>4 == 9 || fields[k][0] == 0xdc
		for _, v := range append(single, more[k]...) {
			if list && v[0]&0xfe == 0xde {
				continue
			}
			with := map[string][]byte{}
			for n, f := range beside {
				with[n] = f
			}
			with[k] = v
			// (an array32 or map32 of the bytes that follow it: go allocates the subkeys,
			// `allocbound=-`, before it reads them)
			if len(v) != 1 || (v[0] != 0xdd && v[0] != 0xdf) || (k != "Sub" && k != "offkeys") {
				add(mapOf(with))
			}
			add(object(k, v))
		}
		// repeated: each value after each other one, then the first again
		all := append([][]byte{fields[k]}, more[k]...)
		rest := map[string][]byte{}
		for n, f := range beside {
			if n != k {
				rest[n] = f
			}
		}
		tail := mapOf(rest)[1:]
		for i, a := range all {
			for j, b := range all {
				add([]byte{0x80 | byte(len(rest)+2)}, str(k), a, str(k), b, tail)
				if len(all) <= 14 && len(a)+len(b) < 500 {
					c := all[(i+j)%len(all)]
					add([]byte{0x80 | byte(len(rest)+3)}, str(k), a, str(k), b, str(k), c, tail)
				}
			}
		}
	}
	return
}

type row struct {
	Type string   `json:"t,omitempty"`
	In   string   `json:"in"`
	Used int      `json:"used,omitempty"`
	Out  string   `json:"out,omitempty"`
	Keys *[][]any `json:"keys,omitempty"`
	Err  string   `json:"err,omitempty"`
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	seen := map[string]bool{}
	emit := func(r row) {
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		for _, b := range keyBodies() {
			if !seen[string(b)] {
				seen[string(b)] = true
				emit(decodeKeys(b))
			}
		}
		return
	}
	for _, k := range kinds() {
		for _, b := range bodies(k.fields, k.more) {
			id := k.name + string(b)
			if seen[id] {
				continue
			}
			seen[id] = true
			r := row{Type: k.name, In: hex.EncodeToString(b)}
			z := k.fresh()
			rest, err := z.UnmarshalMsg(b)
			if err != nil {
				r.Err = err.Error()
			} else {
				r.Used, r.Out = len(b)-len(rest), hex.EncodeToString(z.MarshalMsg(nil))
			}
			emit(r)
		}
	}
}

func decodeKeys(b []byte) (r row) {
	r.In = hex.EncodeToString(b)
	var keys account.StateProofKeys
	if err := protocol.NewDecoder(bytes.NewReader(b)).Decode(&keys); err != nil {
		r.Err = err.Error()
		return
	}
	list := [][]any{}
	for _, k := range keys {
		var key any
		if k.Key != nil {
			key = hex.EncodeToString(protocol.Encode(k.Key))
		}
		list = append(list, []any{k.Round, key})
	}
	r.Keys = &list
	return
}

func keyBodies() (out [][]byte) {
	key := object("pk", bin(crypto.Falcon1024PublicKeySize, 1), "sk", bin(crypto.Falcon1024PrivateKeySize, 2))
	pair := map[string][]byte{"rnd": {0xcd, 1, 0}, "key": key}
	short := object("pk", bin(3, 4))
	more := map[string][][]byte{"rnd": {{0xc0}, {0}, {0xd0, 3}}, "key": {{0xc0}, {0x80}, short, {0x92, 0xc4, 1, 1, 0xc4, 1, 2}}}
	for _, b := range bodies(pair, more) {
		out = append(out, cat([]byte{0x91}, b))
	}
	for _, v := range values {
		b := unhex(v)
		out = append(out, b, cat([]byte{0x92, 0x80}, b), cat([]byte{0x91, 0x92}, b, []byte{0x80}), cat([]byte{0x91, 0x92, 5}, b),
			cat([]byte{0x91, 0x93, 5, 0x80}, b), cat([]byte{0x91}, object("key", object("sk", b))), cat([]byte{0x91}, object("key", cat([]byte{0x92, 0xc0}, b))))
	}
	out = append(out, many(1000, 0x80), many(1001, 0x80), many(3000, 0xc0), many(200, 0x81, 0xa3, 'r', 'n', 'd', 7),
		cat([]byte{0x91}, mapOf(pair), []byte{0xc1}))
	return
}
