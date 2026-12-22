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

// Command go-codec-msgpack-oracle is the parity oracle of the go-codec msgpack
// decoder behind `goal node pendingtxns` (issue #2875): it decodes bodies as
// libgoal's GetParsedPendingTransactions does (protocol.DecodeReflect into a
// libgoal.PendingTransactions) and prints what go was left with.
//
// Input: the JSON lines of raw_submit_texts.jsonl (issue #2492), whose
// "body_hex" are whole, cut, corrupted and retyped transactions. Each distinct
// body is decoded as the only element of "top-transactions"; bodies for the
// answer's own shape are added below. Output, one JSON line per body:
//
//	{"name", "body": hex (absent for a body of the input), "err": go's text}
//	{"name", "body": .., "total": n, "txns": [protocol.EncodeReflect, hex]}
//
// "err" is base64 as "err_b64" when it is not UTF-8.
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/go-codec-msgpack-oracle
//	cp tools/go-codec-msgpack-oracle/main.go ../go-algorand/cmd/go-codec-msgpack-oracle/
//	(cd ../go-algorand && go build -o /tmp/go-codec-msgpack-oracle ./cmd/go-codec-msgpack-oracle)
//	/tmp/go-codec-msgpack-oracle < crates/node/algo-rest-api/tests/fixtures/raw_submit_texts.jsonl \
//	  | gzip -9n > crates/tools/goal-rust/tests/fixtures/go_codec_msgpack_decode.jsonl.gz
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/algorand/go-algorand/libgoal"
	"github.com/algorand/go-algorand/protocol"
)

type result struct {
	Name   string   `json:"name"`
	Body   *string  `json:"body,omitempty"`
	Err    string   `json:"err,omitempty"`
	ErrB64 string   `json:"err_b64,omitempty"`
	Total  uint64   `json:"total,omitempty"`
	Txns   []string `json:"txns,omitempty"`
}

func decode(name string, body []byte) (r result) {
	r.Name = name
	var txns libgoal.PendingTransactions
	if err := protocol.DecodeReflect(body, &txns); err != nil {
		if utf8.ValidString(err.Error()) {
			r.Err = err.Error()
		} else {
			r.ErrB64 = base64.StdEncoding.EncodeToString([]byte(err.Error()))
		}
		return
	}
	r.Total = txns.TotalTransactions
	for i := range txns.TopTransactions {
		r.Txns = append(r.Txns, hex.EncodeToString(protocol.EncodeReflect(&txns.TopTransactions[i])))
	}
	return
}

const topKey, totalKey = "top-transactions", "total-transactions"

func str(s string) []byte { return append([]byte{0xa0 | byte(len(s))}, s...) }

func cat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return
}

// wrap is {"top-transactions": [txn], "total-transactions": 1}.
func wrap(txn []byte) []byte {
	return cat([]byte{0x82}, str(topKey), []byte{0x91}, txn, str(totalKey), []byte{1})
}

// values are msgpack values of every type, at the edges of each width.
var values = []string{
	"c0", "c1", "c2", "c3", "00", "01", "7f", "ff", "e0", "cc00", "ccff", "cd0100", "cdffff",
	"ce00010000", "ceffffffff", "cf0000000100000000", "cfffffffffffffffff", "d000", "d07f", "d080",
	"d10080", "d17fff", "d1ffff", "d200008000", "d280000000", "d30000000080000000",
	"d37fffffffffffffff", "d3ffffffffffffffff", "ca3f800000", "cb3ff0000000000000",
	"a0", "a161", "d90161", "da000161", "db0000000161", "c400", "c40161", "c5000161", "c60000000161",
	"90", "9101", "9180", "91c0", "92c080", "dc0001c0", "dd00000001c0", "80", "810101", "81a161c0",
	"de0001a16101", "df00000001a16101", "d40100", "c7010100",
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	emit := func(r result) {
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}

	seen := map[string]bool{}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<26)
	for in.Scan() {
		var c struct {
			Name string `json:"name"`
			Body string `json:"body_hex"`
		}
		if err := json.Unmarshal(in.Bytes(), &c); err != nil {
			panic(err)
		}
		if seen[c.Body] {
			continue
		}
		seen[c.Body] = true
		body, err := hex.DecodeString(c.Body)
		if err != nil {
			panic(err)
		}
		emit(decode(c.Name, wrap(body)))
	}
	if in.Err() != nil {
		panic(in.Err())
	}

	own := func(name string, body []byte) {
		r := decode(name, body)
		h := hex.EncodeToString(body)
		r.Body = &h
		emit(r)
	}
	for i, v := range values {
		raw, _ := hex.DecodeString(v)
		own(fmt.Sprintf("answer_%02d", i), raw)
		own(fmt.Sprintf("total_%02d", i), cat([]byte{0x81}, str(totalKey), raw))
		own(fmt.Sprintf("top_%02d", i), cat([]byte{0x81}, str(topKey), raw))
		own(fmt.Sprintf("elem_%02d", i), cat([]byte{0x81}, str(topKey), []byte{0x92}, raw, []byte{0x80}))
		own(fmt.Sprintf("key_%02d", i), cat([]byte{0x81}, raw, []byte{1}))
		own(fmt.Sprintf("positional_%02d", i), cat([]byte{0x92, 0x91, 0x80}, raw))
		own(fmt.Sprintf("trailing_%02d", i), cat(wrap([]byte{0x80}), raw))
	}
	// A list longer than the slice go makes for it, an answer cut at each byte,
	// and the list given twice: longer, shorter and nil.
	many := func(n int) []byte {
		b := []byte{0xdc, byte(n >> 8), byte(n)}
		for i := 0; i < n; i++ {
			b = append(b, 0x80)
		}
		return b
	}
	own("many_300", cat([]byte{0x81}, str(topKey), many(300)))
	own("many_5000", cat([]byte{0x81}, str(topKey), many(5000)))
	own("many_5000_again", cat([]byte{0x82}, str(topKey), many(5000), str(topKey), many(4500)))
	whole := wrap(cat([]byte{0x81}, str("txn"), []byte{0x82}, str("fee"), []byte{0xcd, 3, 0xe8}, str("note"), []byte{0xc4, 2, 1, 2}))
	for i := range whole {
		own(fmt.Sprintf("cut_%02d", i), whole[:i])
	}
	fee := func(n byte) []byte { return cat([]byte{0x81}, str("txn"), []byte{0x81}, str("fee"), []byte{n}) }
	note := func(b ...byte) []byte {
		return cat([]byte{0x81}, str("txn"), []byte{0x81}, str("note"), []byte{0xc4, byte(len(b))}, b)
	}
	lists := [][]byte{
		cat([]byte{0x92}, fee(1), note(1, 2, 3)), cat([]byte{0x91}, note(9)), {0x90}, {0xc0},
		cat([]byte{0x93}, note(7), []byte{0x80}, []byte{0xc0}), {0x93, 0x80, 0x80, 0x80},
	}
	for i, a := range lists {
		for j, b := range lists {
			for k, c := range lists {
				own(fmt.Sprintf("again_%d%d%d", i, j, k), cat([]byte{0x83}, str(topKey), a, str(topKey), b, str(topKey), c))
			}
		}
	}

	// Fields given twice, each value after each other one: what is there
	// already is decoded into. A repeated key of the state proof's reveals
	// decodes into a copy that reflect cannot set.
	inTxn := func(name string, key string, vals [][]byte) {
		for i, a := range vals {
			for j, b := range vals {
				txn := cat([]byte{0x82}, str(key), a, str(key), b)
				own(fmt.Sprintf("twice_%s_%d_%d", name, i, j), wrap(cat([]byte{0x81}, str("txn"), txn)))
			}
		}
	}
	array := func(n int, elem ...byte) []byte {
		b := []byte{0xdc, byte(n >> 8), byte(n)}
		for i := 0; i < n; i++ {
			b = append(b, elem...)
		}
		return b
	}
	bin := func(n int) []byte { return cat([]byte{0xc5, byte(n >> 8), byte(n)}, make([]byte, n)) }
	inTxn("note", "note", [][]byte{{0xc0}, {0xc4, 0}, {0xc4, 3, 1, 2, 3}, {0x92, 5, 0xc0}, {0x90}, {0x81, 7, 8}, array(300, 1), {0x91, 0xcd, 1, 0}})
	inTxn("snd", "snd", [][]byte{{0xc0}, bin(31), bin(33), array(32, 1), array(33, 1), {0x91, 0xc0}, {0x90}, {0x81, 1, 2}, {0x92, 1, 0xa0}})
	inTxn("apaa", "apaa", [][]byte{{0xc0}, {0x90}, {0x92, 0xc4, 1, 1, 0xc0}, {0x91, 0xa1, 'a'}, {0x81, 0xc4, 0, 0x91, 3}, array(20, 0xc4, 1, 9)})
	inTxn("apas", "apas", [][]byte{{0xc0}, {0x90}, {0x92, 1, 2}, {0x91, 0xc0}, {0x81, 3, 4}, array(40000, 1), array(33000, 0xcc, 200)})
	inTxn("apbx", "apbx", [][]byte{{0xc0}, {0x90}, {0x91, 0x81, 0xa1, 'i', 1}, {0x92, 0x80, 0x81, 0xa1, 'n', 0xc4, 1, 1}, array(9000, 0x80)})
	inTxn("hb", "hb", [][]byte{{0xc0}, {0x80}, {0x81, 0xa2, 'k', 'd', 5}, cat([]byte{0x81}, str("a"), bin(32)), {0x91, 0xc0}})

	field := func(key string, v []byte) []byte { return cat([]byte{0x81}, str(key), v) }
	s := func(key string, v []byte) []byte { return field("s", field("s", field(key, v))) }
	path := func(v []byte) []byte { return s("prf", field("pth", v)) }
	reveals := [][]byte{
		{0xc0}, {0x80}, {0x90}, {0x92, 0xc0, 0xc0}, field("s", []byte{0xc0}), field("p", []byte{0x81, 0xa1, 'w', 9}),
		s("sig", []byte{0xc0}), s("sig", []byte{0xc4, 0}), s("sig", []byte{0xc4, 3, 1, 2, 3}), s("sig", []byte{0xc4, 1, 9}),
		s("sig", []byte{0x90}), s("sig", []byte{0x92, 4, 5}), s("sig", []byte{0x91, 6}), s("sig", array(300, 1)),
		s("idx", []byte{7}), s("idx", []byte{0xc0}), s("vkey", field("k", []byte{0xc4, 1, 1})),
		field("p", field("p", field("cmt", []byte{0xc4, 1, 1}))), field("p", field("p", field("cmt", []byte{0xc0}))),
		path([]byte{0xc0}), path([]byte{0x90}), path([]byte{0x92, 0xc4, 1, 1, 0xc4, 1, 2}), path([]byte{0x91, 0xc4, 2, 3, 4}),
		path([]byte{0x91, 0xc0}), path([]byte{0x93, 0xc4, 0, 0xc4, 0, 0xc4, 0}), path(array(12000, 0xc0)),
	}
	for i, a := range reveals {
		for j, b := range reveals {
			r := cat([]byte{0x82, 1}, a, []byte{1}, b)
			own(fmt.Sprintf("twice_reveal_%d_%d", i, j), wrap(field("txn", field("sp", field("r", r)))))
		}
	}
}
