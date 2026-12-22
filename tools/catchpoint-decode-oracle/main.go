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

// catchpoint-decode-oracle decodes a mutated corpus of the msgpack sections and
// blobs of a catchpoint file with go-algorand's generated decoders
// (`trackerdb.BaseAccountData`, `ResourcesData`, `BaseOnlineAccountData`,
// `ledger.CatchpointFileHeader`, `CatchpointSnapshotChunkV6`). Every struct key
// is written with every shape of value in `alts`, the keys themselves with every
// shape of key, and every base truncated at every byte.
//
// Output, one line per input: `<type> <input hex> <result>`, the result being
// `-` when go rejects the input, `=` when go's canonical re-encoding of the
// decoded value is the input itself, else that re-encoding in hex.
//
// Copy to ../go-algorand/cmd/catchpoint-decode-oracle/, `make libsodium`, then
//
//	go run ./cmd/catchpoint-decode-oracle \
//	  | gzip -9n > <algod-rust>/crates/core/algo-ledger/tests/fixtures/catchpoint_decode_go.txt.gz
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/store/trackerdb"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/msgp/msgp"
)

type object interface {
	msgp.Marshaler
	msgp.Unmarshaler
}

var out = bufio.NewWriter(os.Stdout)
var seen = map[string]bool{}

func emit(kind, in string) {
	if seen[kind+in] {
		return
	}
	seen[kind+in] = true
	raw, err := hex.DecodeString(in)
	if err != nil {
		panic(in)
	}
	var v object
	switch kind {
	case "account":
		v = &trackerdb.BaseAccountData{}
	case "resource":
		v = &trackerdb.ResourcesData{}
	case "online":
		v = &trackerdb.BaseOnlineAccountData{}
	case "header":
		v = &ledger.CatchpointFileHeader{}
	case "chunk":
		v = &ledger.CatchpointSnapshotChunkV6{}
	}
	res := "-"
	if protocol.Decode(raw, v) == nil {
		if res = hex.EncodeToString(protocol.Encode(v)); res == in {
			res = "="
		}
	}
	fmt.Fprintf(out, "%s %s %s\n", kind, in, res)
}

func str(s string) string { return fmt.Sprintf("%02x%x", 0xa0+len(s), s) }

// alts is one value of every msgpack shape, valid and invalid.
var alts = []string{
	"c0", "c2", "c3", "c1", "00", "01", "02", "7f", "e0", "ff",
	"cc01", "ccff", "cc", "cd0001", "cdffff", "cd00", "ce00000001", "ceffffffff", "ce000000",
	"cf0000000000000001", "cf0000000100000000", "cfffffffffffffffff", "cf00000000000000",
	"d001", "d0ff", "d0", "d10001", "d1ffff", "d100", "d200000001", "d2ffffffff", "d2000000",
	"d30000000000000001", "d3ffffffffffffffff", "d300000000000000",
	"ca3f800000", "ca3f80", "cb3ff0000000000000", "cb3ff0",
	"a0", "a161", "a2ff80", "a261", "d90161", "d902ff", "d9", "da000161", "da000261", "da00", "db0000000161", "db0000000261", "db0000",
	"c400", "c40101", "c4020102", "c40201", "c4", "c500020102", "c5000201", "c500", "c6000000020102", "c60000000201", "c60000",
	"90", "920102", "9201", "91cc80", "91cd0100", "91a161", "91c0", "dc00020102", "dc0002", "dc00", "dd000000020102", "dd00000002", "dd0000",
	"80", "810102", "8101", "81a1610a", "81a16181a274740281", "81a16181a2756907", "81a16182a274740ba27562c0", "de00010102", "de0001", "de00", "df000000010102", "df00000001", "df0000",
	"d40102", "d401", "d5010203", "d50102", "d60102030405", "d601020304", "d7010203040506070809", "d70102030405060708",
	"d80102030405060708090a0b0c0d0e0f1011", "d80102030405060708090a0b0c0d0e0f10",
	"c7010102", "c70101", "c701", "c800010102", "c8000101", "c80001", "c9000000010102", "c90000000101", "c900000001",
	"", strings.Repeat("91", 300) + "c0",
	"c420" + strings.Repeat("11", 32), "c421" + strings.Repeat("22", 33), "a3" + "313233",
}

// widths tells a uint8, uint32, uint64, bool, string and [N]byte field apart.
var widths = []string{"c0", "c3", "05", "ccff", "cd0100", "ceffffffff", "cf0000000100000000", "a161", "c40101", "920102"}

// repeats are the second values of a repeated key.
var repeats = map[string]bool{"c0": true, "c2": true, "01": true, "ccff": true, "a0": true, "a161": true, "c400": true, "c40101": true,
	"90": true, "920102": true, "80": true, "81a16182a274740ba27562c0": true, "81a16181a274740281": true, "810102": true}

// keyAlts writes a one-character key in every shape a key can have.
func keyAlts(key string) []string {
	k := hex.EncodeToString([]byte(key))
	n := len(key)
	return []string{
		fmt.Sprintf("d9%02x%s", n, k), fmt.Sprintf("da%04x%s", n, k), fmt.Sprintf("db%08x%s", n, k),
		fmt.Sprintf("c4%02x%s", n, k), fmt.Sprintf("c5%04x%s", n, k), fmt.Sprintf("c6%08x%s", n, k),
		fmt.Sprintf("%02x%s", 0x90+n, k), fmt.Sprintf("81%s", k), "c0", "a0", "a1ff", "a17a7a", "01", "d9", "d9017a",
	}
}

// shape is the first digit of a value, one class per msgpack type.
func shape(v string) string { return v[:1] }

// field is a struct key and its usual value.
type field struct{ key, val string }

// mutate emits the struct `fields` inside `wrap` (a format with one %s).
func mutate(kind, wrap string, fields []field) {
	one := func(entries ...string) {
		emit(kind, fmt.Sprintf(wrap, fmt.Sprintf("%02x%s", 0x80+len(entries)/2, strings.Join(entries, ""))))
	}
	shapes := map[string]int{}
	for i, f := range fields {
		// fields of one type share a decoder: the third and later ones get
		// only the values that tell their width
		values := alts
		if shapes[shape(f.val)]++; kind != "chunk" && shapes[shape(f.val)] > 2 {
			values = widths
		}
		// a neighbour after the value shows where the decoder resumes
		next := fields[(i+1)%len(fields)]
		for _, a := range values {
			one(str(f.key), a, str(next.key), next.val)
			// a repeated key decodes into the field again
			if repeats[a] {
				one(str(f.key), f.val, str(f.key), a)
			}
		}
	}
	for _, k := range keyAlts(fields[0].key) {
		one(k, fields[0].val, str(fields[1].key), fields[1].val)
	}
	// every shape in place of the struct itself
	for _, a := range alts {
		emit(kind, fmt.Sprintf(wrap, a))
	}
	var all []string
	for _, f := range fields {
		all = append(all, str(f.key), f.val)
	}
	full := fmt.Sprintf(wrap, fmt.Sprintf("de%04x%s", len(fields), strings.Join(all, "")))
	for n := 0; n <= len(full); n += 2 {
		emit(kind, full[:n])
	}
}

func uints(keys string) (r []field) {
	for i, k := range keys {
		r = append(r, field{string(k), fmt.Sprintf("0%x", i%7+1)})
	}
	return
}

func main() {
	defer out.Flush()
	b32, b64 := "c420"+strings.Repeat("ab", 32), "c440"+strings.Repeat("cd", 64)
	mutate("account", "%s", append(uints("abcdfghijklmnpqCDEz"),
		field{"o", "c3"}, field{"e", b32}, field{"A", b32}, field{"B", b32}, field{"F", b64}))
	kv := "82" + str("x") + "81" + str("ui") + "01" + str("y") + "82" + str("tb") + str("v") + str("tt") + "01"
	mutate("resource", "%s", append(uints("ablnotuvwxyzA"),
		field{"c", "c3"}, field{"m", "c3"}, field{"C", "c3"}, field{"D", "c3"},
		field{"d", str("U")}, field{"e", str("N")}, field{"f", str("L")},
		field{"g", b32}, field{"h", b32}, field{"i", b32}, field{"j", b32}, field{"k", b32}, field{"B", b32},
		field{"p", kv}, field{"q", "c40106"}, field{"r", "c40107"}, field{"s", kv}))
	// a TealValue inside a TealKeyValue
	mutate("resource", "81"+str("s")+"81"+str("k")+"%s", []field{{"tt", "01"}, {"tb", str("v")}, {"ui", "05"}})
	mutate("online", "%s", append(uints("CDEVWYZ"), field{"X", "c3"}, field{"A", b32}, field{"B", b32}, field{"F", b64}))

	count := "82" + str("mon") + "05" + str("rwd") + "01"
	mutate("header", "%s", []field{{"version", "ccca"}, {"balancesRound", "05"}, {"blocksRound", "06"},
		{"accountTotals", "81" + str("online") + count}, {"accountsCount", "01"}, {"chunksCount", "02"}, {"kvsCount", "03"},
		{"onlineAccountsCount", "04"}, {"onlineRoundParamsCount", "05"}, {"catchpoint", str("7#AB")}, {"blockHeaderDigest", b32}})
	mutate("header", "81"+str("accountTotals")+"%s",
		[]field{{"online", count}, {"offline", count}, {"notpart", count}, {"rwdlvl", "07"}})
	mutate("header", "81"+str("accountTotals")+"81"+str("online")+"%s", []field{{"mon", "05"}, {"rwd", "01"}})

	acct := "81a16205"
	bl := "82" + str("a") + b32 + str("b") + acct
	kvs := "82" + str("k") + "c40101" + str("v") + "c40102"
	oa := "82" + str("addr") + b32 + str("upd") + "05"
	orp := "82" + str("rnd") + "05" + str("data") + acct
	mutate("chunk", "%s", []field{{"bl", "91" + bl}, {"kv", "91" + kvs}, {"oa", "91" + oa}, {"orp", "91" + orp}})
	mutate("chunk", "81"+str("bl")+"91%s", []field{{"a", b32}, {"b", acct}, {"c", "8201" + acct + "02" + acct}, {"e", "c3"}})
	mutate("chunk", "81"+str("kv")+"91%s", []field{{"k", "c40101"}, {"v", "c40102"}})
	mutate("chunk", "81"+str("oa")+"91%s", []field{{"addr", b32}, {"upd", "05"}, {"nob", "06"}, {"vlv", "07"}, {"data", acct}})
	mutate("chunk", "81"+str("orp")+"91%s", []field{{"rnd", "05"}, {"data", acct}})

	// allocbounds: one element more than go allows, and the limit itself
	for _, n := range []int{512, 513} {
		for _, k := range []string{"bl", "kv", "oa", "orp"} {
			emit("chunk", "81"+str(k)+fmt.Sprintf("dc%04x", n)+strings.Repeat("80", n))
		}
		emit("chunk", "81"+str("bl")+fmt.Sprintf("de%04x", n/2)+strings.Repeat("80", n))
	}
	for _, n := range []int{128, 129} {
		emit("chunk", "81"+str("kv")+"9181"+str("k")+fmt.Sprintf("c4%02x", n)+strings.Repeat("61", n))
	}
	emit("chunk", "81"+str("kv")+"9181"+str("v")+"c58001")
	emit("chunk", "81"+str("bl")+"9181"+str("c")+"df000493e1")
	emit("chunk", "81"+str("bl")+"9181"+str("c")+"df000493e0")
}
