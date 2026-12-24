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

// Command genesis-oracle records what go-algorand makes of a genesis.json
// (issue #2875): it decodes each text as algod's loadGenesis does
// (protocol.DecodeJSON into a bookkeeping.Genesis), then opens a ledger from
// it as algod does (Genesis.Balances, data.LoadLedger).
//
// It writes crates/core/algo-ledger/tests/fixtures/genesis_go.jsonl, which
// tests/genesis_go_parity.rs compares algo-ledger's reading against. Each line
// is {"name", "body": base64 of the text, and either "decode": go-codec's
// error, or "id", "hash" and either "refused": the error (or "panic") of opening
// the ledger, or "block": the genesis block in msgpack, "accounts" and
// "totals" of the ledger}.
//
// A text go-codec never finishes decoding (an array cut after a comma) is not
// recorded: this program would not finish either.
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/genesis-oracle
//	cp tools/genesis-oracle/main.go ../go-algorand/cmd/genesis-oracle/
//	(cd ../go-algorand && go build -o /tmp/genesis-oracle ./cmd/genesis-oracle)
//	/tmp/genesis-oracle > crates/core/algo-ledger/tests/fixtures/genesis_go.jsonl
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
)

type account struct {
	Addr   string `json:"addr"`
	Status byte   `json:"status"`
	Algos  uint64 `json:"algos"`
	Data   string `json:"data"`
}

type row struct {
	Name     string    `json:"name"`
	Body     string    `json:"body"`
	Decode   string    `json:"decode,omitempty"`
	ID       []byte    `json:"id,omitempty"`
	Hash     string    `json:"hash,omitempty"`
	Refused  string    `json:"refused,omitempty"`
	Block    string    `json:"block,omitempty"`
	Accounts []account `json:"accounts,omitempty"`
	Totals   []uint64  `json:"totals,omitempty"`
}

func addr(b byte) string {
	var a basics.Address
	for i := range a {
		a[i] = b
	}
	return a.String()
}

func b64(n int, b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{b}), n)))
}

// open opens a ledger from g as algod does.
func open(g bookkeeping.Genesis, out *row) (err error) {
	defer func() {
		if p := recover(); p != nil {
			// the text of the panic is the runtime's, not one to compare
			err = errors.New("panic")
		}
	}()
	bal, err := g.Balances()
	if err != nil {
		return err
	}
	log := logging.NewLogger()
	log.SetOutput(io.Discard)
	l, err := data.LoadLedger(log, "genesis-oracle-"+out.Name, true, g.Proto, bal, g.ID(), g.Hash(), config.GetDefaultLocal())
	if err != nil {
		return err
	}
	defer l.Close()
	blk, err := l.Block(0)
	if err != nil {
		return err
	}
	out.Block = base64.StdEncoding.EncodeToString(protocol.Encode(&blk))
	// the zero address stands for one the file does not name
	seen := map[string]bool{}
	for _, a := range append([]string{g.FeeSink, g.RewardsPool, addr(0)}, names(g)...) {
		if seen[a] {
			continue
		}
		seen[a] = true
		ad, _, err := l.LookupWithoutRewards(0, must(basics.UnmarshalChecksumAddress(a)))
		if err != nil {
			return err
		}
		full := struct {
			Vote, Sel, StPrf []byte
			Fst, Lst         basics.Round
			KD, Base         uint64
		}{ad.VoteID[:], ad.SelectionID[:], ad.StateProofID[:], ad.VoteFirstValid, ad.VoteLastValid, ad.VoteKeyDilution, ad.RewardsBase}
		out.Accounts = append(out.Accounts, account{a, byte(ad.Status), ad.MicroAlgos.Raw, string(must(json.Marshal(full)))})
	}
	_, t, err := l.LatestTotals()
	if err != nil {
		return err
	}
	out.Totals = []uint64{
		t.Online.Money.Raw, t.Online.RewardUnits,
		t.Offline.Money.Raw, t.Offline.RewardUnits,
		t.NotParticipating.Money.Raw, t.NotParticipating.RewardUnits,
	}
	return nil
}

func names(g bookkeeping.Genesis) (out []string) {
	for _, a := range g.Allocation {
		out = append(out, a.Address)
	}
	return
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	enc := json.NewEncoder(os.Stdout)
	record := func(name, body string) {
		out := row{Name: name, Body: base64.StdEncoding.EncodeToString([]byte(body))}
		var g bookkeeping.Genesis
		if err := protocol.DecodeJSON([]byte(body), &g); err != nil {
			out.Decode = err.Error()
		} else {
			h := g.Hash()
			out.ID, out.Hash = []byte(g.ID()), base64.StdEncoding.EncodeToString(h[:])
			if err := open(g, &out); err != nil {
				out.Refused = err.Error()
				out.Block, out.Accounts, out.Totals = "", nil, nil
			}
		}
		if err := enc.Encode(out); err != nil {
			panic(err)
		}
	}

	online := fmt.Sprintf(`"onl": 1, "sel": "%s", "vote": "%s", "stprf": "%s", "voteFst": 1, "voteLst": 3000000, "voteKD": 10000`,
		b64(32, 1), b64(32, 2), b64(64, 3))
	base := `{
  "alloc": [
    {"addr": "` + addr(7) + `", "comment": "RewardsPool", "state": {"algo": 125000000000000, "onl": 2}},
    {"addr": "` + addr(8) + `", "comment": "FeeSink", "state": {"algo": 100000, "onl": 2}},
    {"addr": "` + addr(1) + `", "comment": "Wallet1", "state": {"algo": 5000000000000, ` + online + `}},
    {"addr": "` + addr(2) + `", "comment": "", "state": {"algo": 1999999}}
  ],
  "fees": "` + addr(8) + `",
  "id": "v1",
  "network": "net",
  "proto": "` + string(protocol.ConsensusCurrentVersion) + `",
  "rwd": "` + addr(7) + `",
  "timestamp": 1560211200,
  "comment": "a comment",
  "devmode": true
}`
	record("base", base)
	// with replaces the one occurrence of old in the base text
	with := func(name, old, new string) {
		if strings.Count(base, old) != 1 {
			panic(name)
		}
		record(name, strings.Replace(base, old, new, 1))
	}
	for _, v := range []protocol.ConsensusVersion{
		protocol.ConsensusV7, protocol.ConsensusV14, protocol.ConsensusV15, protocol.ConsensusV16,
		protocol.ConsensusV25, protocol.ConsensusV26, protocol.ConsensusV37, protocol.ConsensusV38,
		protocol.ConsensusFuture, "nosuch", "",
	} {
		with("proto/"+string(v), string(protocol.ConsensusCurrentVersion), string(v))
	}

	wallet2 := `"comment": "", "state": {"algo": 1999999}`
	// fields left out
	for _, f := range [][2]string{
		{"alloc-addr", `"addr": "` + addr(2) + `", `},
		{"alloc-comment", `"comment": "", `},
		{"alloc-state", `, "state": {"algo": 1999999}`},
		{"algo", `"algo": 1999999`},
		{"fees", `"fees": "` + addr(8) + `",`},
		{"id", `"id": "v1",`},
		{"network", `"network": "net",`},
		{"proto", `"proto": "` + string(protocol.ConsensusCurrentVersion) + `",`},
		{"rwd", `"rwd": "` + addr(7) + `",`},
		{"timestamp", `"timestamp": 1560211200,`},
		{"devmode", `,
  "devmode": true`},
	} {
		with("without/"+f[0], f[1], "")
	}
	// fields go does not know, and names it knows in another case
	with("unknown/top", `"id": "v1"`, `"id": "v1", "extra": 1`)
	with("unknown/alloc", wallet2, wallet2+`, "extra": 1`)
	with("unknown/state", `{"algo": 1999999}`, `{"algo": 1999999, "extra": 1}`)
	with("unknown/case", `"network"`, `"Network"`)
	with("unknown/empty", `"id": "v1"`, `"id": "v1", "": 1`)
	// null
	with("null/id", `"v1"`, `null`)
	with("null/state", `{"algo": 1999999}`, `null`)
	with("null/timestamp", `1560211200`, `null`)
	with("null/algo", `1999999`, `null`)
	with("null/comment", `"a comment"`, `null`)
	with("null/vote", `"`+b64(32, 2)+`"`, `null`)
	// numbers
	for _, n := range []string{`"1999999"`, `2e6`, `2.5e6`, `1.5`, `-1`, `0`, `18446744073709551615`,
		`18446744073709551616`, `true`, `"x"`, `[1]`, `{}`, `01`, `+5`, `9223372036854775807`, `9223372036854775808`} {
		with("algo/"+n, `1999999`, n)
	}
	for _, n := range []string{`-1`, `"5"`, `1e3`, `9223372036854775807`, `9223372036854775808`, `1.5`, `0`} {
		with("timestamp/"+n, `1560211200`, n)
	}
	for _, n := range []string{`0`, `2`, `3`, `255`, `256`, `-1`, `"1"`, `true`} {
		with("onl/"+n, `"onl": 1`, `"onl": `+n)
	}
	for _, n := range []string{`9223372036854775807`, `9223372036854775808`, `0`} {
		with("voteLst/"+n, `3000000`, n)
		with("voteFst/"+n, `"voteFst": 1`, `"voteFst": `+n)
		with("voteKD/"+n, `10000}`, n+`}`)
		record("voteLst-offline/"+n, strings.NewReplacer(`3000000`, n, `"onl": 1`, `"onl": 0`).Replace(base))
	}
	// what each status holds, and all of them together
	for _, n := range [][3]string{
		{"9223372036854775807", "9223372036854775807", "1"},
		{"9223372036854775807", "9223372036854775807", "2"},
		{"9223372036854775807", "9223372036854775807", "9223372036854775807"},
		{"9223372036854775808", "0", "0"},
		{"0", "0", "9223372036854775808"},
	} {
		record("supply/"+strings.Join(n[:], "/"), strings.NewReplacer(
			`5000000000000`, n[0], `125000000000000`, n[2], `1999999`, n[1], `100000,`, `0,`).Replace(base))
	}
	record("supply/of-two-accounts", strings.NewReplacer(`1999999`, `9223372036854775807`, `"onl": 1`, `"onl": 0`).Replace(base))
	for _, n := range []string{`false`, `1`, `0`, `"true"`, `null`} {
		with("devmode/"+n, `true`, n)
	}
	for _, n := range []string{`5`, `true`, `"\u00e9\n"`, "\"\xff\xfe\"", `["a"]`, `{}`, `""`, "\"\xc3\xa9\"", `"\ud83d\ude00"`, `"\ud83d"`} {
		with("comment/"+n, `"a comment"`, n)
	}
	with("id/bytes", `"v1"`, "\"v\xff\"")
	with("id/number", `"v1"`, `1`)
	// keys
	vote := `"` + b64(32, 2) + `"`
	for _, k := range [][2]string{
		{"short", `"` + b64(31, 2) + `"`}, {"long", `"` + b64(33, 2) + `"`}, {"empty", `""`},
		{"zero", `"` + b64(32, 0) + `"`}, {"unpadded", strings.Replace(vote, "=", "", 1)},
		{"not-base64", `"!!!!"`}, {"number", `5`}, {"array", `[1,2]`}, {"newline", strings.Replace(vote, "AgIC", `AgIC\n`, 1)},
	} {
		with("vote/"+k[0], vote, k[1])
	}
	with("stprf/short", b64(64, 3), b64(32, 3))
	// addresses
	with("addr/repeated", addr(2), addr(1))
	with("addr/lower-case", addr(2), strings.ToLower(addr(2)))
	with("addr/bad", addr(2), "AAAA")
	with("addr/checksum", addr(2), "B"+addr(2)[1:])
	with("addr/non-canonical", addr(2), addr(2)[:57]+"R")
	with("fees/not-allocated", `"fees": "`+addr(8)+`"`, `"fees": "`+addr(9)+`"`)
	with("fees/empty", `"fees": "`+addr(8)+`"`, `"fees": ""`)
	with("rwd/not-allocated", `"rwd": "`+addr(7)+`"`, `"rwd": "`+addr(9)+`"`)
	with("rwd/fees", `"rwd": "`+addr(7)+`"`, `"rwd": "`+addr(8)+`"`)
	record("fees/not-allocated-v14", strings.NewReplacer(
		`"fees": "`+addr(8)+`"`, `"fees": "`+addr(9)+`"`,
		string(protocol.ConsensusCurrentVersion), string(protocol.ConsensusV14)).Replace(base))
	// the alloc list
	head, tail := base[:strings.Index(base, "[")], base[strings.LastIndex(base, "]")+1:]
	record("alloc/empty", head+"[]"+tail)
	record("alloc/null", head+"null"+tail)
	record("alloc/object", head+"{}"+tail)
	record("alloc/string", head+`"x"`+tail)
	record("alloc/of-null", head+"[null]"+tail)
	// a name twice: the last one counts
	with("twice/id", `"id": "v1"`, `"id": "v1", "id": "v2"`)
	with("twice/state", `{"algo": 1999999}`, `{"algo": 1999999}, "state": {"onl": 2}`)
	with("twice/alloc", `"id": "v1"`, `"id": "v1", "alloc": [{"comment": "again"}]`)
	// the text as a whole
	record("text/empty", "")
	record("text/space", " \n")
	record("text/null", "null")
	record("text/array", "[]")
	record("text/array-of-fields", `["v1", "net"]`)
	record("text/string", `"x"`)
	record("text/number", `5`)
	record("text/object", `{}`)
	record("text/garbage", "not valid json")
	record("text/bom", "\xef\xbb\xbf"+base)
	record("text/trailing", base+" garbage")
	record("text/twice", base+base)
	record("text/cut", base[:len(base)-1])
	record("text/cut-in-string", base[:len(base)/2])
	record("text/comma-at-end", base[:len(base)-1]+",}")
	record("text/comment", "// x\n"+base)
}
