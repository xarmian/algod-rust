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
// Command avm-program-oracle runs go-algorand's logic package over a table of
// LogicSig programs and records what a node would decide: the verdict of the
// static check (logic.CheckSignature), the verdict, error text, cost and final
// stack of the evaluation (logic.EvalSignatureProgram).
//
// The table is generated here, not read: every field byte of every
// field-taking opcode over a group holding every transaction type, at every
// AVM version; every opcode byte over typed and mistyped stacks; hand-written
// failure cases after go's own testPanics tables; curve points on and off the
// curve and outside the subgroup; and seeded random programs (-rand N, -seed S).
//
// It writes crates/core/algo-avm/tests/fixtures/program_oracle.jsonl, which
// tests/program_oracle_parity.rs compares algod-rust's AVM against. The first
// line holds the transaction groups and block headers, each other line one
// program with the first and last version that share the outcome (the version
// byte is not part of "p").
//
//	mkdir -p ../go-algorand/cmd/avm-program-oracle
//	cp tools/avm-program-oracle/*.go ../go-algorand/cmd/avm-program-oracle/
//	(cd ../go-algorand && make libsodium && go build -o /tmp/avm-program-oracle ./cmd/avm-program-oracle)
//	rm -r ../go-algorand/cmd/avm-program-oracle
//	/tmp/avm-program-oracle > crates/core/algo-avm/tests/fixtures/program_oracle.jsonl
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"strings"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func fill(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func addr(seed byte) (a basics.Address) { copy(a[:], fill(32, seed)); return }

// ---- the ledger a LogicSig sees ----

type headers map[basics.Round]bookkeeping.BlockHeader

func (h headers) BlockHdr(r basics.Round) (bookkeeping.BlockHeader, error) {
	if hdr, ok := h[r]; ok {
		return hdr, nil
	}
	return bookkeeping.BlockHeader{}, fmt.Errorf("no header for round %d", r)
}

func (headers) GenesisHash() (d crypto.Digest) { copy(d[:], fill(32, 0x11)); return }

func makeHeaders() headers {
	var h bookkeeping.BlockHeader
	h.Round = 999
	h.TimeStamp = 1700000000
	copy(h.Seed[:], fill(32, 1))
	copy(h.Branch[:], fill(32, 2))
	copy(h.Branch512[:], fill(64, 3))
	copy(h.NativeSha512_256Commitment[:], fill(32, 4))
	copy(h.Sha256Commitment[:], fill(32, 5))
	copy(h.Sha512Commitment[:], fill(64, 6))
	h.FeeSink = addr(7)
	h.Proposer = addr(8)
	h.FeesCollected.Raw = 12345
	h.Bonus.Raw = 10_000_000
	h.ProposerPayout.Raw = 777
	h.TxnCounter = 4242
	h.CurrentProtocol = protocol.ConsensusV41
	bad := bookkeeping.BlockHeader{Round: 998, TimeStamp: -5}
	return headers{999: h, 998: bad, 997: {Round: 997}}
}

// ---- transaction groups ----

func header(t protocol.TxType) transactions.SignedTxn {
	var stx transactions.SignedTxn
	stx.Txn.Type = t
	stx.Txn.Sender = addr(0x20)
	stx.Txn.Fee.Raw = 1000
	stx.Txn.FirstValid = 1000
	stx.Txn.LastValid = 1500
	copy(stx.Txn.GenesisHash[:], fill(32, 0x11))
	return stx
}

// makeGroups returns: 0 a bare payment; 1 one transaction of every type, with
// every field set; 2 the same types with only their headers; 3 a rekeying
// payment; 4 a payment whose history window is empty.
func makeGroups() [][]transactions.SignedTxn {
	full := func(t protocol.TxType, set func(*transactions.Transaction)) transactions.SignedTxn {
		stx := header(t)
		stx.Txn.Note = []byte("a note")
		copy(stx.Txn.Lease[:], fill(32, 0x31))
		copy(stx.Txn.Group[:], fill(32, 0x32))
		set(&stx.Txn)
		return stx
	}
	page := fill(256, 0)
	big := append([]byte{8}, []byte(strings.Repeat(string(page), 20))...) // 5121 bytes, two pages
	rich := []transactions.SignedTxn{
		full(protocol.PaymentTx, func(tx *transactions.Transaction) {
			tx.Receiver, tx.CloseRemainderTo = addr(0x40), addr(0x41)
			tx.Amount.Raw = 1 << 40
		}),
		full(protocol.KeyRegistrationTx, func(tx *transactions.Transaction) {
			copy(tx.VotePK[:], fill(32, 0x42))
			copy(tx.SelectionPK[:], fill(32, 0x43))
			copy(tx.StateProofPK[:], fill(64, 0x44))
			tx.VoteFirst, tx.VoteLast, tx.VoteKeyDilution = 5, 6, 7
		}),
		full(protocol.KeyRegistrationTx, func(tx *transactions.Transaction) { tx.Nonparticipation = true }),
		full(protocol.AssetConfigTx, func(tx *transactions.Transaction) {
			tx.ConfigAsset = 55
			tx.AssetParams = basics.AssetParams{Total: 100, Decimals: 3, DefaultFrozen: true, UnitName: "UN",
				AssetName: "a name", URL: "http://x", Manager: addr(0x45), Reserve: addr(0x46), Freeze: addr(0x47), Clawback: addr(0x48)}
			copy(tx.AssetParams.MetadataHash[:], fill(32, 0x49))
		}),
		full(protocol.AssetTransferTx, func(tx *transactions.Transaction) {
			tx.XferAsset, tx.AssetAmount = 56, 57
			tx.AssetSender, tx.AssetReceiver, tx.AssetCloseTo = addr(0x4a), addr(0x4b), addr(0x4c)
		}),
		full(protocol.AssetFreezeTx, func(tx *transactions.Transaction) {
			tx.FreezeAsset, tx.FreezeAccount, tx.AssetFrozen = 58, addr(0x4d), true
		}),
		full(protocol.ApplicationCallTx, func(tx *transactions.Transaction) {
			tx.ApplicationID, tx.OnCompletion = 60, transactions.OptInOC
			tx.ApplicationArgs = [][]byte{[]byte("arg0"), {}, fill(8, 1)}
			tx.Accounts = []basics.Address{addr(0x4e), addr(0x4f)}
			tx.ForeignApps = []basics.AppIndex{61, 62}
			tx.ForeignAssets = []basics.AssetIndex{63, 64, 65}
			tx.LocalStateSchema = basics.StateSchema{NumUint: 1, NumByteSlice: 2}
			tx.GlobalStateSchema = basics.StateSchema{NumUint: 3, NumByteSlice: 4}
			tx.ApprovalProgram, tx.ClearStateProgram = big, big[:4097]
			tx.ExtraProgramPages, tx.RejectVersion = 2, 9
		}),
		full(protocol.ApplicationCallTx, func(tx *transactions.Transaction) {
			tx.ApplicationID = 66
			tx.Access = []transactions.ResourceRef{{Address: addr(0x50)}, {App: 67}, {Asset: 68}}
			tx.ApprovalProgram, tx.ClearStateProgram = []byte{8, 1}, big[:4096]
		}),
		full(protocol.StateProofTx, func(tx *transactions.Transaction) {}),
		full(protocol.HeartbeatTx, func(tx *transactions.Transaction) {}),
	}
	var bare []transactions.SignedTxn
	for _, stx := range rich {
		bare = append(bare, header(stx.Txn.Type))
	}
	rekey := header(protocol.PaymentTx)
	rekey.Txn.RekeyTo = addr(0x51)
	early := header(protocol.PaymentTx)
	early.Txn.FirstValid, early.Txn.LastValid = 0, 1000
	return [][]transactions.SignedTxn{{header(protocol.PaymentTx)}, rich, bare, {rekey}, {early}}
}

// ---- running one program ----

type outcome struct {
	Check string   `json:"ck,omitempty"` // CheckSignature's error
	Pass  bool     `json:"ok,omitempty"`
	Err   string   `json:"e,omitempty"`
	Cost  int      `json:"c,omitempty"`
	Stack []string `json:"s,omitempty"`
}

type caseIn struct {
	proto   protocol.ConsensusVersion
	program []byte // without the version byte
	group   int
	index   int
	args    [][]byte
}

type row struct {
	Program  string   `json:"p"`
	Versions []int    `json:"v"`
	Proto    string   `json:"proto,omitempty"` // "future" when absent
	Group    int      `json:"g,omitempty"`
	Index    int      `json:"i,omitempty"`
	Args     []string `json:"a,omitempty"`
	outcome
}

// value renders a stack value; a long one by its length and SHA-256.
func value(isBytes bool, b []byte, u uint64) string {
	if !isBytes {
		return fmt.Sprint(u)
	}
	if len(b) > 64 {
		return fmt.Sprintf("h%d:%x", len(b), sha256.Sum256(b))
	}
	return "x" + hex.EncodeToString(b)
}

type oracle struct {
	groups  [][]transactions.SignedTxn
	headers headers
	out     *json.Encoder
	rows    int
}

func (o *oracle) run(c caseIn, version int) (res outcome) {
	proto := config.Consensus[c.proto]
	program := append([]byte{byte(version)}, c.program...)
	group := append([]transactions.SignedTxn{}, o.groups[c.group]...)
	group[c.index].Lsig = transactions.LogicSig{Logic: program, Args: c.args}
	if err := logic.CheckSignature(program, logic.NewSigEvalParams(group, &proto, o.headers)); err != nil {
		// A node never evaluates a program the check rejects.
		res.Check = err.Error()
		return
	}
	pass, cx, err := logic.EvalSignatureProgram(program, c.args, c.index, logic.NewSigEvalParams(group, &proto, o.headers))
	res.Pass = pass
	res.Cost = cx.Cost()
	if err != nil {
		res.Err = err.Error()
		if strings.Contains(res.Err, "panic in TEAL Eval") {
			res.Err = strings.SplitN(res.Err, "\n", 2)[0]
		}
		if !strings.Contains(res.Err, "stack finished with bytes not int") {
			return
		}
	}
	for _, sv := range cx.Stack {
		res.Stack = append(res.Stack, value(sv.Bytes != nil, sv.Bytes, sv.Uint))
	}
	return
}

// emit runs c at every version, one row per distinct outcome with the first and
// last version that has it.
func (o *oracle) emit(c caseIn, versions ...int) {
	if c.proto == "" {
		c.proto = protocol.ConsensusFuture
	}
	var order []string
	byOutcome := map[string]*row{}
	for _, v := range versions {
		res := o.run(c, v)
		key := string(must(json.Marshal(res)))
		r, ok := byOutcome[key]
		if !ok {
			r = &row{Program: hex.EncodeToString(c.program), Group: c.group, Index: c.index, outcome: res}
			if c.proto != protocol.ConsensusFuture {
				r.Proto = string(c.proto)
			}
			for _, a := range c.args {
				r.Args = append(r.Args, hex.EncodeToString(a))
			}
			byOutcome[key] = r
			order = append(order, key)
		}
		r.Versions = append(r.Versions, v)
	}
	for _, k := range order {
		r := byOutcome[k]
		if n := len(r.Versions); n > 2 {
			r.Versions = []int{r.Versions[0], r.Versions[n-1]}
		}
		if err := o.out.Encode(r); err != nil {
			panic(err)
		}
		o.rows++
	}
}

// variant is emit for a program that repeats one already emitted over another
// stack: only what passes the check says something new.
func (o *oracle) variant(c caseIn, versions ...int) {
	c.proto = protocol.ConsensusFuture
	var checked []int
	for _, v := range versions {
		if logic.CheckSignature(append([]byte{byte(v)}, c.program...), o.sigParams(c)) == nil {
			checked = append(checked, v)
		}
	}
	o.emit(c, checked...)
}

func (o *oracle) sigParams(c caseIn) *logic.EvalParams {
	proto := config.Consensus[c.proto]
	return logic.NewSigEvalParams(o.groups[c.group], &proto, o.headers)
}

const latest = logic.LogicVersion

func versions(from int) (vs []int) {
	for v := from; v <= latest; v++ {
		vs = append(vs, v)
	}
	return
}

// ---- building programs ----

func pushInt(u uint64) []byte { return binary.AppendUvarint([]byte{0x81}, u) }
func pushBytes(b []byte) []byte {
	return append(binary.AppendUvarint([]byte{0x80}, uint64(len(b))), b...)
}
func cat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return
}

// asm assembles source for the latest version, without the version byte. The
// type tracker is off: the point is what evaluation says.
func asm(source string) []byte {
	return must(asmAt(source, latest))
}

func asmAt(source string, version uint64) ([]byte, error) {
	ops, err := logic.AssembleStringWithVersion("#pragma typetrack false\n#pragma autosalt false\n"+strings.ReplaceAll(source, ";", "\n"), version)
	if err != nil {
		var texts []string
		for _, e := range ops.Errors {
			texts = append(texts, e.Error())
		}
		return nil, fmt.Errorf("%s: %v", source, texts)
	}
	return ops.Program[1:], nil
}

func (o *oracle) fields() {
	// txn f, global f and block f at every version on the bare payment.
	for f := 0; f <= 72; f++ {
		o.emit(caseIn{program: []byte{0x31, byte(f)}}, versions(0)...)
	}
	for f := 0; f <= 25; f++ {
		o.emit(caseIn{program: []byte{0x32, byte(f)}}, versions(0)...)
		o.emit(caseIn{program: []byte{0x32, byte(f)}, group: 1, index: 3}, latest)
	}
	for f := 0; f <= 15; f++ {
		// intcblock 999; intc_0; block f
		o.emit(caseIn{program: []byte{0x20, 1, 0xe7, 0x07, 0x22, 0xd1, byte(f)}}, versions(6)...)
	}
	for _, round := range []uint64{0, 1, 997, 998, 999, 1000, 996, 1 << 63, ^uint64(0)} {
		o.emit(caseIn{program: cat(pushInt(round), []byte{0xd1, 1})}, latest)
		o.emit(caseIn{program: cat(pushInt(round), []byte{0xd1, 0}), group: 4}, latest)
	}
	o.emit(caseIn{program: []byte{0x31, 3}, group: 4}, latest)
	// every field of every member, by each of the opcode shapes.
	for g := 1; g <= 2; g++ {
		for i := range o.groups[g] {
			for f := 0; f <= 69; f++ {
				o.emit(caseIn{program: []byte{0x33, byte(i), byte(f)}, group: g}, latest)
			}
			for _, f := range []byte{26, 28, 48, 50, 58, 64, 66, 0} {
				for _, idx := range []byte{0, 1, 2, 3, 200} {
					o.emit(caseIn{program: []byte{0x37, byte(i), f, idx}, group: g}, latest)
				}
			}
		}
	}
	appl := caseIn{group: 1, index: 6}
	with := func(p []byte) caseIn { c := appl; c.program = p; return c }
	for _, f := range []byte{26, 28, 48, 50, 58, 64, 66, 5} {
		o.emit(with([]byte{0x36, f, 1}), versions(1)...)                           // txna
		o.emit(with(cat(pushInt(1), []byte{0xc0, f})), versions(4)...)             // txnas
		o.emit(with(cat(pushInt(6), []byte{0x39, f, 1})), versions(2)...)          // gtxnsa
		o.emit(with(cat(pushInt(1), []byte{0xc1, 6, f})), versions(4)...)          // gtxnas
		o.emit(with(cat(pushInt(6), pushInt(1), []byte{0xc2, f})), versions(4)...) // gtxnsas
		o.emit(with(cat(pushInt(6), []byte{0x38, f})), versions(2)...)             // gtxns
		o.emit(with(cat(pushInt(1<<40), []byte{0xc0, f})), latest)
		o.emit(with(cat(pushInt(1<<40), []byte{0x39, f, 1})), latest)
	}
	for _, i := range []byte{10, 16, 255} {
		o.emit(with([]byte{0x33, i, 0}), 1, latest)
		o.emit(with(cat(pushInt(uint64(i)), []byte{0x38, 0})), latest)
	}
	// groups that raise the minimum version
	o.emit(caseIn{program: asm("int 1"), group: 1}, versions(0)...)
	o.emit(caseIn{program: asm("int 1"), group: 3}, versions(0)...)
	// protocols that know fewer versions
	for _, p := range []protocol.ConsensusVersion{protocol.ConsensusV17, protocol.ConsensusV18, protocol.ConsensusV24, protocol.ConsensusV30, protocol.ConsensusV38, protocol.ConsensusV41, protocol.ConsensusV42} {
		o.emit(caseIn{program: []byte{0x20, 1, 1, 0x22}, proto: p}, append(versions(0), latest+1)...)
		for f := 0; f <= 25; f++ {
			o.emit(caseIn{program: []byte{0x32, byte(f)}, proto: p}, 2, 7, 12)
		}
	}
	o.emit(caseIn{program: []byte{0x20, 1, 1, 0x22}}, 0, latest+1, 127)
}

// opcodes runs every opcode byte with every version over a few stacks.
func (o *oracle) opcodes() {
	consts := []byte{0x20, 3, 1, 2, 32, 0x26, 2, 2, 0x61, 0x62, 0} // ints 1 2 32, bytes "ab" ""
	stacks := [][]byte{
		{},
		{0x22, 0x23, 0x22, 0x23, 0x22, 0x23},
		{0x28, 0x28, 0x28, 0x28, 0x28, 0x28},
		{0x28, 0x22, 0x28, 0x23, 0x28, 0x22},
		{0x22, 0x28, 0x23, 0x28, 0x22, 0x28},
	}
	for op := 0; op <= 0xe9; op++ {
		for i, st := range stacks {
			c := caseIn{program: cat(consts, st, []byte{byte(op), 1, 1, 1, 1})}
			if i > 0 {
				o.variant(c, 1, 4, 8, latest)
			} else {
				o.emit(c, 1, 4, 8, latest)
			}
			if i == 1 {
				o.emit(caseIn{program: cat(consts, st, []byte{byte(op)})}, 4, latest)
				o.emit(caseIn{program: cat(consts, st, []byte{byte(op), 200, 200})}, 4, latest)
			}
		}
	}
	for _, prefix := range []byte{0xd4, 0xd5} {
		for sub := 0; sub < 16; sub++ {
			o.emit(caseIn{program: cat(consts, stacks[1], []byte{prefix, byte(sub), 1, 1})}, 12, 13, latest)
			o.emit(caseIn{program: cat(consts, stacks[1], []byte{prefix, byte(sub)})}, latest)
		}
	}
}

func (o *oracle) sources() {
	for _, s := range strings.Split(strings.TrimSpace(failureSources), "\n") {
		if s = strings.TrimSpace(s); s != "" && !strings.HasPrefix(s, "//") {
			assembled := false
			for _, v := range []int{4, 8, latest} {
				if p, err := asmAt(s, uint64(v)); err == nil {
					o.emit(caseIn{program: p}, v)
					assembled = true
				}
			}
			if !assembled {
				must(asmAt(s, latest))
			}
		}
	}
	for _, h := range strings.Fields(rawPrograms) {
		o.emit(caseIn{program: must(hex.DecodeString(h))}, 1, 3, 4, 8, 12, latest)
	}
	// The cost limit to the unit (TestBackwardCompatTEALv1, TestSlowLogic):
	// before version 4 it is the sum over the program, and keccak256 was
	// cheaper before version 2.
	for _, hashes := range []int{153, 769} {
		for _, nots := range []byte{107, 108, 3, 4} {
			o.emit(caseIn{program: cat([]byte{0x26, 1, 0, 0x28}, bytes.Repeat([]byte{2}, hashes), []byte{0x15}, bytes.Repeat([]byte{0x14}, int(nots)))}, 0, 1, 2, 3, 4)
		}
	}
	// Before LogicSigVersion 13 `pushbytess` pushes any size, and the opcodes
	// that move it may be checked.
	big := cat([]byte{0x82, 2}, binary.AppendUvarint(nil, 5000), make([]byte, 5000), []byte{1, 0x61})
	for _, move := range []string{"dig 0", "dig 1", "cover 0", "cover 1", "uncover 0", "uncover 1", "swap", "dup", "dup2", "dupn 1", "bury 1", "popn 1", "int 1; select", "store 0; load 0"} {
		o.emit(caseIn{program: cat(big, asm(move+"; len; return")), proto: protocol.ConsensusV41}, 8, 12)
	}
	// A constant list whose last entry is empty and ends the program, and
	// entries over the size of a stack value: refused by the version.
	for _, program := range [][]byte{
		{0x26, 1, 0}, {0x26, 2, 1, 0x61, 0}, {0x26, 1, 0, 0x28}, {0x26, 2, 0, 1, 0x61},
		{0x82, 1, 0}, {0x82, 2, 1, 0x61, 0}, {0x81, 1, 0x82, 1, 0},
	} {
		o.emit(caseIn{program: program}, 1, 8, 12, latest)
	}
	for _, size := range []int{4096, 4097} {
		entry := cat([]byte{1}, binary.AppendUvarint(nil, uint64(size)), make([]byte, size), []byte{0x81, 1})
		o.emit(caseIn{program: cat([]byte{0x26}, entry)}, 1, 12, latest)
		o.emit(caseIn{program: cat([]byte{0x82}, entry)}, 8, 12, latest)
	}
	// LogicSig arguments
	o.emit(caseIn{program: asm("arg 0; len; arg_1; len; +; int 2; args; len; +"), args: [][]byte{fill(5, 1), {}, fill(64, 1)}}, 5, latest)
	o.emit(caseIn{program: asm("arg 3"), args: [][]byte{fill(5, 1)}}, 1, latest)
	o.emit(caseIn{program: asm("arg_3"), args: [][]byte{fill(5, 1)}}, 1, latest)
	o.emit(caseIn{program: asm("int 9; args"), args: [][]byte{fill(5, 1)}}, latest)
	many := make([][]byte, transactions.EvalMaxArgs+1)
	for i := range many {
		many[i] = []byte{}
	}
	o.emit(caseIn{program: asm("int 1"), args: many}, latest)
	o.emit(caseIn{program: asm("int 1"), args: [][]byte{make([]byte, transactions.MaxLogicSigArgSize+1)}}, latest)
}

func main() {
	seed := flag.Int64("seed", 1, "seed of the random programs")
	random := flag.Int("rand", 200, "number of random programs")
	only := flag.Bool("only-rand", false, "emit only the random programs")
	flag.Parse()
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	o := &oracle{groups: makeGroups(), headers: makeHeaders(), out: enc}

	var groups []string
	for _, g := range o.groups {
		var b []byte
		for i := range g {
			b = append(b, protocol.Encode(&g[i])...)
		}
		groups = append(groups, base64.StdEncoding.EncodeToString(b))
	}
	hdrs := map[string]string{}
	for r, h := range o.headers {
		hdrs[fmt.Sprint(uint64(r))] = base64.StdEncoding.EncodeToString(protocol.Encode(&h))
	}
	if err := enc.Encode(map[string]any{"groups": groups, "headers": hdrs}); err != nil {
		panic(err)
	}
	if !*only {
		o.fields()
		o.opcodes()
		o.sources()
		o.curves()
		o.signatures()
	}
	o.random(rand.New(rand.NewSource(*seed)), *random)
	fmt.Fprintln(os.Stderr, o.rows, "rows")
}
