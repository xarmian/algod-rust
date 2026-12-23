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

// apply-oracle simulates transaction groups on ledgers of several protocol
// versions with go-algorand's `Simulator` and prints what the evaluation of
// each gives: go's failure text or the ApplyData, and the resources a
// permissive simulation had to add. Every group runs strictly and, if it holds
// an application call, permissively (`AllowUnnamedResources`).
//
// Output, one JSON object per line. A `ledger` line carries the genesis
// accounts and the blocks of a protocol; the `group` lines after it are
// evaluated on that ledger, each on its own.
//
// Copy to ../go-algorand/cmd/apply-oracle/, `make libsodium`, then
//
//	go run ./cmd/apply-oracle | gzip -9n > \
//	  <algod-rust>/crates/core/algo-ledger/tests/fixtures/apply_go.jsonl.gz
//
// With the argument `moves` it prints blocks instead, and what accounts have
// after each of them (moves.go): the fixture `moves_go.jsonl.gz`. With
// `circulation` it prints the online stake of rounds (circulation.go): the
// fixture `circulation_go.jsonl.gz`. With
// `damaged` it prints what a block gives that needs an unreadable row
// (damaged.go): the fixture `damaged_go.jsonl.gz`. With `rows` it prints
// the rows of `resources` (rows.go): `resource_rows_go.jsonl.gz`. With
// `deltas` it prints the state deltas of blocks and of their groups
// (deltas.go): `deltas_go.jsonl.gz`. With `simulate` it prints what the
// simulator says besides: the resources of each transaction and the initial
// states (simulate.go): `simulate_go.jsonl.gz`. With `past` it prints what the
// simulator finds on the state after each round (past.go): `past_go.jsonl.gz`.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
)

const genesisID = "apply-oracle-v1"

type ledgerLine struct {
	Ledger      string    `json:"ledger"`
	Rewards     bool      `json:"rewards,omitempty"`
	GenesisID   string    `json:"genesis_id"`
	GenesisHash string    `json:"genesis_hash"`
	Accounts    []account `json:"accounts"`
	Blocks      []string  `json:"blocks,omitempty"`
}

type account struct {
	Addr            string `json:"addr"`
	Status          string `json:"status"`
	MicroAlgos      uint64 `json:"micro_algos"`
	VoteID          string `json:"vote_id"`
	SelectionID     string `json:"selection_id"`
	VoteLastValid   uint64 `json:"vote_last_valid"`
	VoteKeyDilution uint64 `json:"vote_key_dilution"`
	Eligible        bool   `json:"incentive_eligible,omitempty"`
}

type groupLine struct {
	Group   string `json:"group"`
	Txns    string `json:"txns"`
	Unnamed bool   `json:"unnamed,omitempty"`
	Failure string `json:"failure,omitempty"`
	// Path of the failed transaction.
	FailedAt simulation.TxnPath `json:"failed_at,omitempty"`
	// The ApplyData of each transaction, as a SignedTxnWithAD without a transaction.
	ApplyData []string `json:"apply_data"`
	// The resources added for the group, then for each transaction.
	Added []string `json:"added,omitempty"`
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func addr(b byte) (a basics.Address) {
	for i := range a {
		a[i] = b
	}
	return
}

var (
	a, b, c, d     = addr(0xa1), addr(0xb2), addr(0xc3), addr(0xd4)
	poor, online   = addr(0xe5), addr(0xf6)
	stranger, none = addr(0x17), basics.Address{}
	sink, pool     = addr(0x28), addr(0x39)
)

// world is a ledger and the ids of what its second block created.
type world struct {
	// rejectVersion is that of the second transaction of a group.
	rejectVersion uint64
	l             *data.Ledger
	params        config.ConsensusParams
	line          ledgerLine
	// Assets: x has all roles, y none, z freezes its holdings by default.
	x, y, z basics.AssetIndex
	// app writes state on demand, app2 belongs to b.
	app, app2 basics.AppIndex
	// next is the id the first transaction of the next block would create.
	next uint64

	// What reopening the ledger takes.
	log     logging.Logger
	cfg     config.Local
	genesis bookkeeping.Block
	accts   map[basics.Address]basics.AccountData
}

// onDisk is the prefix of the ledger's files, if it is not in memory.
var onDisk string

// pastRounds is how many rounds a ledger keeps the state of, if not the default.
var pastRounds uint64

const appSource = `
txn ApplicationID; bz ok
txn NumAppArgs; bz ok
txna ApplicationArgs 0; byte "reject"; ==; bnz reject
txna ApplicationArgs 0; byte "err"; ==; bnz fail
txna ApplicationArgs 0; byte "lput"; ==; bnz lput
txna ApplicationArgs 0; byte "gput"; ==; bnz gput
txna ApplicationArgs 0; byte "gdel"; ==; bnz gdel
txna ApplicationArgs 0; byte "back"; ==; bnz back
txna ApplicationArgs 0; byte "gone"; ==; bnz gone
BOX
ok: int 1; return
reject: int 0; return
fail: err
lput: int 0; txna ApplicationArgs 1; txna ApplicationArgs 2; app_local_put; int 1; return
gput: txna ApplicationArgs 1; txna ApplicationArgs 2; app_global_put; int 1; return
gdel: txna ApplicationArgs 1; app_global_del; int 1; return
back: int 0; byte "k"; byte "w"; app_local_put; int 0; byte "k"; byte "v"; app_local_put
byte "k"; int 1; app_global_put; byte "k"; byte "v"; app_global_put; int 1; return
gone: int 0; byte "k"; app_local_del; byte "k"; app_global_del; int 0; byte "k2"; byte "w"; app_local_put; int 0; byte "k2"; app_local_del
byte "k2"; int 1; app_global_put; byte "k2"; app_global_del; int 1; return
`

func lines(source string) string { return strings.ReplaceAll(source, "; ", "\n") }

func (w *world) header(tx *txntest.Txn, n int) transactions.SignedTxn {
	if tx.Sender.IsZero() {
		tx.Sender = a
	}
	tx.FirstValid, tx.LastValid = max(tx.FirstValid, 1), max(tx.LastValid, 500)
	tx.GenesisHash = crypto.Hash([]byte(genesisID))
	if tx.Note == nil {
		tx.Note = []byte{byte(n)}
	}
	if s, ok := tx.ApprovalProgram.(string); ok {
		tx.ApprovalProgram = lines(s)
	}
	if s, ok := tx.ClearStateProgram.(string); ok {
		tx.ClearStateProgram = lines(s)
	}
	fee := tx.Fee
	tx.FillDefaults(w.params)
	if fee == nil {
		// Enough for some inner transactions.
		tx.Fee = basics.MicroAlgos{Raw: 5 * w.params.MinTxnFee}
	}
	return transactions.SignedTxn{Txn: tx.Txn()}
}

// generate makes the block after prev of those txns that go accepts.
func (w *world) generate(prev bookkeeping.BlockHeader, txns []txntest.Txn) bookkeeping.Block {
	next := bookkeeping.MakeBlock(prev).BlockHeader
	next.TimeStamp = 1_700_000_000 + int64(next.Round)*5
	ev, err := w.l.StartEvaluator(next, 0, 0, nil)
	must(err)
	for i := range txns {
		stxn := w.header(&txns[i], i)
		if err := ev.TransactionGroup(stxn.WithAD()); err != nil {
			fmt.Fprintf(os.Stderr, "%s setup %d: %v\n", w.line.Ledger, i, err)
		}
	}
	ub, err := ev.GenerateBlock(nil)
	must(err)
	return ub.UnfinishedBlock()
}

// block appends a block holding those of txns that go accepts.
func (w *world) block(txns ...txntest.Txn) {
	hdr, err := w.l.BlockHdr(w.l.Latest())
	must(err)
	must(w.l.AddBlock(w.generate(hdr, txns), agreement.Certificate{}))
	blk, err := w.l.Block(w.l.Latest())
	must(err)
	w.line.Blocks = append(w.line.Blocks, hex.EncodeToString(protocol.Encode(&blk)))
	w.next = blk.TxnCounter + 1
}

// openWorld makes a ledger of proto that holds accts and no block.
func openWorld(proto protocol.ConsensusVersion, name string, accts map[basics.Address]basics.AccountData) *world {
	w := &world{params: config.Consensus[proto]}
	hash := crypto.Hash([]byte(genesisID))
	genesis, err := bookkeeping.MakeGenesisBlock(proto, bookkeeping.MakeTimestampedGenesisBalances(accts, sink, pool, 0), genesisID, hash)
	must(err)
	genesis.TxnCommitments, err = genesis.PaysetCommit()
	must(err)
	log := logging.NewLogger()
	log.SetLevel(logging.Error)
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	cfg.MaxAcctLookback = max(cfg.MaxAcctLookback, pastRounds)
	path := onDisk
	if path == "" {
		path = fmt.Sprintf("apply-oracle-%s-%s", proto, name)
	}
	w.log, w.cfg, w.genesis, w.accts = log, cfg, genesis, accts
	l, err := ledger.OpenLedger(log, path, onDisk == "", ledgercore.InitState{Block: genesis, Accounts: accts, GenesisHash: hash}, cfg)
	must(err)
	w.l = &data.Ledger{Ledger: l}
	w.line = ledgerLine{Ledger: string(proto), GenesisID: genesisID, GenesisHash: hex.EncodeToString(hash[:])}
	byAddress := func(x, y basics.Address) int { return bytes.Compare(x[:], y[:]) }
	for _, at := range slices.SortedFunc(maps.Keys(accts), byAddress) {
		ad := accts[at]
		w.line.Accounts = append(w.line.Accounts, account{hex.EncodeToString(at[:]), ad.Status.String(), ad.MicroAlgos.Raw,
			hex.EncodeToString(ad.VoteID[:]), hex.EncodeToString(ad.SelectionID[:]), uint64(ad.VoteLastValid), ad.VoteKeyDilution, ad.IncentiveEligible})
	}
	w.next = genesis.TxnCounter + 1
	return w
}

// newWorld makes a ledger of proto. With rewards every account has some pending,
// the zero address as well, which without them does not exist.
func newWorld(proto protocol.ConsensusVersion, rewards bool) *world {
	w := &world{params: config.Consensus[proto]}
	algos := func(n uint64) basics.AccountData {
		return basics.AccountData{Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: n}}
	}
	accts := map[basics.Address]basics.AccountData{
		a: algos(1_000_000_000), b: algos(1_000_000_000), c: algos(1_000_000_000), d: algos(1_000_000_000),
		poor: algos(150_000),
		online: {Status: basics.Online, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000},
			VoteID: crypto.OneTimeSignatureVerifier{1}, SelectionID: crypto.VRFVerifier{2}, VoteLastValid: 10_000, VoteKeyDilution: 100},
		// A pool of exactly MinBalance gives a zero rewards rate.
		pool: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: w.params.MinBalance}},
		sink: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000}},
	}
	if rewards {
		accts[pool] = basics.AccountData{Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000_000}}
		accts[none] = algos(1_000_000_000)
	}
	w = openWorld(proto, fmt.Sprint(rewards), accts)
	w.line.Rewards = rewards

	w.block()
	w.x, w.y, w.z = basics.AssetIndex(w.next), basics.AssetIndex(w.next+1), basics.AssetIndex(w.next+2)
	w.app, w.app2 = basics.AppIndex(w.next+3), basics.AppIndex(w.next+4)
	source := strings.Replace(appSource, "BOX\n", "", 1)
	if w.params.LogicSigVersion >= 8 {
		source = strings.Replace(appSource, "BOX\n", "txna ApplicationArgs 0; txna ApplicationArgs 1; btoi; box_create; assert\n", 1)
	}
	clear := `txn NumAppArgs; bz ok; txna ApplicationArgs 0; byte "err"; ==; bz reject; err; reject: int 0; return; ok: int 1`
	xfer := func(from basics.Address, id basics.AssetIndex, amount uint64, to basics.Address) txntest.Txn {
		return txntest.Txn{Type: "axfer", Sender: from, XferAsset: id, AssetAmount: amount, AssetReceiver: to}
	}
	create := txntest.Txn{Type: "appl", ApprovalProgram: source, ClearStateProgram: clear,
		GlobalStateSchema: basics.StateSchema{NumUint: 2, NumByteSlice: 2},
		LocalStateSchema:  basics.StateSchema{NumUint: 1, NumByteSlice: 1}}
	create2 := create
	create2.Sender = b
	optIn := txntest.Txn{Type: "appl", Sender: b, ApplicationID: w.app, OnCompletion: transactions.OptInOC}
	optInC := optIn
	optInC.Sender = c
	boxes := txntest.Txn{Type: "appl", ApplicationID: w.app, ApplicationArgs: [][]byte{[]byte("one"), {100}},
		Boxes: []transactions.BoxRef{{Name: []byte("one")}}}
	setup := []txntest.Txn{
		{Type: "acfg", AssetParams: basics.AssetParams{Total: 1000, Manager: a, Reserve: b, Freeze: c, Clawback: d,
			UnitName: "x", AssetName: "all roles", URL: "u", MetadataHash: addr(7)}},
		{Type: "acfg", AssetParams: basics.AssetParams{Total: 10}},
		{Type: "acfg", AssetParams: basics.AssetParams{Total: 100, DefaultFrozen: true, Manager: a, Freeze: c, Clawback: d}},
		xfer(b, w.x, 0, b), xfer(c, w.x, 0, c), xfer(d, w.x, 0, d), xfer(b, w.z, 0, b), xfer(c, w.y, 0, c),
		xfer(a, w.x, 100, b), xfer(a, w.x, 50, c), xfer(a, w.y, 10, c),
		{Type: "axfer", Sender: d, XferAsset: w.z, AssetAmount: 5, AssetSender: a, AssetReceiver: b},
		{Type: "afrz", Sender: c, FreezeAsset: w.x, FreezeAccount: c, AssetFrozen: true},
	}
	if w.params.Application {
		setup = slices.Insert(setup, 3, create, create2)
		setup = append(setup, optIn, optInC,
			*(&txntest.Txn{Type: "appl", Sender: b, ApplicationID: w.app}).Args("lput", "k", "v"),
			*(&txntest.Txn{Type: "appl", ApplicationID: w.app}).Args("gput", "k", "v"),
			txntest.Txn{Type: "pay", Receiver: w.app.Address(), Amount: 10_000_000},
			boxes)
	}
	w.block(setup...)
	// The balances of one more round are needed for a heartbeat's seed.
	w.block()
	return w
}

func added(r *simulation.ResourceTracker) string {
	if r == nil {
		return ""
	}
	var out []string
	for at := range r.Accounts {
		out = append(out, "account "+at.String())
	}
	for id := range r.Assets {
		out = append(out, fmt.Sprintf("asset %d", id))
	}
	for id := range r.Apps {
		out = append(out, fmt.Sprintf("app %d", id))
	}
	empty := r.NumEmptyBoxRefs
	for box, stat := range r.Boxes {
		if stat.NewApp {
			empty++ // As `Simplify`, before the REST API reports it.
			continue
		}
		out = append(out, fmt.Sprintf("box %d %x", box.App, box.Name))
	}
	for h := range r.AssetHoldings {
		out = append(out, fmt.Sprintf("holding %s %d", h.Address, h.Asset))
	}
	for h := range r.AppLocals {
		out = append(out, fmt.Sprintf("local %s %d", h.Address, h.App))
	}
	slices.Sort(out)
	return strings.Join(append(out, fmt.Sprintf("empty boxes %d", empty)), ", ")
}

// simulate prints the evaluation of txns and returns go's failure text for the
// strict one.
func (w *world) simulate(name string, txns []txntest.Txn) (failure string) {
	// A program that does not assemble for this protocol says nothing.
	var group []transactions.SignedTxn
	if ok := func() (ok bool) {
		defer func() { ok = recover() == nil }()
		group = nil
		for i := range txns {
			group = append(group, w.header(&txns[i], i))
		}
		return
	}(); !ok {
		return "does not assemble"
	}
	if w.rejectVersion > 0 { // txntest.Txn has no such field
		group[1].Txn.RejectVersion = w.rejectVersion
	}
	calls := false
	if len(group) > 1 {
		var hashes transactions.TxGroup
		for i := range group {
			hashes.TxGroupHashes = append(hashes.TxGroupHashes, crypto.Digest(group[i].Txn.ID()))
		}
		for i := range group {
			group[i].Txn.Group = crypto.HashObj(hashes)
		}
	}
	var enc []byte
	for i := range group {
		enc = append(enc, protocol.Encode(&group[i])...)
		calls = calls || group[i].Txn.Type == protocol.ApplicationCallTx && !strings.HasPrefix(string(group[i].Txn.Note), "probe")
	}
	for _, tx := range group {
		// No node evaluates what does not decode.
		if err := protocol.Decode(protocol.Encode(&tx), new(transactions.SignedTxn)); err != nil {
			line := groupLine{Group: name, Txns: hex.EncodeToString(enc), Failure: "decode: " + err.Error()}
			if !withDeltas {
				print(line)
			}
			return line.Failure
		}
	}
	if withDeltas {
		return w.deltasOf(name, group)
	}
	for _, unnamed := range []bool{false, true} {
		if unnamed && (!calls || strings.HasPrefix(name, "inner ") || w.params.BytesPerBoxReference == 0) {
			continue // go divides by BytesPerBoxReference and recovers from the panic.
		}
		res, err := simulation.MakeSimulator(w.l, false).Simulate(simulation.Request{
			TxnGroups:             [][]transactions.SignedTxn{group},
			AllowEmptySignatures:  true,
			AllowUnnamedResources: unnamed,
		})
		line := groupLine{Group: name, Txns: hex.EncodeToString(enc), Unnamed: unnamed}
		if err != nil {
			line.Failure = "request: " + err.Error()
			print(line)
			return line.Failure
		}
		g := res.TxnGroups[0]
		line.Failure, line.FailedAt = g.FailureMessage, g.FailedAt
		if !unnamed {
			failure = line.Failure
		}
		if unnamed {
			line.Added = []string{added(g.UnnamedResourcesAccessed)}
		}
		for i := range g.Txns {
			applied := transactions.SignedTxnWithAD{ApplyData: g.Txns[i].Txn.ApplyData}
			line.ApplyData = append(line.ApplyData, hex.EncodeToString(protocol.Encode(&applied)))
			if unnamed {
				line.Added = append(line.Added, added(g.Txns[i].UnnamedResourcesAccessed))
			}
		}
		print(line)
	}
	return
}

func print(line any) {
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	must(out.Encode(line))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "circulation" {
		circulation()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "rows" {
		rows()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "damaged" {
		damaged()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "deltas" {
		withDeltas = true
		for _, proto := range []protocol.ConsensusVersion{protocol.ConsensusV24, protocol.ConsensusV30, protocol.ConsensusCurrentVersion, protocol.ConsensusFuture} {
			w := newWorld(proto, true)
			several = nil
			print(w.line)
			w.blocksOfDeltas()
			w.transactions()
			w.programs()
			w.l.Close()
			moves(proto, 1_000_000_000_000)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "simulate" {
		for _, proto := range []protocol.ConsensusVersion{protocol.ConsensusCurrentVersion, protocol.ConsensusFuture} {
			w := newWorld(proto, false)
			w.simulations()
			w.l.Close()
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "past" {
		pastRounds = 32
		for _, proto := range []protocol.ConsensusVersion{protocol.ConsensusCurrentVersion, protocol.ConsensusFuture} {
			w := newWorld(proto, true)
			w.past()
			w.l.Close()
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "moves" {
		for _, proto := range []protocol.ConsensusVersion{
			protocol.ConsensusV24, protocol.ConsensusV30, protocol.ConsensusV39, protocol.ConsensusV40,
			protocol.ConsensusCurrentVersion, protocol.ConsensusFuture,
		} {
			for _, poolAlgos := range []uint64{100_000, 1_000_000_000_000, 10_000_000_000_000_000} {
				moves(proto, poolAlgos)
			}
		}
		return
	}
	for _, proto := range []protocol.ConsensusVersion{
		protocol.ConsensusV24, protocol.ConsensusV28, protocol.ConsensusV30,
		protocol.ConsensusCurrentVersion, protocol.ConsensusFuture,
	} {
		w := newWorld(proto, false)
		print(w.line)
		w.transactions()
		w.programs()
		w.reads()
		w.checks()
		w.innerFields()
		w.l.Close()
	}
	for _, proto := range []protocol.ConsensusVersion{protocol.ConsensusV24, protocol.ConsensusCurrentVersion} {
		w := newWorld(proto, true)
		print(w.line)
		w.transactions()
		w.created("inner-close-only", "itxn_begin; int pay; itxn_field TypeEnum; txna Accounts 1; itxn_field CloseRemainderTo; itxn_submit; int 1")
		w.created("inner-pay-too-much", "itxn_begin; int pay; itxn_field TypeEnum; txna Accounts 1; itxn_field Receiver; int 1000000000000; itxn_field Amount; itxn_submit; int 1")
		w.created("inner-fee-too-much", "itxn_begin; int pay; itxn_field TypeEnum; txna Accounts 1; itxn_field Receiver; int 1000000000000; itxn_field Fee; itxn_submit; int 1")
		w.created("inner-pay-to-zero", "itxn_begin; int pay; itxn_field TypeEnum; int 5; itxn_field Amount; itxn_submit; int 1")
		w.l.Close()
	}
}
