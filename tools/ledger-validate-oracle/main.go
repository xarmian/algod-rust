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

// ledger-validate-oracle runs go's `Ledger.Validate` over whole chains.
//
// For each consensus version it makes a chain with go's own evaluator, from a
// genesis.json, and asks `Ledger.Validate` about every block of it. At some
// rounds it also asks about blocks that differ from the good one in one
// thing. Output, one JSON object a line: the genesis, then the blocks in
// order, each with the verdict of `Ledger.Validate` ("" for a valid block).
// Rows with a name are not added to the chain.
//
// With `precheck` it writes pairs of headers (as blocks without payset) and
// what `BlockHeader.PreCheck` says of them instead: what a short chain does not
// reach, such as congestion, a decay of the bonus and a change of protocol.
//
// Copy this directory to cmd/ledger-validate-oracle of a go-algorand checkout
// (after `make libsodium`) and run:
//
//	go run ./cmd/ledger-validate-oracle | gzip -9n > ledger_validate_go.jsonl.gz
//	go run ./cmd/ledger-validate-oracle precheck | gzip -9n > precheck_go.jsonl.gz
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/eval"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/execpool"
)

type row struct {
	Genesis string `json:"genesis,omitempty"`
	Name    string `json:"name,omitempty"`
	Prev    string `json:"prev,omitempty"`
	Block   string `json:"block,omitempty"`
	Error   string `json:"error,omitempty"`
}

var out = json.NewEncoder(os.Stdout)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func write(r row) {
	must(out.Encode(r))
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func fill(b byte) (a basics.Address) {
	for i := range a {
		a[i] = b
	}
	return
}

func algos(n uint64) basics.MicroAlgos { return basics.MicroAlgos{Raw: n * 1_000_000} }

var (
	pool = fill(0xEE)
	sink = fill(0xFE)
	keys = make([]*crypto.SignatureSecrets, 8)
	who  = make([]basics.Address, 8)
)

const approval = `#pragma version %d
txn ApplicationID
bz ok
byte "n"
byte "n"
app_global_get
int 1
+
app_global_put
byte "hello"
log
txn NumAppArgs
bz ok
itxn_begin
int pay
itxn_field TypeEnum
txn Sender
itxn_field Receiver
int 7
itxn_field Amount
int 0
itxn_field Fee
itxn_submit
ok:
int 1
`

// chain is one ledger and the transactions made for it.
type chain struct {
	l      *data.Ledger
	params config.ConsensusParams
	proto  protocol.ConsensusVersion
	gen    bookkeeping.Genesis
	note   int
	pool   execpool.BacklogPool
}

func (c *chain) header(from int) transactions.Header {
	c.note++
	return transactions.Header{
		Sender: who[from], Fee: basics.MicroAlgos{Raw: 1000}, FirstValid: 1, LastValid: 900,
		Note: []byte(fmt.Sprint(c.note)), GenesisID: c.gen.ID(), GenesisHash: c.gen.Hash(),
	}
}

func (c *chain) pay(from, to int, amount uint64) transactions.Transaction {
	return transactions.Transaction{Type: protocol.PaymentTx, Header: c.header(from),
		PaymentTxnFields: transactions.PaymentTxnFields{Receiver: who[to], Amount: basics.MicroAlgos{Raw: amount}}}
}

func (c *chain) call(from int, app basics.AppIndex, args ...string) transactions.Transaction {
	tx := transactions.Transaction{Type: protocol.ApplicationCallTx, Header: c.header(from)}
	tx.ApplicationID, tx.Fee.Raw = app, 2000 // the program makes an inner payment
	for _, a := range args {
		tx.ApplicationArgs = append(tx.ApplicationArgs, []byte(a))
	}
	if app == 0 {
		version := max(5, min(8, c.params.LogicSigVersion))
		a, err := logic.AssembleString(fmt.Sprintf(approval, version))
		must(err)
		z, err := logic.AssembleString(fmt.Sprintf("#pragma version %d\nint 1", version))
		must(err)
		tx.ApprovalProgram, tx.ClearStateProgram = a.Program, z.Program
		tx.GlobalStateSchema = basics.StateSchema{NumUint: 1}
	}
	return tx
}

func sign(from int, tx transactions.Transaction) transactions.SignedTxn { return tx.Sign(keys[from]) }

func index(a basics.Address) int {
	for i := range who {
		if who[i] == a {
			return i
		}
	}
	panic("no key")
}

func group(txns ...transactions.Transaction) []transactions.SignedTxn {
	var g transactions.TxGroup
	if len(txns) > 1 {
		for _, tx := range txns {
			g.TxGroupHashes = append(g.TxGroupHashes, crypto.Digest(tx.ID()))
		}
	}
	var stxns []transactions.SignedTxn
	for _, tx := range txns {
		if len(txns) > 1 {
			tx.Group = crypto.HashObj(g)
		}
		stxns = append(stxns, sign(index(tx.Sender), tx))
	}
	return stxns
}

// keyreg takes an account online, eligible for incentives when the fee is 2 Algos.
func (c *chain) keyreg(from int, last basics.Round, fee uint64) transactions.Transaction {
	tx := transactions.Transaction{Type: protocol.KeyRegistrationTx, Header: c.header(from)}
	tx.Fee.Raw = fee
	tx.VotePK[0], tx.SelectionPK[0] = byte(from+1), byte(from+1)
	if c.params.EnableStateProofKeyregCheck {
		tx.StateProofPK[0] = byte(from + 1)
	}
	tx.VoteFirst, tx.VoteLast, tx.VoteKeyDilution = 1, last, 10
	return tx
}

// next is the block after the latest one, as a proposer makes it.
func (c *chain) next(groups [][]transactions.SignedTxn) bookkeeping.Block {
	prev, err := c.l.BlockHdr(c.l.Latest())
	must(err)
	blk := bookkeeping.MakeBlock(prev)
	blk.TimeStamp = prev.TimeStamp + 3
	ev, err := c.l.StartEvaluator(blk.BlockHeader, 0, 0, nil)
	must(err)
	for _, g := range groups {
		must(ev.TransactionGroup(transactions.WrapSignedTxnsWithAD(g)...))
	}
	ub, err := ev.GenerateBlock([]basics.Address{who[0]})
	must(err)
	var seed committee.Seed
	seed[0], seed[1] = byte(blk.Round()), 1
	return ub.FinishBlock(seed, who[0], true)
}

func (c *chain) verdict(blk bookkeeping.Block) string {
	_, err := c.l.Validate(context.Background(), blk, c.pool)
	return text(err)
}

func (c *chain) add(blk bookkeeping.Block) {
	v := c.verdict(blk)
	if v != "" {
		panic(fmt.Sprint(c.proto, blk.Round(), v))
	}
	must(c.l.AddBlock(blk, agreement.Certificate{}))
	write(row{Block: b64(protocol.Encode(&blk))})
}

func (c *chain) seal(blk *bookkeeping.Block) {
	size := 0
	for i := range blk.Payset {
		n, err := blk.Payset[i].GetEncodedLength(false)
		must(err)
		size += n
	}
	if c.params.LoadTracking {
		blk.Load = eval.ComputeLoad(size, c.params.MaxTxnBytesPerBlock)
	}
	var err error
	blk.TxnCommitments, err = blk.PaysetCommit()
	must(err)
}

// change asks go about blk after f, with the commitments of its payset.
func (c *chain) change(name string, blk bookkeeping.Block, f func(b *bookkeeping.Block)) {
	var b bookkeeping.Block
	must(protocol.Decode(protocol.Encode(&blk), &b))
	before := b64(protocol.Encode(&b))
	f(&b)
	if b64(protocol.Encode(&b)) == before {
		return
	}
	write(row{Name: name, Block: b64(protocol.Encode(&b)), Error: c.verdict(b)})
}

func (c *chain) changes(good bookkeeping.Block) {
	hdr := func(name string, f func(b *bookkeeping.Block)) { c.change(name, good, f) }
	pays := func(name string, f func(b *bookkeeping.Block)) {
		c.change(name, good, func(b *bookkeeping.Block) { f(b); c.seal(b) })
	}
	uint := func(name string, field func(b *bookkeeping.Block) *uint64) {
		hdr(name+"+1", func(b *bookkeeping.Block) { *field(b)++ })
		hdr(name+"-1", func(b *bookkeeping.Block) {
			if *field(b) > 0 {
				*field(b)--
			}
		})
		hdr(name+"=0", func(b *bookkeeping.Block) { *field(b) = 0 })
		hdr(name+"=max", func(b *bookkeeping.Block) { *field(b) = 1<<64 - 1 })
	}
	hdr("branch", func(b *bookkeeping.Block) { b.Branch[3] ^= 1 })
	hdr("branch=0", func(b *bookkeeping.Block) { b.Branch = bookkeeping.BlockHash{} })
	hdr("branch512", func(b *bookkeeping.Block) { b.Branch512[3] ^= 1 })
	hdr("branch512=0", func(b *bookkeeping.Block) { b.Branch512 = crypto.Sha512Digest{} })
	hdr("protocol", func(b *bookkeeping.Block) { b.CurrentProtocol = protocol.ConsensusV30 })
	hdr("next protocol", func(b *bookkeeping.Block) { b.NextProtocol += "x" })
	uint("approvals", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.NextProtocolApprovals) })
	uint("vote before", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.NextProtocolVoteBefore) })
	uint("switch on", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.NextProtocolSwitchOn) })
	hdr("approve", func(b *bookkeeping.Block) { b.UpgradeApprove = !b.UpgradeApprove })
	hdr("propose", func(b *bookkeeping.Block) { b.UpgradePropose += "y" })
	uint("delay", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.UpgradeDelay) })
	hdr("early", func(b *bookkeeping.Block) { b.TimeStamp -= 4 })
	hdr("late", func(b *bookkeeping.Block) { b.TimeStamp += 23 })
	uint("bonus", func(b *bookkeeping.Block) *uint64 { return &b.Bonus.Raw })
	uint("congestion tax", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.CongestionTax) })
	uint("load", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.Load) })
	hdr("no genesis id", func(b *bookkeeping.Block) { b.BlockHeader.GenesisID = "" })
	hdr("genesis id", func(b *bookkeeping.Block) { b.BlockHeader.GenesisID += "x" })
	hdr("no genesis hash", func(b *bookkeeping.Block) { b.BlockHeader.GenesisHash = crypto.Digest{} })
	hdr("genesis hash", func(b *bookkeeping.Block) { b.BlockHeader.GenesisHash[0] ^= 1 })
	uint("level", func(b *bookkeeping.Block) *uint64 { return &b.RewardsLevel })
	uint("rate", func(b *bookkeeping.Block) *uint64 { return &b.RewardsRate })
	uint("residue", func(b *bookkeeping.Block) *uint64 { return &b.RewardsResidue })
	uint("recalculation", func(b *bookkeeping.Block) *uint64 { return (*uint64)(&b.RewardsRecalculationRound) })
	hdr("sink", func(b *bookkeeping.Block) { b.FeeSink = who[1] })
	hdr("pool", func(b *bookkeeping.Block) { b.RewardsPool = who[1] })
	uint("counter", func(b *bookkeeping.Block) *uint64 { return &b.TxnCounter })
	uint("fees", func(b *bookkeeping.Block) *uint64 { return &b.FeesCollected.Raw })
	uint("payout", func(b *bookkeeping.Block) *uint64 { return &b.BlockHeader.ProposerPayout.Raw })
	hdr("no proposer", func(b *bookkeeping.Block) { b.BlockHeader.Proposer = basics.Address{} })
	hdr("closed proposer", func(b *bookkeeping.Block) { b.BlockHeader.Proposer = fill(0x77) })
	hdr("commitment", func(b *bookkeeping.Block) { b.NativeSha512_256Commitment[0] ^= 1 })
	hdr("commitment 256", func(b *bookkeeping.Block) { b.Sha256Commitment[0] ^= 1 })
	hdr("commitment 512", func(b *bookkeeping.Block) { b.Sha512Commitment[0] ^= 1 })
	track := func(name string, f func(d *bookkeeping.StateProofTrackingData)) {
		hdr(name, func(b *bookkeeping.Block) {
			d := b.StateProofTracking[protocol.StateProofBasic]
			f(&d)
			b.StateProofTracking = map[protocol.StateProofType]bookkeeping.StateProofTrackingData{protocol.StateProofBasic: d}
		})
	}
	track("state proof next", func(d *bookkeeping.StateProofTrackingData) { d.StateProofNextRound += 256 })
	track("state proof weight", func(d *bookkeeping.StateProofTrackingData) { d.StateProofOnlineTotalWeight.Raw++ })
	track("state proof voters", func(d *bookkeeping.StateProofTrackingData) {
		d.StateProofVotersCommitment = append(crypto.GenericDigest{1}, d.StateProofVotersCommitment...)
	})
	hdr("no tracking", func(b *bookkeeping.Block) { b.StateProofTracking = nil })
	hdr("tracking type", func(b *bookkeeping.Block) {
		if b.StateProofTracking != nil {
			b.StateProofTracking[1] = bookkeeping.StateProofTrackingData{StateProofNextRound: 5}
		}
	})
	for i := range who {
		hdr(fmt.Sprint("expired ", i), func(b *bookkeeping.Block) { b.ExpiredParticipationAccounts = []basics.Address{who[i]} })
		hdr(fmt.Sprint("absent ", i), func(b *bookkeeping.Block) { b.AbsentParticipationAccounts = []basics.Address{who[i]} })
		hdr(fmt.Sprint("expired twice ", i), func(b *bookkeeping.Block) {
			b.ExpiredParticipationAccounts = []basics.Address{who[i], who[i]}
		})
		hdr(fmt.Sprint("absent twice ", i), func(b *bookkeeping.Block) {
			b.AbsentParticipationAccounts = []basics.Address{who[i], who[i]}
		})
	}
	hdr("expired nobody", func(b *bookkeeping.Block) { b.ExpiredParticipationAccounts = []basics.Address{fill(0x55)} })
	hdr("absent nobody", func(b *bookkeeping.Block) { b.AbsentParticipationAccounts = []basics.Address{fill(0x55)} })
	hdr("nobody expired", func(b *bookkeeping.Block) { b.ExpiredParticipationAccounts = nil })
	hdr("nobody absent", func(b *bookkeeping.Block) { b.AbsentParticipationAccounts = nil })
	hdr("33 expired", func(b *bookkeeping.Block) { b.ExpiredParticipationAccounts = make([]basics.Address, 33) })
	hdr("33 absent", func(b *bookkeeping.Block) { b.AbsentParticipationAccounts = make([]basics.Address, 33) })

	for i := range good.Payset {
		at := func(name string, f func(t *transactions.SignedTxnInBlock)) {
			pays(fmt.Sprintf("%d %s %s", i, good.Payset[i].Txn.Type, name), func(b *bookkeeping.Block) { f(&b.Payset[i]) })
		}
		at("sender rewards", func(t *transactions.SignedTxnInBlock) { t.ApplyData.SenderRewards.Raw++ })
		at("receiver rewards", func(t *transactions.SignedTxnInBlock) { t.ApplyData.ReceiverRewards.Raw++ })
		at("close rewards", func(t *transactions.SignedTxnInBlock) { t.ApplyData.CloseRewards.Raw++ })
		at("closing amount", func(t *transactions.SignedTxnInBlock) { t.ApplyData.ClosingAmount.Raw++ })
		at("asset closing", func(t *transactions.SignedTxnInBlock) { t.ApplyData.AssetClosingAmount++ })
		at("config asset", func(t *transactions.SignedTxnInBlock) { t.ApplyData.ConfigAsset++ })
		at("application id", func(t *transactions.SignedTxnInBlock) { t.ApplyData.ApplicationID++ })
		at("no apply data", func(t *transactions.SignedTxnInBlock) { t.ApplyData = transactions.ApplyData{} })
		at("log", func(t *transactions.SignedTxnInBlock) {
			t.ApplyData.EvalDelta.Logs = append(t.ApplyData.EvalDelta.Logs, "x")
		})
		at("signature", func(t *transactions.SignedTxnInBlock) { t.Sig[0] ^= 1 })
		at("genesis id", func(t *transactions.SignedTxnInBlock) { t.HasGenesisID = !t.HasGenesisID })
		pays(fmt.Sprintf("%d left out", i), func(b *bookkeeping.Block) {
			b.Payset = append(b.Payset[:i:i], b.Payset[i+1:]...)
		})
	}
	// Blocks with one more transaction, which go cannot apply or which breaks a rule.
	with := func(stxns []transactions.SignedTxn) func(b *bookkeeping.Block) {
		return func(b *bookkeeping.Block) {
			for _, s := range stxns {
				t, err := b.EncodeSignedTxn(s, transactions.ApplyData{})
				must(err)
				b.Payset = append(b.Payset, t)
				if c.params.TxnCounter {
					b.TxnCounter++
				}
				if c.params.Payouts.Enabled {
					b.FeesCollected.Raw += s.Txn.Fee.Raw
				}
			}
		}
	}
	more := func(name string, stxns []transactions.SignedTxn) { pays(name, with(stxns)) }
	// All that 4 can pay, and so little less that it is below its minimum balance.
	most := uint64(sort.Search(1<<40, func(n int) bool {
		b := good
		b.Payset = slices.Clone(good.Payset)
		with(group(c.pay(4, 3, uint64(n))))(&b)
		c.seal(&b)
		return strings.Contains(c.verdict(b), "overspend")
	})) - 1
	more("overspend", group(c.pay(3, 4, 1<<60)))
	more("below the minimum balance", group(c.pay(4, 3, most-50_000)))
	more("no asset", group(func() transactions.Transaction {
		tx := transactions.Transaction{Type: protocol.AssetTransferTx, Header: c.header(3)}
		tx.XferAsset, tx.AssetReceiver, tx.AssetAmount = 12345, who[4], 1
		return tx
	}()))
	more("no application", group(c.call(3, 999)))
	more("program fails", group(func() transactions.Transaction {
		tx := c.call(3, 1003, "x")
		tx.Fee.Raw = 1000
		return tx
	}()))
	more("wrong authorizer", []transactions.SignedTxn{func() transactions.SignedTxn {
		s := sign(5, c.pay(3, 4, 1))
		s.AuthAddr = who[5]
		return s
	}()})
	more("dead", group(func() transactions.Transaction {
		tx := c.pay(3, 4, 1)
		tx.LastValid = 2
		return tx
	}()))
	more("no fee", group(func() transactions.Transaction {
		tx := c.pay(3, 4, 1)
		tx.Fee.Raw = 0
		return tx
	}()))
	more("part of a group", group(c.pay(3, 4, 1), c.pay(3, 4, 1))[:1])
	// Logic signatures that read the headers of earlier blocks.
	prev, err := c.l.BlockHdr(good.Round() - 1)
	must(err)
	reads := func(name string, first basics.Round, source string) {
		ops, err := logic.AssembleString("#pragma version 7\n" + source)
		must(err)
		tx := c.pay(3, 4, 1)
		tx.FirstValid = first
		s := transactions.SignedTxn{Txn: tx, Lsig: transactions.LogicSig{Logic: ops.Program, Sig: keys[3].Sign(logic.Program(ops.Program))}}
		blk := c.next([][]transactions.SignedTxn{{s}})
		write(row{Name: "logic signature: " + name, Block: b64(protocol.Encode(&blk)), Error: c.verdict(blk)})
	}
	last := prev.Round
	reads("time", last+1, fmt.Sprintf("txn FirstValidTime; int %d; ==", prev.TimeStamp))
	reads("another time", last+1, fmt.Sprintf("txn FirstValidTime; int %d; ==", prev.TimeStamp+1))
	reads("no round before the first", 1, "txn FirstValidTime; pop; int 1")
	reads("seed", last+1, fmt.Sprintf("int %d; block BlkSeed; byte 0x%x; ==", last, prev.Seed[:]))
	reads("another seed", last+1, fmt.Sprintf("int %d; block BlkSeed; byte 0x%x; ==", last-1, prev.Seed[:]))
	reads("time of an old block", last+1, "int 1; block BlkTimestamp; int 1700000000; >")
	reads("round of the block", last+1, fmt.Sprintf("int %d; block BlkTimestamp; pop; int 1", last+1))
	reads("round 0", last+1, "int 0; block BlkTimestamp; pop; int 1")
	more("state proof", []transactions.SignedTxn{func() transactions.SignedTxn {
		tx := transactions.Transaction{Type: protocol.StateProofTx, Header: transactions.Header{
			Sender: transactions.StateProofSender, FirstValid: 1, LastValid: 900, GenesisHash: c.gen.Hash()}}
		tx.Message.LastAttestedRound = 512
		return transactions.SignedTxn{Txn: tx}
	}()})
}

func run(proto protocol.ConsensusVersion, rounds int, at map[int]bool) {
	c := &chain{proto: proto, params: config.Consensus[proto], pool: execpool.MakeBacklog(nil, 0, execpool.LowPriority, nil)}
	defer c.pool.Shutdown()
	c.gen = bookkeeping.Genesis{SchemaID: "v1", Network: "validate", Proto: proto, RewardsPool: pool.String(),
		FeeSink: sink.String(), Timestamp: 1_700_000_000, Comment: "ledger-validate-oracle"}
	for i, a := range who {
		s := bookkeeping.GenesisAccountData{Status: basics.Offline, MicroAlgos: algos(1000 + uint64(i))}
		if i < 3 { // online from the start; the keys of 2 expire
			s.Status, s.VoteFirstValid, s.VoteLastValid, s.VoteKeyDilution = basics.Online, 0, 3000, 10
			s.VoteID[0], s.SelectionID[0], s.StateProofID[0] = byte(i+1), byte(i+1), byte(i+1)
			s.MicroAlgos = algos(100_000)
			if i == 2 {
				s.VoteLastValid = 4
			}
		}
		if i == 5 { // enough stake to be missed when it does not propose
			s.MicroAlgos = algos(50_000)
		}
		c.gen.Allocation = append(c.gen.Allocation, bookkeeping.GenesisAllocation{Address: a.String(), State: s})
	}
	c.gen.Allocation = append(c.gen.Allocation,
		bookkeeping.GenesisAllocation{Address: pool.String(), State: bookkeeping.GenesisAccountData{
			Status: basics.NotParticipating, MicroAlgos: algos(500_000_000)}},
		bookkeeping.GenesisAllocation{Address: sink.String(), State: bookkeeping.GenesisAccountData{
			Status: basics.NotParticipating, MicroAlgos: algos(5000)}})
	write(row{Genesis: string(protocol.EncodeJSON(c.gen))})
	blk, err := c.gen.Block()
	must(err)
	bal, err := c.gen.Balances()
	must(err)
	log := logging.NewLogger()
	log.SetLevel(logging.Panic)
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	actual, err := ledger.OpenLedger(log, "validate-"+string(proto), true,
		ledgercore.InitState{Block: blk, Accounts: bal.Balances, GenesisHash: c.gen.Hash()}, cfg)
	must(err)
	defer actual.Close()
	c.l = &data.Ledger{Ledger: actual}
	inner := c.params.LogicSigVersion >= 5 // programs can make inner transactions
	for r := 1; r <= rounds; r++ {
		var groups [][]transactions.SignedTxn
		switch {
		case r == 1:
			// 1001 to 1003 or, before a counter of 1000 was the start, 1 to 3.
			groups = append(groups, group(c.pay(3, 4, 1)), group(c.pay(3, 4, 1)), group(c.call(3, 0)),
				group(c.keyreg(5, 700, 2_000_000)), group(c.keyreg(6, 30, 2_000_000)))
			if !inner {
				groups = slices.Delete(groups, 2, 3)
			}
		case at[r]:
			app := basics.AppIndex(3)
			if c.params.AppForbidLowResources {
				app = 1003
			}
			hdr := transactions.Transaction{Type: protocol.AssetConfigTx, Header: c.header(4)}
			hdr.AssetParams = basics.AssetParams{Total: 10, Manager: who[4]}
			closing := c.pay(7, 3, 5)
			if r == 6 {
				closing.CloseRemainderTo = who[4]
			}
			groups = append(groups, group(c.pay(3, 4, 5)),
				group(func() transactions.Transaction {
					tx := c.pay(3, 0, 1_000_000)
					tx.Receiver = app.Address()
					return tx
				}(), c.call(4, app, "inner")),
				group(hdr))
			if r == 6 {
				groups = append(groups, group(closing))
			} else { // so that go looks at these when it makes the lists
				groups = append(groups, group(c.pay(3, 5, 1)), group(c.pay(3, 6, 1)))
			}
			if !c.params.Asset {
				groups = slices.Delete(groups, 2, 3)
			}
			if !inner {
				groups = slices.Delete(groups, 1, 2)
			}
		case r%7 == 0:
			groups = append(groups, group(c.pay(3, 4, uint64(r))))
		}
		good := c.next(groups)
		if at[r] || len(good.AbsentParticipationAccounts) > 0 {
			fmt.Fprintln(os.Stderr, proto, r, len(good.Payset), good.ExpiredParticipationAccounts, good.AbsentParticipationAccounts)
			c.changes(good)
		}
		c.add(good)
	}
}

func precheck() {
	pair := func(name string, prev, hdr bookkeeping.BlockHeader) {
		write(row{Name: name, Prev: b64(protocol.Encode(&bookkeeping.Block{BlockHeader: prev})),
			Block: b64(protocol.Encode(&bookkeeping.Block{BlockHeader: hdr})), Error: text(hdr.PreCheck(prev))})
	}
	// good and the headers next to it.
	around := func(name string, prev bookkeeping.BlockHeader) {
		good := bookkeeping.MakeBlock(prev).BlockHeader
		good.TimeStamp = prev.TimeStamp + 3
		pair(name, prev, good)
		for by, f := range []func(n *uint64){func(n *uint64) { *n++ }, func(n *uint64) { *n-- }, func(n *uint64) { *n = 0 }} {
			alter := func(field string, at func(h *bookkeeping.BlockHeader) *uint64) {
				h := good
				f(at(&h))
				if *at(&h) != *at(&good) {
					pair(fmt.Sprint(name, " ", field, " ", by), prev, h)
				}
			}
			alter("tax", func(h *bookkeeping.BlockHeader) *uint64 { return (*uint64)(&h.CongestionTax) })
			alter("load", func(h *bookkeeping.BlockHeader) *uint64 { return (*uint64)(&h.Load) })
			alter("bonus", func(h *bookkeeping.BlockHeader) *uint64 { return &h.Bonus.Raw })
			alter("approvals", func(h *bookkeeping.BlockHeader) *uint64 { return (*uint64)(&h.NextProtocolApprovals) })
			alter("vote before", func(h *bookkeeping.BlockHeader) *uint64 { return (*uint64)(&h.NextProtocolVoteBefore) })
			alter("switch on", func(h *bookkeeping.BlockHeader) *uint64 { return (*uint64)(&h.NextProtocolSwitchOn) })
		}
		flip := good
		flip.UpgradeApprove = !flip.UpgradeApprove
		pair(name+" approve", prev, flip)
		if good.CurrentProtocol != prev.CurrentProtocol {
			late := good
			late.UpgradeState = prev.UpgradeState
			pair(name+" not switched", prev, late)
		}
		same := good
		same.UpgradeVote = bookkeeping.UpgradeVote{UpgradePropose: prev.CurrentProtocol, UpgradeApprove: true}
		pair(name+" propose", prev, same)
		same.UpgradeDelay = basics.Round(config.Consensus[prev.CurrentProtocol].MaxUpgradeWaitRounds + 1)
		pair(name+" delay too long", prev, same)
	}
	protos := []protocol.ConsensusVersion{protocol.ConsensusV7, protocol.ConsensusV13, protocol.ConsensusV24,
		protocol.ConsensusV39, protocol.ConsensusV40, protocol.ConsensusV41, protocol.ConsensusCurrentVersion, protocol.ConsensusFuture}
	for i, proto := range protos {
		prev := bookkeeping.BlockHeader{Round: 1_999_998, TimeStamp: 1_700_000_000, GenesisID: "precheck-v1", Bonus: algos(9),
			UpgradeState: bookkeeping.UpgradeState{CurrentProtocol: proto}}
		if config.Consensus[proto].SupportGenesisHash {
			prev.GenesisHash[0] = 7
		}
		name := fmt.Sprint(i)
		around(name, prev)
		for _, load := range []basics.Micros{0, 500_000, 750_000, 1_000_000} {
			for _, tax := range []basics.Micros{0, 3, 1_000_000, 1<<64 - 1} {
				full := prev
				full.Load, full.CongestionTax = load, tax
				around(fmt.Sprint(name, " load ", load, " tax ", tax), full)
			}
		}
		decay := prev
		decay.Round++
		around(name+" decay", decay)
		if i+1 == len(protos) {
			break
		}
		params := config.Consensus[proto]
		for _, approvals := range []uint64{params.UpgradeThreshold - 1, params.UpgradeThreshold} {
			vote := decay
			vote.NextProtocol, vote.NextProtocolApprovals = protos[i+1], basics.Round(approvals)
			vote.NextProtocolVoteBefore, vote.NextProtocolSwitchOn = 2_000_005, 2_100_000
			around(fmt.Sprint(name, " voting ", approvals), vote)
			vote.NextProtocolVoteBefore = 2_000_000
			around(fmt.Sprint(name, " last vote ", approvals), vote)
			vote.NextProtocolVoteBefore = 1_999_999
			around(fmt.Sprint(name, " decided ", approvals), vote)
			vote.NextProtocolVoteBefore, vote.NextProtocolSwitchOn = 1_900_000, 2_000_000
			around(fmt.Sprint(name, " switch ", approvals), vote)
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "precheck" {
		precheck()
		return
	}
	for i := range keys {
		var seed crypto.Seed
		seed[0] = byte(i + 1)
		keys[i] = crypto.GenerateSignatureSecrets(seed)
		who[i] = basics.Address(keys[i].SignatureVerifier)
	}
	run(protocol.ConsensusV17, 7, map[int]bool{6: true})
	run(protocol.ConsensusV25, 7, map[int]bool{6: true})
	run(protocol.ConsensusV30, 7, map[int]bool{6: true})
	run(protocol.ConsensusV39, 7, map[int]bool{6: true})
	run(protocol.ConsensusV41, 7, map[int]bool{6: true})
	run(protocol.ConsensusCurrentVersion, 440, map[int]bool{6: true, 256: true})
	run(protocol.ConsensusFuture, 7, map[int]bool{6: true})
}
