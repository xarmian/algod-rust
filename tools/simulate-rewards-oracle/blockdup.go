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

// blockdup oracle: go-algorand oracle for issue #2127.
//
// go evaluates a block with `Validate: true` when it validates a proposal
// or a block it has not seen (`Ledger.Validate`, `eval.Eval(..., true,
// ...)`), and with `Validate: false` when it adds a certified block
// (`Ledger.AddBlock`, catchup). Only the validating evaluation runs
// `BlockEvaluator.transaction`'s `checkDup`, so a block that replays a
// committed transaction, repeats one, or reuses a live lease is rejected
// by `Validate` and accepted by `AddBlock`.
//
// This builds a real in-memory go-algorand ledger, commits block 1 (a
// signed payment and a signed leased payment from A), then hand-builds
// candidate blocks for round 2 and runs each through the real `Validate`
// and through `eval.Eval` with validate=false (which does not commit). The
// result is written to tests/fixtures/block_checkdup/oracle.json; the Rust
// side is crates/core/algo-ledger/tests/block_checkdup_oracle_test.rs.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	"github.com/algorand/go-algorand/data/transactions/verify"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/eval"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/ledger/simulation"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/execpool"
)

const blockDupGenesisID = "block-checkdup-oracle-v1"

type blockDupScenario struct {
	Name          string `json:"name"`
	Block         string `json:"block"`
	ValidateError string `json:"validate_error"`
	ReplayError   string `json:"replay_error"`
}

type blockDupFixture struct {
	Comment     string             `json:"_comment"`
	Protocol    string             `json:"protocol"`
	GenesisID   string             `json:"genesis_id"`
	GenesisHash string             `json:"genesis_hash"`
	FeeSink     string             `json:"fee_sink"`
	RewardsPool string             `json:"rewards_pool"`
	Accounts    []account          `json:"genesis_accounts"`
	Block1      string             `json:"block1"`
	Scenarios   []blockDupScenario `json:"scenarios"`
	// Issue #2129: a group whose members hold distinct leases; both
	// Validate and replay accept it.
	Control blockDupScenario `json:"control_distinct_leases"`
	// Issue #2129: the transaction-pool admission stage, as go's
	// data/pools runs it on its Generate+Validate block evaluator: the
	// per-transaction `TestTransactionGroup`, then `TransactionGroup`.
	Pool []blockDupPoolScenario `json:"pool"`
	// Issue #2193: one row per `Transaction.WellFormed` rule (and the order
	// they run in), plus the group-error and signature texts of the REST
	// path; see wellformed.go.
	WellFormed []blockDupWFRow `json:"wellformed"`
	// Issue #2197: what go's decoder (`protocol.Decode`, the generated msgp
	// unmarshaller) says of a `SignedTxn` whose sender is the zero address. go
	// encodes it with no `snd` key, and since v4.7.2 `snd` is `codec:",required"`:
	// the decode fails before `WellFormed` could run.
	DecodeRequired []blockDupDecodeRow `json:"decode_required"`
	// Issue #2193: `Transaction.WellFormed` itself, per consensus version
	// (the protocol gates the ledger's own protocol cannot reach).
	WellFormedProto []blockDupWFProtoRow `json:"wellformed_proto"`
	// Issue #2130: the pool evaluator's per-transaction order
	// (`Alive` -> `checkDup` -> authorizer -> apply) on groups whose members
	// fail at different stages.
	PoolOrder []blockDupOrderScenario `json:"pool_order"`
}

// blockDupWFRow is one issue #2193 row: a group (base64 msgpack
// `SignedTxn`s) and go's two verdicts on it, from a fresh Generate+Validate
// evaluator on the pool header: the gossip test stage
// (`TestTransactionGroup`) and the REST path (`verify.TxnGroup`).
type blockDupWFRow struct {
	Name      string   `json:"name"`
	Group     []string `json:"group"`
	TestError string   `json:"test_error"`
	// VerifyError is go's `verify.TxnGroup` error in full (issue #2451): a
	// member's failure carries the `transaction <%+v of the SignedTxn>
	// invalid : ` frame, see maskPointers for the one token masked.
	VerifyError string `json:"verify_error"`
	// VerifyFramed: go's error carried the `transaction <dump> invalid : `
	// frame (a not-well-formed or unsigned member, a failed signature or
	// LogicSig of one member); group-level errors are returned bare.
	VerifyFramed bool `json:"verify_framed,omitempty"`
	// Issue #2451: `Simulator.Simulate` of the same group (no request
	// overrides): its request error, else the group's `FailureMessage` and
	// `FailedAt`. A `verify.TxnGroup` failure ends simulate in `check`, before
	// any evaluation.
	SimulateError    string `json:"simulate_error"`
	SimulateFailure  string `json:"simulate_failure"`
	SimulateFailedAt []int  `json:"simulate_failed_at,omitempty"`
	// SimulateFailureIsVerifyError: the `FailureMessage` is VerifyError
	// itself (the same framed dump), left out of SimulateFailure.
	SimulateFailureIsVerifyError bool `json:"simulate_failure_is_verify_error,omitempty"`
}

// heartbeatPointer is go's `%+v` of the embedded `*HeartbeatTxnFields` of a
// heartbeat transaction: at depth > 0 fmt prints a non-nil pointer as its
// address (`0xc000123456`), which differs from run to run.
var heartbeatPointer = regexp.MustCompile(`HeartbeatTxnFields:0x[0-9a-f]+`)

// maskPointers replaces that address with a fixed token so the fixture is
// reproducible (issue #2451); the Rust side masks its own text the same way.
func maskPointers(s string) string {
	return heartbeatPointer.ReplaceAllString(s, "HeartbeatTxnFields:0xPTR")
}

// blockDupDecodeRow is go's decode of one encoded `SignedTxn`.
type blockDupDecodeRow struct {
	Name        string `json:"name"`
	Txn         string `json:"txn"`
	DecodeError string `json:"decode_error"`
}

// blockDupWFProtoRow is `Transaction.WellFormed(spec, proto)` of one
// consensus version on one transaction (one base64 msgpack `SignedTxn`).
type blockDupWFProtoRow struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Txn      string `json:"txn"`
	Error    string `json:"error"`
}

// blockDupOrderScenario is one pool-admission verdict: `Pre` groups are
// applied to a fresh Generate+Validate evaluator first (the pool's pending
// block), then go's `TestTransactionGroup` and `TransactionGroup` run on
// `Group`. Each transaction is one base64 msgpack `SignedTxn`.
type blockDupOrderScenario struct {
	Name      string     `json:"name"`
	Pre       [][]string `json:"pre"`
	Group     []string   `json:"group"`
	TestError string     `json:"test_error"`
	AddError  string     `json:"add_error"`
	// Issue #2184: only the verdict of go's TEST stage is meaningful (go's
	// gossip handler runs it before any signature check; its apply stage orders
	// the group checks differently from the verifying admission path).
	SkipApply bool `json:"skip_apply,omitempty"`
}

type blockDupPoolScenario struct {
	Name         string `json:"name"`
	GroupMsgpack string `json:"group_msgpack"`
	TestError    string `json:"test_error"`
	AddError     string `json:"add_error"`
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func blockDupOracle() {
	proto := protocol.ConsensusCurrentVersion
	params := config.Consensus[proto]
	var seed crypto.Seed
	for i := range seed {
		seed[i] = 0xA1
	}
	secrets := crypto.GenerateSignatureSecrets(seed)
	sender := basics.Address(secrets.SignatureVerifier)
	// An account that sits above zero but below its minimum balance
	// (issue #2186): go's `checkMinBalance` only covers the accounts a
	// transaction actually modified, so a zero-amount payment to it passes.
	acctLow := addr(0x5A)
	accts := map[basics.Address]basics.AccountData{
		sender:  {Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000}},
		acctB:   {Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000}},
		acctLow: {Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: 50_000}},
		pool:    {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: params.MinBalance}},
		sink:    {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000}},
	}
	genesisHash := crypto.Hash([]byte(blockDupGenesisID))
	gb := bookkeeping.MakeTimestampedGenesisBalances(accts, sink, pool, 0)
	genesis, err := bookkeeping.MakeGenesisBlock(proto, gb, blockDupGenesisID, genesisHash)
	must(err)
	genesis.TxnCommitments, err = genesis.PaysetCommit()
	must(err)

	log := logging.NewLogger()
	log.SetLevel(logging.Warn)
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	initState := ledgercore.InitState{Block: genesis, Accounts: accts, GenesisHash: genesisHash}
	actual, err := ledger.OpenLedger(log, blockDupGenesisID+"-ledger", true, initState, cfg)
	must(err)
	defer actual.Close()
	l := &data.Ledger{Ledger: actual}

	payTxn := func(note string, lease [32]byte) transactions.Transaction {
		return transactions.Transaction{
			Type: protocol.PaymentTx,
			Header: transactions.Header{
				Sender:      sender,
				Fee:         basics.MicroAlgos{Raw: params.MinTxnFee},
				FirstValid:  1,
				LastValid:   1000,
				Note:        []byte(note),
				Lease:       lease,
				GenesisID:   blockDupGenesisID,
				GenesisHash: genesisHash,
			},
			PaymentTxnFields: transactions.PaymentTxnFields{
				Receiver: acctB,
				Amount:   basics.MicroAlgos{Raw: 1_000_000},
			},
		}
	}
	pay := func(note string, lease [32]byte) transactions.SignedTxn {
		return payTxn(note, lease).Sign(secrets)
	}
	// One atomic group of signed payments (issue #2129): every member
	// carries the group ID computed over the members without it.
	grouped := func(txns ...transactions.Transaction) []transactions.SignedTxn {
		var hashes []crypto.Digest
		for _, t := range txns {
			hashes = append(hashes, crypto.Digest(t.ID()))
		}
		gid := crypto.HashObj(transactions.TxGroup{TxGroupHashes: hashes})
		out := make([]transactions.SignedTxn, len(txns))
		for i, t := range txns {
			t.Group = gid
			out[i] = t.Sign(secrets)
		}
		return out
	}
	var lease, freshLease, lease2 [32]byte
	for i := range lease {
		lease[i] = 0x11
		freshLease[i] = 0x66
		lease2[i] = 0x67
	}
	committed := pay("committed", [32]byte{})
	committedLeased := pay("committed-leased", lease)

	// Block 1, generated exactly as a proposer would.
	hdr0, err := l.BlockHdr(0)
	must(err)
	next := bookkeeping.MakeBlock(hdr0).BlockHeader
	next.TimeStamp = 1_700_000_005
	ev, err := l.StartEvaluator(next, 2, 0, nil)
	must(err)
	for _, s := range []transactions.SignedTxn{committed, committedLeased} {
		must(ev.TransactionGroup(transactions.SignedTxnWithAD{SignedTxn: s}))
	}
	ub, err := ev.GenerateBlock(nil)
	must(err)
	vb := ledgercore.MakeValidatedBlock(ub.UnfinishedBlock(), ub.UnfinishedDeltas())
	must(l.AddValidatedBlock(vb, agreement.Certificate{}))
	blk1, err := l.Block(1)
	must(err)

	f := blockDupFixture{
		Comment:     "Generated by tools/simulate-rewards-oracle (blockdup.go, issue #2127); do not edit by hand.",
		Protocol:    string(proto),
		GenesisID:   blockDupGenesisID,
		GenesisHash: b64(genesisHash[:]),
		FeeSink:     b64(sink[:]),
		RewardsPool: b64(pool[:]),
		Block1:      b64(protocol.Encode(&blk1)),
	}
	for _, a := range []basics.Address{sender, acctB, acctLow, pool, sink} {
		ad := accts[a]
		f.Accounts = append(f.Accounts, account{
			Addr:       b64(a[:]),
			Status:     ad.Status.String(),
			MicroAlgos: ad.MicroAlgos.Raw,
		})
	}

	// A hand-built round-2 block carrying `payset` (each its own group).
	// Its header comes from an empty generated block (not committed), so
	// the rewards state is the one the evaluator expects.
	hdr1 := blk1.BlockHeader
	tmplHdr := bookkeeping.MakeBlock(hdr1).BlockHeader
	tmplHdr.TimeStamp = 1_700_000_010
	ev2, err := l.StartEvaluator(tmplHdr, 0, 0, nil)
	must(err)
	tmpl, err := ev2.GenerateBlock(nil)
	must(err)
	build := func(payset ...transactions.SignedTxn) bookkeeping.Block {
		blk := bookkeeping.Block{BlockHeader: tmpl.UnfinishedBlock().BlockHeader}
		for _, s := range payset {
			txib, err := blk.EncodeSignedTxn(s, transactions.ApplyData{})
			must(err)
			blk.Payset = append(blk.Payset, txib)
		}
		// The congestion load the payset implies (go `eval.ComputeLoad`), so
		// the header passes the stateless checks and the evaluation reaches
		// the transactions.
		size := 0
		for _, txib := range blk.Payset {
			n, _ := txib.GetEncodedLength(false)
			size += n
		}
		if params.LoadTracking {
			blk.Load = eval.ComputeLoad(size, params.MaxTxnBytesPerBlock)
		}
		blk.TxnCounter = hdr1.TxnCounter + uint64(len(payset))
		blk.TxnCommitments, err = blk.PaysetCommit()
		must(err)
		return blk
	}
	twice := pay("twice", [32]byte{})
	scenarios := []struct {
		name string
		blk  bookkeeping.Block
	}{
		// Block 1's payment again: its txid is in the txtail.
		{"committed_txid", build(committed)},
		// The same signed payment twice in one block.
		{"in_block_duplicate_txid", build(twice, twice)},
		// Two payments of one block sharing a fresh lease.
		{"in_block_lease_conflict", build(pay("lease-a", freshLease), pay("lease-b", freshLease))},
		// A new payment reusing block 1's lease, still in force.
		{"cross_block_lease_conflict", build(pay("new-leased", lease))},
		// Issue #2129: two members of ONE group sharing a fresh lease. go has
		// no stateless group-lease rule; only checkDup catches it.
		{"in_group_lease_conflict", build(grouped(payTxn("grp-a", freshLease), payTxn("grp-b", freshLease))...)},
	}
	// Issue #2129: the control, a group whose members hold distinct leases.
	// Generated as a proposer would (a hand-built header would not carry the
	// fees the payset collects), so go accepts it on both paths.
	controlHdr := bookkeeping.MakeBlock(hdr1).BlockHeader
	controlHdr.TimeStamp = 1_700_000_010
	cev, err := l.StartEvaluator(controlHdr, 2, 0, nil)
	must(err)
	var controlAD []transactions.SignedTxnWithAD
	for _, s := range grouped(payTxn("ok-a", freshLease), payTxn("ok-b", lease2)) {
		controlAD = append(controlAD, transactions.SignedTxnWithAD{SignedTxn: s})
	}
	must(cev.TransactionGroup(controlAD...))
	cub, err := cev.GenerateBlock(nil)
	must(err)
	controlOK := cub.FinishBlock(committee.Seed{}, sender, false)
	backlog := execpool.MakeBacklog(nil, 0, execpool.LowPriority, nil)
	defer backlog.Shutdown()
	for _, sc := range scenarios {
		_, verr := l.Validate(context.Background(), sc.blk, backlog)
		_, rerr := eval.Eval(context.Background(), l, sc.blk, false, nil, nil, nil)
		f.Scenarios = append(f.Scenarios, blockDupScenario{
			Name:          sc.name,
			Block:         b64(protocol.Encode(&sc.blk)),
			ValidateError: errText(verr),
			ReplayError:   errText(rerr),
		})
	}

	{
		_, verr := l.Validate(context.Background(), controlOK, backlog)
		_, rerr := eval.Eval(context.Background(), l, controlOK, false, nil, nil, nil)
		if verr != nil || rerr != nil {
			panic(fmt.Sprintf("blockdup oracle: the distinct-lease control group must be accepted by both Validate and replay; Validate: %v, replay: %v", verr, rerr))
		}
		f.Control = blockDupScenario{
			Name:          "in_group_distinct_leases",
			Block:         b64(protocol.Encode(&controlOK)),
			ValidateError: errText(verr),
			ReplayError:   errText(rerr),
		}
	}

	// Pool admission (issue #2129): a fresh Generate+Validate evaluator per
	// group, like the pool's pending-block evaluator. TestTransactionGroup
	// checks every member against the unmodified state (so it cannot see a
	// sibling's lease); TransactionGroup applies the members in order and
	// does.
	poolHdr := bookkeeping.MakeBlock(hdr1).BlockHeader
	poolHdr.TimeStamp = 1_700_000_010
	for _, ps := range []struct {
		name         string
		group        []transactions.SignedTxn
		wantAddError bool
	}{
		{"in_group_lease_conflict", grouped(payTxn("grp-a", freshLease), payTxn("grp-b", freshLease)), true},
		{"in_group_distinct_leases", grouped(payTxn("ok-a", freshLease), payTxn("ok-b", lease2)), false},
	} {
		pev, err := l.StartEvaluator(poolHdr, 0, 0, nil)
		must(err)
		terr := pev.TestTransactionGroup(ps.group)
		var withAD []transactions.SignedTxnWithAD
		var enc []byte
		for i := range ps.group {
			withAD = append(withAD, transactions.SignedTxnWithAD{SignedTxn: ps.group[i]})
			enc = append(enc, protocol.Encode(&ps.group[i])...)
		}
		aerr := pev.TransactionGroup(withAD...)
		// The test stage never sees a sibling's lease; only the apply stage
		// does. Fail the generation if go's behaviour is not as pinned.
		if terr != nil || (aerr != nil) != ps.wantAddError {
			panic(fmt.Sprintf("blockdup oracle: pool scenario %s: TestTransactionGroup error %v (want none), TransactionGroup error %v (want error: %v)", ps.name, terr, aerr, ps.wantAddError))
		}
		f.Pool = append(f.Pool, blockDupPoolScenario{
			Name:         ps.name,
			GroupMsgpack: b64(enc),
			TestError:    errText(terr),
			AddError:     errText(aerr),
		})
	}

	// Issue #2130: the order go's `BlockEvaluator.transaction` runs its
	// checks in, per transaction: `Alive`, `checkDup`, the authorizer, then
	// the apply (fee and amount moves). A group whose members fail at
	// different stages is therefore reported for its FIRST failing member,
	// whatever the failing stage of a later one. Each scenario is evaluated
	// by a fresh Generate+Validate evaluator, like the pool's.
	var seed2 crypto.Seed
	for i := range seed2 {
		seed2[i] = 0xB2
	}
	secrets2 := crypto.GenerateSignatureSecrets(seed2)
	otherAuth := basics.Address(secrets2.SignatureVerifier)
	var leaseF, leaseP, leaseQ [32]byte
	for i := range leaseF {
		leaseF[i] = 0x71
		leaseP[i] = 0x72
		leaseQ[i] = 0x73
	}
	// wrongAuth signs with a key that is not the sender's authorizer.
	wrongAuth := func(t transactions.Transaction) transactions.SignedTxn {
		s := t.Sign(secrets2)
		s.AuthAddr = otherAuth
		return s
	}
	signAll := func(sign func(transactions.Transaction) transactions.SignedTxn, txns ...transactions.Transaction) []transactions.SignedTxn {
		var hashes []crypto.Digest
		for _, t := range txns {
			hashes = append(hashes, crypto.Digest(t.ID()))
		}
		gid := crypto.HashObj(transactions.TxGroup{TxGroupHashes: hashes})
		out := make([]transactions.SignedTxn, len(txns))
		for i, t := range txns {
			t.Group = gid
			out[i] = sign(t)
		}
		return out
	}
	good := func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) }
	withAmount := func(t transactions.Transaction, amount uint64) transactions.Transaction {
		t.Amount = basics.MicroAlgos{Raw: amount}
		return t
	}
	withValidity := func(t transactions.Transaction, first, last uint64) transactions.Transaction {
		t.FirstValid = basics.Round(first)
		t.LastValid = basics.Round(last)
		return t
	}
	overspend := uint64(5_000_000_000)

	badAuthT := payTxn("order-bad-auth", [32]byte{})
	overT := withAmount(payTxn("order-overspend", [32]byte{}), overspend)
	twinT := payTxn("order-twin", [32]byte{})
	acfgFeeT := transactions.Transaction{
		Type: protocol.AssetConfigTx,
		Header: transactions.Header{
			Sender:      sender,
			Fee:         basics.MicroAlgos{Raw: overspend},
			FirstValid:  1,
			LastValid:   1000,
			Note:        []byte("order-acfg-fee"),
			GenesisID:   blockDupGenesisID,
			GenesisHash: genesisHash,
		},
		AssetConfigTxnFields: transactions.AssetConfigTxnFields{
			AssetParams: basics.AssetParams{Total: 1},
		},
	}
	// Leaves 50 microAlgos: below the minimum balance.
	minBalT := withAmount(payTxn("order-min-balance", [32]byte{}), 997_998_000-1000-50)
	// Issue #2186: a failing application call (the app does not exist), then
	// a payment that leaves the sender below the minimum balance. go applies
	// member 0 fully first, so member 0's error is the group's.
	badAppT := transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		Header: transactions.Header{
			Sender:      sender,
			Fee:         basics.MicroAlgos{Raw: params.MinTxnFee},
			FirstValid:  1,
			LastValid:   1000,
			Note:        []byte("order-bad-app"),
			GenesisID:   blockDupGenesisID,
			GenesisHash: genesisHash,
		},
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApplicationID: 99999,
		},
	}
	minBalAfterAppT := withAmount(payTxn("order-min-balance-after-app", [32]byte{}), 997_998_000-2*1000-50)
	toLow := func(t transactions.Transaction, amount uint64) transactions.Transaction {
		t.Receiver = acctLow
		t.Amount = basics.MicroAlgos{Raw: amount}
		return t
	}
	type orderSpec struct {
		name  string
		pre   [][]transactions.SignedTxn
		group []transactions.SignedTxn
	}
	one := func(s transactions.SignedTxn) []transactions.SignedTxn { return []transactions.SignedTxn{s} }
	pending := pay("order-pending", leaseP)
	orderSpecs := []orderSpec{
		// member 0 fails the authorizer; member 1 repeats member 0 (a dup).
		{"auth_then_dup", nil, signAll(wrongAuth, badAuthT, badAuthT)},
		// member 0 overspends; member 1 repeats member 0.
		{"overspend_then_dup", nil, signAll(good, overT, overT)},
		// member 0 overspends under a fresh lease; member 1 reuses the lease.
		{"overspend_then_lease_conflict", nil, signAll(good,
			withAmount(payTxn("order-over-leased", leaseF), overspend), payTxn("order-lease-twin", leaseF))},
		// member 0 holds the lease; member 1 reuses it AND overspends.
		{"lease_conflict_then_overspend", nil, signAll(good,
			payTxn("order-lease-first", leaseF), withAmount(payTxn("order-lease-over", leaseF), overspend))},
		// member 0 reuses a lease block 1 holds; member 1 is not yet valid.
		{"ledger_lease_then_early", nil, signAll(good,
			payTxn("order-ledger-lease", lease), withValidity(payTxn("order-early", [32]byte{}), 5000, 6000))},
		// member 0 is fine; member 1 is not yet valid.
		{"early_member", nil, signAll(good,
			payTxn("order-fine", [32]byte{}), withValidity(payTxn("order-early", [32]byte{}), 5000, 6000))},
		// member 0 reuses a live ledger lease and has the wrong authorizer:
		// checkDup comes first.
		{"lease_conflict_before_authorizer", nil, one(wrongAuth(payTxn("order-lease-auth", lease)))},
		// member 0 has the wrong authorizer and overspends: authorizer first.
		{"authorizer_before_apply", nil, one(wrongAuth(overT))},
		// a replay of a committed transaction, alone.
		{"committed_txid", nil, one(committed)},
		// a transaction an earlier group of the pending block holds.
		{"pending_txid", [][]transactions.SignedTxn{one(pending)}, one(pending)},
		// a lease an earlier group of the pending block holds.
		{"pending_lease", [][]transactions.SignedTxn{one(pending)}, one(pay("order-pending-twin", leaseP))},
		// an expired transaction, alone (the pool also pre-checks LastValid).
		{"expired_alone", nil, one(good(withValidity(payTxn("order-expired", [32]byte{}), 1, 1)))},
		// member 0 reuses a live ledger lease; member 1 is expired.
		{"ledger_lease_then_expired", nil, signAll(good,
			payTxn("order-ledger-lease-2", lease), withValidity(payTxn("order-expired-2", [32]byte{}), 1, 1))},
		// the same transaction twice, nothing else wrong: go's TEST stage
		// cannot see a sibling (txid twin included), its apply stage can.
		{"in_group_txid_twin", nil, signAll(good, twinT, twinT)},
		// a non-payment member 0 whose fee exceeds the balance: the fee move
		// that opens its apply fails (the precheck models the fee only).
		{"non_payment_fee_overspend", nil, one(good(acfgFeeT))},
		// member 0 leaves the sender below the minimum balance (an apply-stage
		// failure the precheck does not model).
		{"min_balance_member0", nil, one(good(minBalT))},
		// ... and member 1 repeats it: member 0's apply failure ranks first.
		{"min_balance_then_dup", nil, signAll(good, minBalT, minBalT)},
		// member 0 is an application call that fails; member 1 would leave
		// the sender below the minimum balance: member 0's error ranks first.
		{"app_fail_then_min_balance", nil, signAll(good, badAppT, minBalAfterAppT)},
		// a zero-amount payment to an account below its minimum balance does
		// not modify it, so go accepts ...
		{"zero_amount_to_low_account", nil, one(good(toLow(payTxn("order-zero-low", [32]byte{}), 0)))},
		// ... while any positive amount modifies it and go rejects it.
		{"positive_amount_to_low_account", nil, one(good(toLow(payTxn("order-pos-low", [32]byte{}), 1)))},
		// control: a clean group.
		{"clean_group", nil, signAll(good, payTxn("order-clean-a", leaseQ), payTxn("order-clean-b", [32]byte{}))},
	}

	// Issue #2184: the gossip test stage. go's `txHandler.checkAlreadyCommitted`
	// calls `txPool.Test` (`TestTransactionGroup`) BEFORE any signature check,
	// so a group with several problems is reported for the first one in
	// Test's order: the group size, every member's well-formedness, then per
	// member `Alive` + `checkDup` + that member's group-ID consistency, then
	// the group's completeness. Only `test_error` is meaningful for these
	// rows: go's REST path (`verify.TxnGroup` first) and its apply stage order
	// the same checks differently.
	badSig := func(s transactions.SignedTxn) transactions.SignedTxn {
		s.Sig[0] ^= 0x01
		return s
	}
	// A validity window longer than MaxTxnLife is not well formed.
	tooLong := func(t transactions.Transaction) transactions.Transaction {
		return withValidity(t, 1, 100_000)
	}
	fromSender := func(t transactions.Transaction, from basics.Address) transactions.Transaction {
		t.Sender = from
		return t
	}
	withGroup := func(s transactions.SignedTxn, g crypto.Digest) transactions.SignedTxn {
		t := s.Txn
		t.Group = g
		return t.Sign(secrets)
	}
	var bogusGroup crypto.Digest
	for i := range bogusGroup {
		bogusGroup[i] = 0xAB
	}
	var seventeen []transactions.Transaction
	for i := 0; i < 17; i++ {
		seventeen = append(seventeen, payTxn(fmt.Sprintf("order-big-%d", i), [32]byte{}))
	}
	pairLease := signAll(good, payTxn("g-ledger-lease", lease), payTxn("g-pair-b", [32]byte{}))
	pairExpired := signAll(good,
		withValidity(payTxn("g-expired", [32]byte{}), 1, 1), payTxn("g-pair-c", [32]byte{}))
	pairClean := signAll(good, payTxn("g-clean-a", [32]byte{}), payTxn("g-clean-b", [32]byte{}))
	gossip := []orderSpec{
		// a replayed transaction with a corrupted signature: Test never
		// looks at the signature, so it is the duplicate that is reported.
		{"gossip_badsig_dup", nil, one(badSig(committed))},
		// a corrupted signature alone: Test passes (verification comes later).
		{"gossip_badsig_alone", nil, one(badSig(pay("g-bad-sig", [32]byte{})))},
		// member 0 reuses a live ledger lease; member 1 lost its group.
		{"gossip_dup_then_inconsistent_group", nil,
			[]transactions.SignedTxn{pairLease[0], good(payTxn("g-pair-b", [32]byte{}))}},
		// member 0 is expired; member 1 lost its group.
		{"gossip_expired_then_inconsistent_group", nil,
			[]transactions.SignedTxn{pairExpired[0], good(payTxn("g-pair-c", [32]byte{}))}},
		// no transaction fails Alive/checkDup; member 1 lost its group.
		{"gossip_inconsistent_group_only", nil,
			[]transactions.SignedTxn{pairClean[0], good(payTxn("g-clean-b", [32]byte{}))}},
		// member 1 both reuses a live ledger lease and lost its group: its
		// testTransaction runs before its group check.
		{"gossip_member1_dup_and_inconsistent", nil,
			[]transactions.SignedTxn{pairClean[0], good(payTxn("g-ledger-lease-2", lease))}},
		// two ungrouped transactions submitted together.
		{"gossip_zero_group_in_group", nil,
			[]transactions.SignedTxn{good(payTxn("g-zero-a", [32]byte{})), good(payTxn("g-zero-b", [32]byte{}))}},
		// only the first member of a two-member group.
		{"gossip_incomplete_group", nil, one(pairClean[0])},
		// only the first member of a group, and it reuses a live ledger lease.
		{"gossip_dup_then_incomplete_group", nil, one(pairLease[0])},
		// a group ID no member set hashes to.
		{"gossip_bogus_group_id", nil, []transactions.SignedTxn{
			withGroup(good(payTxn("g-bogus-a", [32]byte{})), bogusGroup),
			withGroup(good(payTxn("g-bogus-b", [32]byte{})), bogusGroup)}},
		// member 0 is not well formed.
		{"gossip_malformed_member", nil, one(good(tooLong(payTxn("g-long", [32]byte{}))))},
		// member 0 reuses a live ledger lease; member 1 is not well formed:
		// WellFormed runs for every member before any testTransaction.
		{"gossip_dup_then_malformed", nil, []transactions.SignedTxn{
			pairLease[0], good(tooLong(payTxn("g-long-2", [32]byte{})))}},
		// one more than MaxTxGroupSize.
		{"gossip_group_too_large", nil, signAll(good, seventeen...)},
		// WellFormed gets the evaluator's special addresses: a sender that is
		// the rewards pool is not well formed ...
		{"gossip_rewards_pool_sender", nil, one(good(fromSender(payTxn("g-pool-sender", [32]byte{}), pool)))},
		// ... while the fee sink may send.
		{"gossip_fee_sink_sender", nil, one(good(fromSender(payTxn("g-sink-sender", [32]byte{}), sink)))},
	}
	orderSpecs = append(orderSpecs, gossip...)
	gossipRows := map[string]bool{}
	for _, g := range gossip {
		gossipRows[g.name] = true
	}
	for _, os := range orderSpecs {
		pev, err := l.StartEvaluator(poolHdr, 0, 0, nil)
		must(err)
		enc := func(g []transactions.SignedTxn) []string {
			var out []string
			for i := range g {
				out = append(out, b64(protocol.Encode(&g[i])))
			}
			return out
		}
		sc := blockDupOrderScenario{Name: os.name, Group: enc(os.group), SkipApply: gossipRows[os.name]}
		for _, pre := range os.pre {
			var ad []transactions.SignedTxnWithAD
			for i := range pre {
				ad = append(ad, transactions.SignedTxnWithAD{SignedTxn: pre[i]})
			}
			must(pev.TransactionGroup(ad...))
			sc.Pre = append(sc.Pre, enc(pre))
		}
		sc.TestError = errText(pev.TestTransactionGroup(os.group))
		var ad []transactions.SignedTxnWithAD
		for i := range os.group {
			ad = append(ad, transactions.SignedTxnWithAD{SignedTxn: os.group[i]})
		}
		sc.AddError = errText(pev.TransactionGroup(ad...))
		f.PoolOrder = append(f.PoolOrder, sc)
	}

	// Issue #2193: the WellFormed table and the REST path's group/signature
	// errors. Each row is one group run through go's gossip test stage and
	// through `verify.TxnGroup`.
	wfSpecs := []orderSpec{}
	for _, r := range wellFormedRows(wfEnv{
		params: params, sender: sender, receiver: acctB, sink: sink, pool: pool,
		genesisHash: genesisHash,
		sign:        func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) },
	}) {
		wfSpecs = append(wfSpecs, orderSpec{name: r.name, group: one(r.tx)})
	}
	for _, r := range wellFormedGroupRows(wfEnv{
		params: params, sender: sender, receiver: acctB, sink: sink, pool: pool,
		genesisHash: genesisHash,
		sign:        func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) },
	}) {
		wfSpecs = append(wfSpecs, orderSpec{name: r.name, group: r.group})
	}
	for _, r := range heartbeatProofRows(wfEnv{
		params: params, sender: sender, receiver: acctB, sink: sink, pool: pool,
		genesisHash: genesisHash,
		sign:        func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) },
	}) {
		wfSpecs = append(wfSpecs, orderSpec{name: r.name, group: r.group})
	}
	for _, g := range gossip {
		switch g.name {
		case "gossip_dup_then_inconsistent_group", "gossip_inconsistent_group_only",
			"gossip_zero_group_in_group", "gossip_incomplete_group", "gossip_bogus_group_id":
			wfSpecs = append(wfSpecs, orderSpec{name: "group_" + g.name, group: g.group})
		}
	}
	noSig := pay("wf-no-sig", [32]byte{})
	noSig.Sig = crypto.Signature{}
	twoSigs := pay("wf-two-sigs", [32]byte{})
	twoSigs.Msig = transactions.MultisigSig{Version: 1, Threshold: 1, Subsigs: []transactions.MultisigSubsig{{Key: crypto.PublicKey(sender)}}}
	// A LogicSig-only (escrow) payment whose program rejects, and one whose
	// program errors: go's `verify.TxnGroup` evaluates the program.
	lsigRow := func(name, src string) orderSpec {
		ops, err := logic.AssembleString(src)
		must(err)
		t := payTxn("wf-"+name, [32]byte{})
		t.Sender = basics.Address(logic.HashProgram(ops.Program))
		return orderSpec{name: name, group: one(transactions.SignedTxn{
			Txn:  t,
			Lsig: transactions.LogicSig{Logic: ops.Program},
		})}
	}
	// Issue #2200: one row per AVM error kind (go `EvalError` text and the byte
	// offset `pc`), each a LogicSig-only escrow payment whose program errors at
	// run time. A label breaks the assembler's static stack typing where the
	// error is a run-time one.
	lsigErrorSources := []struct{ name, src string }{
		{"div_zero", "int 1\nint 0\n/"},
		{"mod_zero", "int 1\nint 0\n%"},
		{"add_overflow", "int 18446744073709551615\nint 1\n+"},
		{"sub_negative", "int 0\nint 1\n-"},
		{"mul_overflow", "int 18446744073709551615\nint 2\n*"},
		{"err_opcode", "err"},
		{"assert_failed", "int 0\nassert\nint 1"},
		{"stack_underflow", "b end\nend:\npop\nint 1"},
		{"wrong_type", "byte 0x01\nint 1\nb end\nend:\n+"},
		{"btoi_too_long", "byte 0x010203040506070809\nbtoi"},
		{"substring_range", "byte 0x0102\nsubstring 1 5\nlen"},
		{"retsub_empty", "b end\nend:\nretsub"},
		{"final_stack_too_long", "int 1\nint 1"},
		{"final_stack_bytes", "byte 0x01"},
		{"final_stack_empty", "int 1\npop"},
		{"exp_zero_zero", "int 0\nint 0\nexp\nint 1"},
		{"shl_too_big", "int 1\nint 64\nshl\nint 1"},
		{"bzero_too_large", "int 4096\nint 1\n+\nbzero\nlen"},
		{"getbyte_range", "byte 0x01\nint 5\ngetbyte"},
		{"budget_exceeded", "int 0\nloop:\nint 1\n+\ndup\nint 100000\n<\nbnz loop\nint 1"},
		// go's step gate: the stack height first, then the arguments from
		// argument 0 upward (not the top one), then the cost.
		{"lower_arg_wrong", "byte 0x01\nbyte 0x02\nb end\nend:\n+"},
		{"underflow_before_type", "byte 0x01\nb end\nend:\n+"},
		{"divw_zero", "int 1\nint 2\nint 0\ndivw"},
		{"divw_overflow", "int 5\nint 0\nint 3\ndivw"},
		{"divmodw_zero", "int 1\nint 1\nint 0\nint 0\ndivmodw"},
		{"bytes_div_zero", "byte 0x05\nbyte 0x00\nb/"},
		{"bytes_mod_zero", "byte 0x05\nbyte 0x00\nb%"},
		{"bytes_add_large_input", "int 65\nbzero\nbyte 0x01\nb+"},
		{"bytes_sub_negative", "byte 0x01\nbyte 0x02\nb-"},
		{"bytes_mul_large_input", "byte 0x02\nint 65\nbzero\nb*"},
		{"bytes_lt_large_input", "int 65\nbzero\nbyte 0x01\nb<"},
		// Ten ed25519verify calls leave the budget below the cost of an
		// eleventh, whose arguments are ALSO of the wrong type: the type error
		// comes first, the cost is never charged.
		{"type_before_cost", strings.Repeat("byte 0x01\nint 64\nbzero\nint 32\nbzero\ned25519verify\npop\n", 10) +
			"int 1\nint 1\nint 1\nb gate\ngate:\ned25519verify\n"},
	}
	for _, e := range lsigErrorSources {
		wfSpecs = append(wfSpecs, lsigRow("verify_logicsig_err_"+e.name, "#pragma version 8\n"+e.src))
	}
	// Issue #2225: a malformed LogicSig program never reaches evaluation; go's
	// static check (`logic.CheckSignature`) rejects it with `pc=%3d <err>`.
	// The programs are those of the `check/` opcode vectors.
	for _, m := range []struct{ name, hexProgram string }{
		{"txn_no_immediate", "08810131"},
		{"gtxn_one_immediate", "0881013300"},
		{"gtxn_no_immediate", "08810133"},
		{"global_no_immediate", "08810132"},
		{"load_no_immediate", "08810134"},
		{"store_no_immediate", "08810135"},
		{"substring_one_immediate", "088001015100"},
		{"extract_no_immediate", "0880010157"},
		{"bnz_no_offset", "08810140"},
		{"bnz_half_offset", "0881014000"},
		{"bz_no_offset", "08810141"},
		{"b_no_offset", "08810142"},
		{"pushint_no_value", "08810181"},
		{"pushint_truncated_varuint", "08810181ac"},
		{"pushbytes_no_length", "08810180"},
		{"pushbytes_short_data", "0881018002"},
		{"pushbytes_half_data", "088101800301"},
		{"intcblock_no_count", "08810120"},
		{"intcblock_short", "088101200201"},
		{"bytecblock_no_count", "08810126"},
		{"bytecblock_short", "088101260201"},
		{"invalid_opcode_ff", "088101ff"},
		{"opcode_newer_than_program", "088101d2"},
		{"app_only_opcode_in_logicsig", "08810160"},
		// Issue #2286: the branch / switch checks of the static pass.
		{"branch_outside_program", "0881014200ff"},
		{"back_branch_unaligned", "088101" + "42fffc"},
		{"forward_branch_unaligned", "08420001" + "81018101"},
		{"switch_beyond_program", "0881018d05"},
		{"switch_bare", "0881018d"},
		{"match_beyond_program", "0881018e0300"},
		{"varint_branch_outside_program", "0d4214"},
		{"negative_branch_offset_v3", "0342fffd"},
	} {
		prog, err := hex.DecodeString(m.hexProgram)
		must(err)
		t := payTxn("wf-malformed-"+m.name, [32]byte{})
		t.Sender = basics.Address(logic.HashProgram(prog))
		wfSpecs = append(wfSpecs, orderSpec{name: "verify_logicsig_malformed_" + m.name, group: one(transactions.SignedTxn{
			Txn:  t,
			Lsig: transactions.LogicSig{Logic: prog},
		})})
	}
	wfSpecs = append(wfSpecs,
		lsigRow("verify_logicsig_rejects", "#pragma version 8\nint 0"),
		lsigRow("verify_logicsig_errors", "#pragma version 8\nint 1\nint 0\n/"),
		orderSpec{name: "verify_bad_signature", group: one(badSig(pay("wf-bad-sig", [32]byte{})))},
		orderSpec{name: "verify_no_signature", group: one(noSig)},
		orderSpec{name: "verify_two_signature_types", group: one(twoSigs)},
	)
	for _, r := range sigFailureRows(secrets, payTxn) {
		wfSpecs = append(wfSpecs, orderSpec{name: r.name, group: one(r.tx)})
	}
	for _, ws := range wfSpecs {
		pev, err := l.StartEvaluator(poolHdr, 0, 0, nil)
		must(err)
		row := blockDupWFRow{Name: ws.name, TestError: errText(pev.TestTransactionGroup(ws.group))}
		for i := range ws.group {
			row.Group = append(row.Group, b64(protocol.Encode(&ws.group[i])))
		}
		_, verr := verify.TxnGroup(ws.group, &poolHdr, nil, l)
		// go wraps a not-well-formed (or unsigned) member as `transaction
		// <%+v of the SignedTxn> invalid : <reason>`, kept in full (issue
		// #2451): only a heartbeat's pointer address is masked.
		row.VerifyError = maskPointers(errText(verr))
		// go v5.1 prints `SignedTxn.Summary()` there (`<txid> <type> from
		// <sender> live <first>-<last> ...`), not the `%+v` dump.
		if at := strings.Index(row.VerifyError, " invalid : "); at > 0 &&
			strings.HasPrefix(row.VerifyError, "transaction ") &&
			strings.Contains(row.VerifyError[:at], " from ") {
			row.VerifyFramed = true
		}
		res, serr := simulation.MakeSimulator(l, false).Simulate(simulation.Request{
			TxnGroups: [][]transactions.SignedTxn{ws.group},
		})
		row.SimulateError = maskPointers(errText(serr))
		if serr == nil {
			row.SimulateFailure = maskPointers(res.TxnGroups[0].FailureMessage)
			// A framed verify error is not simulate's text (go v5.1 prints the
			// inner TxGroupError there); an equal text is kept once.
			if row.VerifyFramed && row.SimulateFailure == row.VerifyError {
				row.SimulateFailure = ""
				row.SimulateFailureIsVerifyError = true
			}
			for _, i := range res.TxnGroups[0].FailedAt {
				row.SimulateFailedAt = append(row.SimulateFailedAt, int(i))
			}
		}
		f.WellFormed = append(f.WellFormed, row)
	}

	// Issue #2197: the rows whose sender is the zero address are well formed
	// to the in-memory `WellFormed` above, but cannot cross the wire: go's own
	// decoder refuses them (`snd` is a required field).
	for _, r := range wellFormedRows(wfEnv{
		params: params, sender: sender, receiver: acctB, sink: sink, pool: pool,
		genesisHash: genesisHash,
		sign:        func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) },
	}) {
		if !strings.Contains(r.name, "zero_sender") {
			continue
		}
		enc := protocol.Encode(&r.tx)
		var back transactions.SignedTxn
		f.DecodeRequired = append(f.DecodeRequired, blockDupDecodeRow{
			Name:        r.name,
			Txn:         b64(enc),
			DecodeError: errText(protocol.Decode(enc, &back)),
		})
	}

	// Issue #2193: WellFormed per consensus version, on a heartbeat with valid
	// fields (the protocol gate), a heartbeat whose proof sets only a later
	// field, and a plain payment as control.
	{
		var versions []string
		for v := range config.Consensus {
			versions = append(versions, string(v))
		}
		sort.Strings(versions)
		protoRows := heartbeatProtoRows(wfEnv{
			params: params, sender: sender, receiver: acctB, sink: sink, pool: pool,
			genesisHash: genesisHash,
			sign:        func(t transactions.Transaction) transactions.SignedTxn { return t.Sign(secrets) },
		})
		specAddrs := transactions.SpecialAddresses{FeeSink: sink, RewardsPool: pool}
		for _, v := range versions {
			for _, r := range protoRows {
				f.WellFormedProto = append(f.WellFormedProto, blockDupWFProtoRow{
					Name:     r.name,
					Protocol: v,
					Txn:      b64(protocol.Encode(&r.tx)),
					Error:    errText(r.tx.Txn.WellFormed(specAddrs, config.Consensus[protocol.ConsensusVersion(v)])),
				})
			}
		}
	}

	path := filepath.Join("..", "..", "crates", "core", "algo-ledger", "tests", "fixtures", "block_checkdup", "oracle.json")
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	js, err := json.MarshalIndent(f, "", "  ")
	must(err)
	must(os.WriteFile(path, append(js, '\n'), 0o644))
	fmt.Println("wrote", path)
}
