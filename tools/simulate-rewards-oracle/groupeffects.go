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

// Group effects oracle: what a later member of a group reads of the earlier
// ones (created ids, logs) when go-algorand executes the group itself.
//
// Each scenario is one group run through the real `BlockEvaluator` on a
// ledger holding only the genesis accounts and one empty block; the row is the
// block go generates from it, whose payset carries the ApplyData of each
// member. A failing program would refuse the group, and every program that
// reads a value logs it, so the block pins the values. It goes to
// tests/fixtures/group_effects/oracle.json; the Rust side is
// crates/core/algo-ledger/tests/group_effects_oracle_test.rs.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/ledger"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
)

// oneAccountLedger is what a fixture says of a ledger made by
// newOneAccountLedger.
type oneAccountLedger struct {
	Protocol    string    `json:"protocol"`
	GenesisID   string    `json:"genesis_id"`
	GenesisHash string    `json:"genesis_hash"`
	FeeSink     string    `json:"fee_sink"`
	RewardsPool string    `json:"rewards_pool"`
	Accounts    []account `json:"genesis_accounts"`
	Block1      string    `json:"block1"`
}

// newOneAccountLedger opens an in-memory ledger where only sender has funds
// and adds an empty block 1 to it.
func newOneAccountLedger(genesisID string, sender basics.Address) (*ledger.Ledger, crypto.Digest, oneAccountLedger) {
	return newOneAccountLedgerAt(protocol.ConsensusCurrentVersion, genesisID, sender)
}

func newOneAccountLedgerAt(proto protocol.ConsensusVersion, genesisID string, sender basics.Address) (*ledger.Ledger, crypto.Digest, oneAccountLedger) {
	accts := map[basics.Address]basics.AccountData{
		sender: {Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000}},
		pool:   {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: config.Consensus[proto].MinBalance}},
		sink:   {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000}},
	}
	genesisHash := crypto.Hash([]byte(genesisID))
	gb := bookkeeping.MakeTimestampedGenesisBalances(accts, sink, pool, 0)
	genesis, err := bookkeeping.MakeGenesisBlock(proto, gb, genesisID, genesisHash)
	must(err)
	genesis.TxnCommitments, err = genesis.PaysetCommit()
	must(err)

	log := logging.NewLogger()
	log.SetLevel(logging.Warn)
	cfg := config.GetDefaultLocal()
	cfg.Archival = true
	initState := ledgercore.InitState{Block: genesis, Accounts: accts, GenesisHash: genesisHash}
	l, err := ledger.OpenLedger(log, genesisID+"-ledger", true, initState, cfg)
	must(err)

	blk := generateNext(l)
	must(l.AddBlock(blk, agreement.Certificate{}))

	f := oneAccountLedger{
		Protocol:    string(proto),
		GenesisID:   genesisID,
		GenesisHash: b64(genesisHash[:]),
		FeeSink:     b64(sink[:]),
		RewardsPool: b64(pool[:]),
		Block1:      b64(protocol.Encode(&blk)),
	}
	for _, a := range []basics.Address{sender, pool, sink} {
		f.Accounts = append(f.Accounts, account{Addr: b64(a[:]), Status: accts[a].Status.String(), MicroAlgos: accts[a].MicroAlgos.Raw})
	}
	return l, genesisHash, f
}

// generateNext is the next block as a proposer makes it, with one group.
func generateNext(l *ledger.Ledger, group ...transactions.SignedTxnWithAD) bookkeeping.Block {
	hdr, err := l.BlockHdr(l.Latest())
	must(err)
	next := bookkeeping.MakeBlock(hdr).BlockHeader
	next.TimeStamp = 1_700_000_000 + int64(next.Round)*5
	ev, err := l.StartEvaluator(next, 0, 0, nil)
	must(err)
	if len(group) > 0 {
		must(ev.TransactionGroup(group...))
	}
	ub, err := ev.GenerateBlock(nil)
	must(err)
	return ub.UnfinishedBlock()
}

// makeGroup gives txns their header fields and, if there are several, their
// group id.
func makeGroup(name string, sender basics.Address, genesisID string, genesisHash crypto.Digest, txns []transactions.Transaction) []transactions.SignedTxnWithAD {
	group := make([]transactions.SignedTxnWithAD, len(txns))
	var tg transactions.TxGroup
	for i, t := range txns {
		t.Header = transactions.Header{
			Sender:      sender,
			Fee:         basics.MicroAlgos{Raw: 10_000},
			FirstValid:  1,
			LastValid:   1000,
			Note:        fmt.Appendf(nil, "%s %d", name, i),
			GenesisID:   genesisID,
			GenesisHash: genesisHash,
		}
		group[i].Txn = t
		tg.TxGroupHashes = append(tg.TxGroupHashes, crypto.HashObj(t))
	}
	if len(txns) > 1 {
		for i := range group {
			group[i].Txn.Group = crypto.HashObj(tg)
		}
	}
	return group
}

func assembleV10(body string) []byte {
	ops, err := logic.AssembleString("#pragma version 10\n" + body)
	if err != nil {
		panic(fmt.Sprintf("does not assemble: %v\n%s", err, body))
	}
	return ops.Program
}

// createApp is the creation of an application with the given approval program.
func createApp(body string) transactions.Transaction {
	return transactions.Transaction{
		Type: protocol.ApplicationCallTx,
		ApplicationCallTxnFields: transactions.ApplicationCallTxnFields{
			ApprovalProgram:   assembleV10(body),
			ClearStateProgram: assembleV10("int 1"),
		},
	}
}

const groupEffectsGenesisID = "group-effects-oracle-v1"

type groupEffectsScenario struct {
	Name  string `json:"name"`
	Block string `json:"block"`
}

type groupEffectsFixture struct {
	Comment string `json:"_comment"`
	oneAccountLedger
	Scenarios []groupEffectsScenario `json:"scenarios"`
}

func groupEffectsOracle() {
	l, genesisHash, desc := newOneAccountLedger(groupEffectsGenesisID, acctA)
	defer l.Close()
	f := groupEffectsFixture{
		Comment:          "Generated by tools/simulate-rewards-oracle (groupeffects.go, issue #2834); do not edit by hand.",
		oneAccountLedger: desc,
	}

	logs := createApp(`byte "one"; log; byte "two"; log; int 1`)
	quiet := createApp(`int 1`)
	asset := transactions.Transaction{
		Type: protocol.AssetConfigTx,
		AssetConfigTxnFields: transactions.AssetConfigTxnFields{
			AssetParams: basics.AssetParams{Total: 77, UnitName: "u"},
		},
	}
	pay := transactions.Transaction{
		Type:             protocol.PaymentTx,
		PaymentTxnFields: transactions.PaymentTxnFields{Receiver: acctA},
	}
	inner := createApp(`itxn_begin
int appl; itxn_field TypeEnum
byte 0x0a8101; itxn_field ApprovalProgram
byte 0x0a8101; itxn_field ClearStateProgram
int 0; itxn_field Fee
itxn_submit
byte "after"; log
int 1`)
	// The caller creates an inner application, so its account needs the
	// minimum balance of one: the group funds it (it is the group's second
	// creatable, 1002, after the payment).
	innerAddr := basics.AppIndex(1002).Address()
	fund := transactions.Transaction{
		Type:             protocol.PaymentTx,
		PaymentTxnFields: transactions.PaymentTxnFields{Receiver: innerAddr, Amount: basics.MicroAlgos{Raw: 1_000_000}},
	}

	for _, sc := range []struct {
		name string
		txns []transactions.Transaction
	}{
		{"gaid_app", []transactions.Transaction{logs, createApp(`gaid 0; itob; log; int 0; gaids; itob; log; int 1`)}},
		{"gaid_asset", []transactions.Transaction{asset, createApp(`gaid 0; itob; log; int 1`)}},
		{"created_application_id", []transactions.Transaction{logs, createApp(`gtxn 0 CreatedApplicationID; itob; log; gtxn 0 CreatedAssetID; itob; log; int 1`)}},
		{"created_asset_id", []transactions.Transaction{asset, createApp(`gtxn 0 CreatedAssetID; itob; log; gtxn 0 CreatedApplicationID; itob; log; int 1`)}},
		{"logs", []transactions.Transaction{logs, createApp(`gtxn 0 LastLog; log; gtxn 0 NumLogs; itob; log; gtxna 0 Logs 0; log; int 1; gtxnas 0 Logs; log; int 0; gtxnsa Logs 1; log; int 1`)}},
		{"no_logs", []transactions.Transaction{quiet, createApp(`gtxn 0 LastLog; log; gtxn 0 NumLogs; itob; log; int 1`)}},
		{"payment_has_no_effects", []transactions.Transaction{pay, createApp(`gtxn 0 LastLog; log; gtxn 0 NumLogs; itob; log; gtxn 0 CreatedApplicationID; itob; log; int 1`)}},
		{"created_asset_is_available", []transactions.Transaction{asset, createApp(`gaid 0; asset_params_get AssetTotal; assert; itob; log; int 1`)}},
		{"created_app_is_available", []transactions.Transaction{logs, createApp(`gaid 0; app_params_get AppAddress; assert; log; int 1`)}},
		{"chain_of_three", []transactions.Transaction{
			logs,
			createApp(`gtxn 0 LastLog; byte "!"; concat; log; int 1`),
			createApp(`gtxn 0 LastLog; gtxn 1 LastLog; concat; log; gaid 0; itob; log; gaid 1; itob; log; int 1`),
		}},
		{"after_an_inner_create", []transactions.Transaction{
			fund, inner,
			createApp(`gaid 1; itob; log; gtxn 1 LastLog; log; gtxn 1 NumLogs; itob; log; int 1`),
		}},
	} {
		blk := generateNext(l, makeGroup(sc.name, acctA, groupEffectsGenesisID, genesisHash, sc.txns)...)
		f.Scenarios = append(f.Scenarios, groupEffectsScenario{Name: sc.name, Block: b64(protocol.Encode(&blk))})
	}

	raw, err := json.MarshalIndent(f, "", "  ")
	must(err)
	path := filepath.Join("..", "..", "crates", "core", "algo-ledger", "tests", "fixtures", "group_effects", "oracle.json")
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, append(raw, '\n'), 0o644))
	fmt.Println("wrote", path)
}
