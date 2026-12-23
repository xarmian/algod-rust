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

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"slices"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/protocol"
)

// stateLine is a block and the accounts that differ from the block before it.
type stateLine struct {
	Block    string            `json:"block"`
	Accounts map[string]string `json:"state"`
}

// mover pays what its first argument says to account 1, and with a second
// argument closes to it.
const mover = `
txn ApplicationID; bz ok
itxn_begin
int pay; itxn_field TypeEnum
txna Accounts 1; itxn_field Receiver
txna ApplicationArgs 0; btoi; itxn_field Amount
txn NumAppArgs; int 2; <; bnz submit
txna Accounts 1; itxn_field CloseRemainderTo
submit: itxn_submit
ok: int 1
`

const (
	eligible  = 0x40 // eligible+i: online, incentive eligible
	regular   = 0x80 // online, not incentive eligible
	suspended = 0x90 // offline, incentive eligible
	rich      = 0xa0
	start     = 1_500_000
)

type movesWorld struct {
	*world
	watched []basics.Address
	before  map[basics.Address]string
	app     basics.AppIndex
}

func (m *movesWorld) balance(at basics.Address) uint64 {
	ad, _, err := m.l.LookupWithoutRewards(m.l.Latest(), at)
	must(err)
	return ad.MicroAlgos.Raw
}

// add makes the next block of those groups go accepts.
func (m *movesWorld) add(proposer basics.Address, groups ...[]txntest.Txn) {
	hdr, err := m.l.BlockHdr(m.l.Latest())
	must(err)
	next := bookkeeping.MakeBlock(hdr).BlockHeader
	next.TimeStamp = 1_700_000_000 + int64(next.Round)*5
	ev, err := m.l.StartEvaluator(next, 0, 0, nil)
	must(err)
	n := 0
	for _, txns := range groups {
		var group []transactions.SignedTxnWithAD
		var hashes transactions.TxGroup
		for i := range txns {
			stxn := m.header(&txns[i], n)
			n++
			group = append(group, stxn.WithAD())
			hashes.TxGroupHashes = append(hashes.TxGroupHashes, crypto.Digest(stxn.Txn.ID()))
		}
		if len(group) > 1 {
			for i := range group {
				group[i].Txn.Group = crypto.HashObj(hashes)
			}
		}
		_ = ev.TransactionGroup(group...) // what go refuses is not in the block
	}
	ub, err := ev.GenerateBlock([]basics.Address{proposer})
	must(err)
	blk := ub.FinishBlock(committee.Seed(proposer), proposer, true)
	if withDeltas {
		m.printDeltas("", blk, true)
	}
	must(m.l.AddBlock(blk, agreement.Certificate{}))
	line := stateLine{Block: hex.EncodeToString(protocol.Encode(&blk)), Accounts: map[string]string{}}
	for _, at := range m.watched {
		ad, _, err := m.l.LookupWithoutRewards(m.l.Latest(), at)
		must(err)
		if now := fmt.Sprintf("%+v", ad); now != m.before[at] {
			m.before[at], line.Accounts[hex.EncodeToString(at[:])] = now, now
		}
	}
	if !withDeltas {
		print(line)
	}
	m.next = blk.TxnCounter + 1
}

// moves prints blocks of payments, and the accounts go has after each. The pool
// decides on how large rewards are.
func moves(proto protocol.ConsensusVersion, poolAlgos uint64) {
	m := &movesWorld{before: map[basics.Address]string{}}
	accts := map[basics.Address]basics.AccountData{
		pool: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: poolAlgos}},
		sink: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000}},
	}
	fund := func(at basics.Address, status basics.Status, incentives bool, algos uint64) {
		ad := basics.AccountData{Status: status, MicroAlgos: basics.MicroAlgos{Raw: algos}, IncentiveEligible: incentives}
		if status == basics.Online || incentives {
			ad.VoteID, ad.SelectionID = crypto.OneTimeSignatureVerifier(at), crypto.VRFVerifier(at)
			ad.VoteLastValid, ad.VoteKeyDilution = 10_000, 100
		}
		accts[at] = ad
	}
	e := func(i byte) basics.Address { return addr(eligible + i) }
	for i := range byte(14) {
		fund(e(i), basics.Online, true, start)
	}
	fund(e(10), basics.Online, true, 20_000_000)
	fund(addr(regular), basics.Online, false, start)
	fund(addr(suspended), basics.Offline, true, start)
	bank, x, y := addr(rich), addr(rich+1), addr(rich+2)
	fund(bank, basics.Offline, false, 100_000_000_000)
	fund(x, basics.Offline, false, 2_400_000)
	fund(y, basics.Offline, false, 2_400_000)
	m.world = openWorld(proto, fmt.Sprintf("moves %d", poolAlgos), accts)
	defer m.l.Close()
	print(m.line)
	for at := range accts {
		m.watched = append(m.watched, at)
	}
	slices.SortFunc(m.watched, func(x, y basics.Address) int { return bytes.Compare(x[:], y[:]) })
	m.watched = append(m.watched, stranger, none)
	for _, at := range m.watched {
		ad, _, err := m.l.LookupWithoutRewards(0, at)
		must(err)
		m.before[at] = fmt.Sprintf("%+v", ad)
	}

	one := func(tx txntest.Txn) []txntest.Txn { return []txntest.Txn{tx} }
	pay := func(from, to basics.Address, amount uint64, closeTo basics.Address) txntest.Txn {
		return txntest.Txn{Type: "pay", Sender: from, Receiver: to, Amount: amount, CloseRemainderTo: closeTo, Fee: m.params.MinTxnFee}
	}
	inner := func(to basics.Address, amount uint64, closes bool) txntest.Txn {
		tx := txntest.Txn{Type: "appl", Sender: bank, ApplicationID: m.app, Accounts: []basics.Address{to}, ApplicationArgs: [][]byte{binary.BigEndian.AppendUint64(nil, amount)}}
		if closes {
			tx.ApplicationArgs = append(tx.ApplicationArgs, []byte{1})
		}
		return tx
	}
	calls := m.params.LogicSigVersion >= 5
	m.app = basics.AppIndex(m.next)
	var create [][]txntest.Txn
	if calls {
		create = append(create, one(txntest.Txn{Type: "appl", Sender: bank, ApprovalProgram: mover, ClearStateProgram: "int 1"}))
		m.watched = append(m.watched, m.app.Address())
	}
	m.add(bank, create...)

	// The balances double, or nearly.
	first := [][]txntest.Txn{
		one(pay(bank, e(0), start, none)),
		one(pay(bank, e(1), start-1, none)),
		one(pay(bank, e(2), start*6/10, none)), one(pay(bank, e(2), start*6/10, none)),
		one(pay(x, e(3), start*6/10, e(3))),
		one(pay(e(4), e(4), start*6/10, none)),
		one(pay(e(5), e(5), start-m.params.MinTxnFee, none)),
		one(pay(bank, addr(regular), 5*start, none)),
		one(pay(bank, addr(suspended), 5*start, none)),
		one(pay(e(6), e(7), 0, e(7))),
		one(pay(e(11), stranger, 1_000_000, none)),
	}
	if calls {
		first = append(first, one(pay(bank, m.app.Address(), 50_000_000, none)), one(inner(e(12), start, false)), one(inner(e(13), start-1, false)))
	}
	m.add(e(8), first...)
	m.add(e(9))
	m.add(e(10))
	if calls {
		m.add(bank, one(inner(e(10), 0, true)), one(pay(y, e(1), 0, none)))
	}

	// Any.
	rng := rand.New(rand.NewSource(int64(poolAlgos) + int64(len(proto))))
	someone := func() basics.Address { return m.watched[rng.Intn(len(m.watched))] }
	for range 30 {
		var groups [][]txntest.Txn
		for range rng.Intn(9) {
			to := someone()
			held := m.balance(to)
			amount := pick(rng, 0, 1, held, held, held-min(held, 1), held*6/10, held/2)
			tx := pay(pick(rng, bank, bank, bank, someone()), to, amount, none)
			tx.Fee = pick(rng, m.params.MinTxnFee, m.params.MinTxnFee, 2_000_000, held)
			switch rng.Intn(8) {
			case 0:
				tx.CloseRemainderTo = someone()
			case 1:
				if calls {
					tx = inner(to, amount, rng.Intn(3) == 0)
				}
			case 2:
				tx = txntest.Txn{Type: "keyreg", Sender: someone(), Fee: tx.Fee}
				if rng.Intn(3) > 0 {
					tx.VotePK, tx.SelectionPK = crypto.OneTimeSignatureVerifier{1}, crypto.VRFVerifier{2}
					tx.VoteLast, tx.VoteKeyDilution = 1000, 100
					if m.params.EnableStateProofKeyregCheck {
						tx.StateProofPK[0] = 3
					}
				}
			case 3: // paid for by another
				tx.Fee = 0
				groups = append(groups, []txntest.Txn{tx, {Type: "pay", Sender: bank, Receiver: bank, Fee: 2 * m.params.MinTxnFee}})
				continue
			}
			groups = append(groups, one(tx))
		}
		m.add(someone(), groups...)
	}
}
