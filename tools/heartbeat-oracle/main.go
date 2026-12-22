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
// heartbeat-oracle applies some thousand heartbeats with go's `apply.Heartbeat`
// and prints what each gives: go's failure text, or the round the account was
// last seen. The first line of a protocol holds the headers its rows look up.
//
// Copy to ../go-algorand/cmd/heartbeat-oracle/, `make libsodium`, then
//
//	go run ./cmd/heartbeat-oracle | gzip -9n > \
//	  <algod-rust>/crates/core/algo-ledger/tests/fixtures/heartbeat_go.jsonl.gz
package main

import (
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/apply"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/protocol"
)

type headersLine struct {
	Proto   string            `json:"proto"`
	Headers map[uint64]string `json:"headers"`
}

type row struct {
	Round uint64 `json:"round"`
	Txn   string `json:"txn"`
	// The account the heartbeat is for.
	Status        int    `json:"status"`
	Eligible      bool   `json:"eligible"`
	VoteID        string `json:"vote_id"`
	KeyDilution   uint64 `json:"key_dilution"`
	LastProposed  uint64 `json:"last_proposed"`
	LastHeartbeat uint64 `json:"last_heartbeat"`

	Failure string `json:"failure,omitempty"`
	After   uint64 `json:"after,omitempty"`
}

// stub is the ledger of one account and some headers.
type stub struct {
	apply.Balances
	round   basics.Round
	proto   config.ConsensusParams
	account ledgercore.AccountData
	headers map[basics.Round]bookkeeping.BlockHeader
}

func (s *stub) Get(basics.Address, bool) (ledgercore.AccountData, error) { return s.account, nil }
func (s *stub) ConsensusParams() config.ConsensusParams                  { return s.proto }
func (s *stub) Put(_ basics.Address, ad ledgercore.AccountData) error {
	s.account = ad
	return nil
}
func (s *stub) BlockHdr(r basics.Round) (bookkeeping.BlockHeader, error) {
	hdr, ok := s.headers[r]
	if !ok {
		return hdr, ledgercore.ErrNoEntry{Round: r, Latest: s.round - 1, Committed: s.round - 1}
	}
	return hdr, nil
}

func pick[T any](rng *rand.Rand, of ...T) T { return of[rng.Intn(len(of))] }

func main() {
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	print := func(line any) {
		if err := out.Encode(line); err != nil {
			panic(err)
		}
	}
	for _, proto := range []protocol.ConsensusVersion{
		protocol.ConsensusV40, protocol.ConsensusV41, protocol.ConsensusCurrentVersion, protocol.ConsensusFuture,
	} {
		rng := rand.New(rand.NewSource(1))
		s := &stub{proto: config.Consensus[proto], headers: map[basics.Round]bookkeeping.BlockHeader{}}
		line := headersLine{Proto: string(proto), Headers: map[uint64]string{}}
		for _, r := range []basics.Round{900, 1000, 1050, 1100, 1101, 1200, 1300, 2000} {
			hdr := bookkeeping.BlockHeader{Round: r}
			hdr.CurrentProtocol = proto
			if r == 2000 {
				hdr.CurrentProtocol = protocol.ConsensusV39 // had no challenges
			}
			hdr.Seed = committee.Seed{0b1010_1000 | byte(r&7), byte(r), byte(r >> 8)}
			s.headers[r] = hdr
			line.Headers[uint64(r)] = hex.EncodeToString(protocol.Encode(&hdr))
		}
		print(line)
		for range 1500 {
			voter := basics.Address{pick(rng, byte(0b1010_1111), 0b1010_1000, 0b1110_1000, 1), 7}
			id := crypto.OneTimeSignatureVerifier{9, 9}
			s.account = ledgercore.AccountData{}
			if rng.Intn(20) > 0 {
				s.account.Status = pick(rng, basics.Online, basics.Online, basics.Online, basics.Online, basics.Offline, basics.NotParticipating)
				s.account.IncentiveEligible = rng.Intn(6) > 0
				s.account.VoteID, s.account.VoteKeyDilution = id, 100
				s.account.MicroAlgos.Raw = 5_000_000
				s.account.LastProposed = pick(rng, basics.Round(0), 0, 999, 1000, 1001)
				s.account.LastHeartbeat = pick(rng, basics.Round(0), 0, 999, 1000, 1001)
			}
			round := pick(rng, basics.Round(950), 1100, 1101, 1101, 1150, 1150, 1200, 1200, 1201, 2150)
			tx := transactions.Transaction{Type: protocol.HeartbeatTx}
			tx.Sender = basics.Address{3}
			tx.Fee.Raw = pick(rng, uint64(0), 0, 1, 999, 1000, 1001)
			tx.FirstValid = pick(rng, basics.Round(900), 1000, 1050, 1050, 1050, 1070)
			tx.LastValid = tx.FirstValid + 1000
			if rng.Intn(4) == 0 {
				tx.Group[0] = 1
			}
			hb := &transactions.HeartbeatTxnFields{HbAddress: voter, HbVoteID: id, HbKeyDilution: 100, HbSeed: s.headers[tx.FirstValid].Seed}
			hb.HbChallengeDiscount = s.proto.TxnSizePricingEnabled() && rng.Intn(3) > 0
			switch rng.Intn(9) {
			case 0:
				hb.HbSeed[31]++
			case 1:
				hb.HbVoteID[1]++
			case 2:
				hb.HbKeyDilution++
			}
			tx.HeartbeatTxnFields = hb
			stxn := transactions.SignedTxn{Txn: tx}
			r := row{Round: uint64(round), Txn: hex.EncodeToString(protocol.Encode(&stxn)), Status: int(s.account.Status), Eligible: s.account.IncentiveEligible,
				VoteID: hex.EncodeToString(s.account.VoteID[:]), KeyDilution: s.account.VoteKeyDilution,
				LastProposed: uint64(s.account.LastProposed), LastHeartbeat: uint64(s.account.LastHeartbeat)}
			s.round = round
			if err := apply.Heartbeat(*hb, tx.Header, s, s, round); err != nil {
				r.Failure = err.Error()
			} else {
				r.After = uint64(s.account.LastHeartbeat)
			}
			print(r)
		}
	}
}
