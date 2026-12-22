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
	"encoding/hex"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/txntest"
	"github.com/algorand/go-algorand/protocol"
)

// circulationLine is the online stake of a round that can vote in another.
type circulationLine struct {
	Round  basics.Round `json:"round"`
	Vote   basics.Round `json:"vote"`
	Algos  uint64       `json:"algos,omitempty"`
	Failed bool         `json:"failed,omitempty"`
}

// circulation prints blocks that go from v37 to v38, which excludes expired
// stake, and then the circulation of each of their rounds for later ones.
func circulation() {
	accts := map[basics.Address]basics.AccountData{
		pool: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000_000}},
		sink: {Status: basics.NotParticipating, MicroAlgos: basics.MicroAlgos{Raw: 1_000_000_000}},
		a:    {Status: basics.Offline, MicroAlgos: basics.MicroAlgos{Raw: 100_000_000_000}},
	}
	voter := func(i int) basics.Address { return addr(byte(0x40 + i)) }
	for i := range 8 {
		accts[voter(i)] = basics.AccountData{Status: basics.Online, MicroAlgos: basics.MicroAlgos{Raw: 5_000_000 << i},
			VoteID: crypto.OneTimeSignatureVerifier{1}, SelectionID: crypto.VRFVerifier{2},
			VoteLastValid: basics.Round(4 * i), VoteKeyDilution: 100}
	}
	w := openWorld(protocol.ConsensusV37, "circulation", accts)
	defer w.l.Close()
	const last, switched = 24, 10
	for r := 1; r <= last; r++ {
		hdr, err := w.l.BlockHdr(w.l.Latest())
		must(err)
		var txns []txntest.Txn
		if r%2 == 0 {
			txns = append(txns, txntest.Txn{Type: "pay", Receiver: voter(r / 2 % 8), Amount: 1_000_000 * uint64(r)})
		}
		if r%5 == 0 {
			txns = append(txns, txntest.Txn{Type: "keyreg", Sender: voter(r / 5), VotePK: crypto.OneTimeSignatureVerifier{1},
				SelectionPK: crypto.VRFVerifier{2}, VoteLast: basics.Round(r + 6), VoteKeyDilution: 100})
			txns[len(txns)-1].StateProofPK[0] = 3
		}
		if r == 7 {
			txns = append(txns, txntest.Txn{Type: "keyreg", Sender: voter(6)})
		}
		blk := w.generate(hdr, txns)
		if r >= switched {
			blk.CurrentProtocol = protocol.ConsensusV38
		}
		must(w.l.AddBlock(blk, agreement.Certificate{}))
		w.line.Blocks = append(w.line.Blocks, hex.EncodeToString(protocol.Encode(&blk)))
	}
	print(w.line)
	for rnd := range basics.Round(last + 1) {
		for vote := rnd; vote <= last+10; vote++ {
			algos, err := w.l.OnlineCirculation(rnd, vote)
			print(circulationLine{rnd, vote, algos.Raw, err != nil})
		}
	}
}
