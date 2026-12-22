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

// Command light-header-oracle is the parity oracle of the light block headers
// (algod-rust issue #2875): what go-algorand v5.1.2-stable's
// BlockHeader.ToLightBlockHeader encodes to, and the SHA-256 vector commitment
// over a run of such headers, which is the BlockHeadersCommitment of a state
// proof message (stateproof/stateproofMessageGenerator.go).
//
// The output is committed as
// crates/core/algo-ledger/tests/fixtures/light_headers_go.jsonl and compared by
// crates/core/algo-ledger/tests/light_header_go_parity.rs.
//
// Run inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/light-header-oracle
//	cp tools/light-header-oracle/main.go ../go-algorand/cmd/light-header-oracle/
//	(cd ../go-algorand && go run ./cmd/light-header-oracle) > light_headers_go.jsonl
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/protocol"
)

type lightHeaders []bookkeeping.LightBlockHeader

func (l lightHeaders) Length() uint64 { return uint64(len(l)) }

func (l lightHeaders) Marshal(pos uint64) (crypto.Hashable, error) {
	if pos >= l.Length() {
		return nil, fmt.Errorf("position %d out of %d", pos, l.Length())
	}
	return &l[pos], nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func fill(b byte) (d [32]byte) {
	for i := range d {
		d[i] = b
	}
	return d
}

func header(proto protocol.ConsensusVersion, round uint64, gh, seed, tc byte) bookkeeping.BlockHeader {
	var h bookkeeping.BlockHeader
	h.Round = basics.Round(round)
	h.GenesisHash = fill(gh)
	h.Seed = committee.Seed(fill(seed))
	h.CurrentProtocol = proto
	h.TxnCommitments.Sha256Commitment = fill(tc)
	return h
}

func main() {
	enc := json.NewEncoder(os.Stdout)
	protos := []protocol.ConsensusVersion{
		protocol.ConsensusV34, protocol.ConsensusV38, protocol.ConsensusV39,
		protocol.ConsensusV41, protocol.ConsensusCurrentVersion,
	}

	// The SHA-256 commitment of a block without transactions.
	var empty bookkeeping.Block
	empty.CurrentProtocol = protocol.ConsensusCurrentVersion
	commitment, err := empty.PaysetCommit()
	must(err)
	must(enc.Encode(map[string]any{
		"kind": "empty_block", "txn256": hex.EncodeToString(commitment.Sha256Commitment[:]),
	}))

	for _, proto := range protos {
		for _, round := range []uint64{0, 1, 127, 128, 255, 256, 65535, 65536, 1<<32 - 1, 1 << 32} {
			for _, f := range [][3]byte{{1, 2, 3}, {1, 2, 0}, {1, 0, 0}, {0, 0, 0}} {
				h := header(proto, round, f[0], f[1], f[2])
				light := h.ToLightBlockHeader()
				id, data := light.ToBeHashed()
				must(enc.Encode(map[string]any{
					"kind": "header", "proto": proto, "round": round,
					"gh": f[0], "seed": f[1], "tc": f[2],
					"prefix": string(id), "encoded": hex.EncodeToString(data),
				}))
			}
		}
		// A run of blocks where every third one has no transactions.
		for _, n := range []uint64{1, 5, 256} {
			var l lightHeaders
			for r := uint64(1); r <= n; r++ {
				tc := byte(0)
				if r%3 != 0 {
					tc = byte(r%255 + 1)
				}
				h := header(proto, r, 7, byte(r%251), tc)
				l = append(l, h.ToLightBlockHeader())
			}
			tree, err := merklearray.BuildVectorCommitmentTree(l, crypto.HashFactory{HashType: crypto.Sha256})
			must(err)
			for _, index := range []uint64{0, n / 2, n - 1} {
				proof, err := tree.ProveSingleLeaf(index)
				must(err)
				must(enc.Encode(map[string]any{
					"kind": "commitment", "proto": proto, "count": n, "index": index,
					"root":       hex.EncodeToString(tree.Root()),
					"proof":      hex.EncodeToString(proof.GetConcatenatedProof()),
					"tree_depth": proof.TreeDepth,
				}))
			}
		}
	}
}
