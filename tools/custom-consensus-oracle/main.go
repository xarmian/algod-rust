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

// Command custom-consensus-oracle prints what go-algorand v5.1.2-stable makes
// of a `consensus.json` (algod-rust issue #2599, the aramidmain file): it loads
// the file as algod does, then prints as JSON
//
//   - Protocols: the loaded ConsensusParams of every version whose name starts
//     with the given prefix;
//   - Bounds: the msgp allocbounds after the load;
//   - Note: Transaction.WellFormed's verdict on a payment with a note of n
//     bytes under each of those versions ("" = accepted);
//   - Block: the decode verdict on the `block` of a msgpack
//     `GET /v2/blocks/{r}` body ("" = decoded), the length of its first
//     transaction's note and its header hash.
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/custom-consensus-oracle
//	cp tools/custom-consensus-oracle/main.go ../go-algorand/cmd/custom-consensus-oracle/
//	A=$PWD; (cd ../go-algorand && go run ./cmd/custom-consensus-oracle \
//	  $A/bin/algod-rust/consensus/aramidmain-consensus.json aramidmain- \
//	  $A/crates/core/algo-codec/tests/fixtures/aramidmain/block_23132701.msgpack) \
//	  > crates/core/algo-types/tests/fixtures/aramidmain/go_v5.1.2.json
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/config/bounds"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/msgp/msgp"
)

type blockVerdict struct {
	Err     string
	NoteLen int
	Hash    string
}

type output struct {
	Protocols map[string]config.ConsensusParams
	Bounds    map[string]int
	Note      map[string]map[int]string
	Block     blockVerdict
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func main() {
	if len(os.Args) != 4 {
		check(fmt.Errorf("usage: custom-consensus-oracle <consensus.json> <version prefix> <block response>"))
	}
	dir, err := os.MkdirTemp("", "custom-consensus")
	check(err)
	defer os.RemoveAll(dir)
	file, err := os.ReadFile(os.Args[1])
	check(err)
	check(os.WriteFile(filepath.Join(dir, config.ConfigurableConsensusProtocolsFilename), file, 0600))
	check(config.LoadConfigurableConsensusProtocols(dir))

	out := output{
		Protocols: map[string]config.ConsensusParams{},
		Note:      map[string]map[int]string{},
		Bounds: map[string]int{
			"MaxVoteThreshold":                 bounds.MaxVoteThreshold,
			"MaxStateDeltaKeys":                bounds.MaxStateDeltaKeys,
			"MaxEvalDeltaAccounts":             bounds.MaxEvalDeltaAccounts,
			"MaxAppProgramLen":                 bounds.MaxAppProgramLen,
			"MaxLogicSigMaxSize":               bounds.MaxLogicSigMaxSize,
			"MaxTxnNoteBytes":                  bounds.MaxTxnNoteBytes,
			"MaxBytesKeyValueLen":              bounds.MaxBytesKeyValueLen,
			"MaxExtraAppProgramLen":            bounds.MaxExtraAppProgramLen,
			"MaxAvailableAppProgramLen":        bounds.MaxAvailableAppProgramLen,
			"MaxLogCalls":                      bounds.MaxLogCalls,
			"MaxInnerTransactionsPerDelta":     bounds.MaxInnerTransactionsPerDelta,
			"MaxProposedExpiredOnlineAccounts": bounds.MaxProposedExpiredOnlineAccounts,
			"MaxMarkAbsent":                    bounds.MaxMarkAbsent,
			"MaxAssetNameBytes":                bounds.MaxAssetNameBytes,
			"MaxAssetUnitNameBytes":            bounds.MaxAssetUnitNameBytes,
			"MaxAssetURLBytes":                 bounds.MaxAssetURLBytes,
			"MaxAppBytesValueLen":              bounds.MaxAppBytesValueLen,
			"MaxAppAccess":                     bounds.MaxAppAccess,
		},
	}
	for v, p := range config.Consensus {
		if !strings.HasPrefix(string(v), os.Args[2]) {
			continue
		}
		out.Protocols[string(v)] = p
		notes := map[int]string{}
		for _, n := range []int{0, 1, 1024, 8535, 131072, 131073} {
			tx := transactions.Transaction{
				Type: protocol.PaymentTx,
				Header: transactions.Header{
					Sender:      basics.Address{1},
					Fee:         basics.MicroAlgos{Raw: 1 << 40},
					FirstValid:  1,
					LastValid:   100,
					Note:        make([]byte, n),
					GenesisHash: [32]byte{1},
				},
			}
			notes[n] = text(tx.WellFormed(transactions.SpecialAddresses{}, p))
		}
		out.Note[string(v)] = notes
	}

	body, err := os.ReadFile(os.Args[3])
	check(err)
	var block bookkeeping.Block
	err = protocol.Decode(blockBytes(body), &block)
	out.Block.Err = text(err)
	if err == nil {
		out.Block.NoteLen = len(block.Payset[0].Txn.Note)
		out.Block.Hash = block.Hash().String()
	}
	enc, err := json.MarshalIndent(out, "", " ")
	check(err)
	fmt.Println(string(enc))
}

// blockBytes cuts the `block` value out of a `{"block": ..., "cert": ...}`
// body: the first key of the map.
func blockBytes(body []byte) []byte {
	prefix := []byte("\x82\xa5block")
	if !strings.HasPrefix(string(body), string(prefix)) {
		check(fmt.Errorf("the body does not start with a block"))
	}
	rest, err := msgp.Skip(body[len(prefix):])
	check(err)
	return body[len(prefix) : len(body)-len(rest)]
}
