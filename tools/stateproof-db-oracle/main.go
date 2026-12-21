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

// Command stateproof-db-oracle is the parity oracle of algod-rust issue
// #2687: the state-proof worker database `stateproof.sqlite` as go-algorand
// v5.1.2-stable writes and reads it (stateproof/db.go, stateproof/builder.go).
//
//	write <path>   go writes a stateproof.sqlite with fixed inputs: go's
//	               schema, two signatures and the serialized provers
//	               (stateproof/zz_oracle_export.go OracleWrite)
//	dump <path>    go reads a stateproof.sqlite (go- or algod-rust-written)
//	               and prints its schema, rows and decoded provers as JSON,
//	               including what getProver + loadSignaturesIntoProver make
//	               of each row
//	decode         go's protocol.Decode verdict on hand-built spProver
//	               encodings, as JSON lines
//	sigdecode      go's protocol.Decode verdict on hand-built
//	               merklesignature.Signature and sigFromAddr encodings
//	               (issue #2801), as JSON lines
//
// Outputs are committed under crates/core/algo-ledger/tests/fixtures/stateproof_db/
// and compared by crates/core/algo-ledger/tests/stateproof_db_go_parity.rs.
//
// Build inside a go-algorand checkout (`make libsodium` first); the second
// file goes INTO go's stateproof package to reach its unexported code:
//
//	mkdir -p ../go-algorand/cmd/stateproof-db-oracle
//	cp tools/stateproof-db-oracle/main.go ../go-algorand/cmd/stateproof-db-oracle/
//	cp tools/stateproof-db-oracle/oracle_export.go ../go-algorand/stateproof/zz_oracle_export.go
//	(cd ../go-algorand && go build -o /tmp/stateproof-db-oracle ./cmd/stateproof-db-oracle)
//	/tmp/stateproof-db-oracle write /tmp/go_written.sqlite
//	/tmp/stateproof-db-oracle dump /tmp/go_written.sqlite > go_written.dump.json
//	/tmp/stateproof-db-oracle decode > prover_decode_go.jsonl
//	/tmp/stateproof-db-oracle sigdecode > sig_decode_go.jsonl
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/algorand/go-algorand/stateproof"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fail(fmt.Errorf("usage: stateproof-db-oracle write <path> | dump <path> | decode | sigdecode"))
	}
	switch os.Args[1] {
	case "write":
		if len(os.Args) != 3 {
			fail(fmt.Errorf("usage: write <path>"))
		}
		if _, err := os.Stat(os.Args[2]); err == nil {
			fail(fmt.Errorf("%s exists", os.Args[2]))
		}
		if err := stateproof.OracleWrite(os.Args[2]); err != nil {
			fail(err)
		}
	case "dump":
		if len(os.Args) != 3 {
			fail(fmt.Errorf("usage: dump <path>"))
		}
		res, err := stateproof.OracleDump(os.Args[2])
		if err != nil {
			fail(err)
		}
		out, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fail(err)
		}
		os.Stdout.Write(append(out, '\n'))
	case "decode":
		for _, c := range stateproof.OracleDecodeCases() {
			out, err := json.Marshal(c)
			if err != nil {
				fail(err)
			}
			os.Stdout.Write(append(out, '\n'))
		}
	case "sigdecode":
		for _, c := range stateproof.OracleSigDecodeCases() {
			out, err := json.Marshal(c)
			if err != nil {
				fail(err)
			}
			os.Stdout.Write(append(out, '\n'))
		}
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
