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

// catchpoint-chunks-oracle prints how go-algorand's `encodedAccountsBatchIter`
// (`ledger/store/trackerdb/sqlitedriver/encodedAccountsIter.go`) spreads
// accounts and their resources over the chunks of a catchpoint file.
//
// Output, one line per case: `<accounts per chunk> <resources per chunk>
// <resources of each account> <chunks>`, a chunk being the list of its records
// `<account>:<resources>`, with a `+` when more records of the account follow.
//
// Copy to ../go-algorand/cmd/catchpoint-chunks-oracle/, `make libsodium`, then
//
//	go run ./cmd/catchpoint-chunks-oracle > \
//	  <algod-rust>/crates/core/algo-ledger/tests/fixtures/catchpoint_chunks_go.txt
package main

import (
	"context"
	"fmt"
	"math/rand"
	"strings"

	"github.com/algorand/go-algorand/ledger/store/trackerdb"
	"github.com/algorand/go-algorand/ledger/store/trackerdb/sqlitedriver"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/db"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 150; i++ {
		accountLimit, resourceLimit := 2+rng.Intn(4), 1+rng.Intn(6)
		held := make([]int, 1+rng.Intn(9))
		for a := range held {
			if rng.Intn(3) > 0 {
				held[a] = rng.Intn(10)
			}
		}

		acc, err := db.MakeAccessor(fmt.Sprintf("chunks%d", i), false, true)
		check(err)
		_, err = acc.Handle.Exec("CREATE TABLE accountbase (addrid INTEGER PRIMARY KEY NOT NULL, address BLOB, data BLOB);" +
			"CREATE TABLE resources (addrid INTEGER NOT NULL, aidx INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (addrid, aidx))")
		check(err)
		for a, n := range held {
			address := make([]byte, 32)
			address[0] = byte(a + 1)
			_, err = acc.Handle.Exec("INSERT INTO accountbase VALUES (?, ?, ?)", a+1, address,
				protocol.Encode(&trackerdb.BaseAccountData{TotalAssets: uint64(n)}))
			check(err)
			for r := 0; r < n; r++ {
				_, err = acc.Handle.Exec("INSERT INTO resources VALUES (?, ?, ?)", a+1, 100*a+r+1,
					protocol.Encode(&trackerdb.ResourcesData{Amount: 1}))
				check(err)
			}
		}

		iter := sqlitedriver.MakeEncodedAccountsBatchIter(acc.Handle)
		var chunks []string
		for {
			records, _, err := iter.Next(context.Background(), accountLimit, resourceLimit)
			check(err)
			if len(records) == 0 {
				break
			}
			var chunk []string
			for _, r := range records {
				more := ""
				if r.ExpectingMoreEntries {
					more = "+"
				}
				chunk = append(chunk, fmt.Sprintf("%d:%d%s", r.Address[0], len(r.Resources), more))
			}
			chunks = append(chunks, strings.Join(chunk, ","))
		}
		iter.Close()
		acc.Close()
		fmt.Println(accountLimit, resourceLimit, strings.Trim(strings.ReplaceAll(fmt.Sprint(held), " ", ","), "[]"), strings.Join(chunks, "|"))
	}
}
