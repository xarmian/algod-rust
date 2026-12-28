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

// partregistry-oracle writes participation registries with go-algorand's own
// code, and prints what go reads from one (issue #2909). Run from a
// go-algorand v5.1.2-stable checkout after `make libsodium`:
//
//	mkdir -p cmd/partregistry-oracle && cp <this file> cmd/partregistry-oracle/
//	go run ./cmd/partregistry-oracle gen <outdir>     # fixtures
//	go run ./cmd/partregistry-oracle dump <registry>  # JSON on stdout
package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/data/account"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util/db"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

const stateProofLifetime = 256

type stateProofKey struct {
	Round uint64 `json:"round"`
	Key   string `json:"key"`
}

type record struct {
	ID                string          `json:"id"`
	Account           string          `json:"account"`
	FirstValid        uint64          `json:"first"`
	LastValid         uint64          `json:"last"`
	KeyDilution       uint64          `json:"dilution"`
	LastVote          uint64          `json:"lastVote"`
	LastBlockProposal uint64          `json:"lastBlockProposal"`
	LastStateProof    uint64          `json:"lastStateProof"`
	EffectiveFirst    uint64          `json:"effectiveFirst"`
	EffectiveLast     uint64          `json:"effectiveLast"`
	VRF               string          `json:"vrf"`
	Voting            string          `json:"voting"`
	StateProof        string          `json:"stateProof"`
	StateProofKeys    []stateProofKey `json:"stateProofKeys"`
}

type dump struct {
	UserVersion int      `json:"userVersion"`
	Schema      []string `json:"schema"`
	Records     []record `json:"records"`
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func open(path string) (account.ParticipationRegistry, db.Pair) {
	pair, err := db.OpenErasablePair(path)
	check(err)
	reg, err := account.MakeParticipationRegistry(pair, logging.Base())
	check(err)
	return reg, pair
}

func dumpRegistry(path string) dump {
	reg, pair := open(path)
	var d dump
	check(pair.Rdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		check(tx.QueryRow("PRAGMA user_version").Scan(&d.UserVersion))
		rows, err := tx.Query("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name != 'walErase' ORDER BY name")
		check(err)
		defer rows.Close()
		for rows.Next() {
			var s string
			check(rows.Scan(&s))
			d.Schema = append(d.Schema, s)
		}
		return rows.Err()
	}))
	all := reg.GetAll()
	sort.Slice(all, func(i, j int) bool { return all[i].ParticipationID.String() < all[j].ParticipationID.String() })
	for _, r := range all {
		out := record{
			ID:                r.ParticipationID.String(),
			Account:           r.Account.String(),
			FirstValid:        uint64(r.FirstValid),
			LastValid:         uint64(r.LastValid),
			KeyDilution:       r.KeyDilution,
			LastVote:          uint64(r.LastVote),
			LastBlockProposal: uint64(r.LastBlockProposal),
			LastStateProof:    uint64(r.LastStateProof),
			EffectiveFirst:    uint64(r.EffectiveFirst),
			EffectiveLast:     uint64(r.EffectiveLast),
			StateProofKeys:    []stateProofKey{},
		}
		if r.VRF != nil {
			out.VRF = b64(protocol.Encode(r.VRF))
		}
		if r.Voting != nil {
			snap := r.Voting.Snapshot()
			out.Voting = b64(protocol.Encode(&snap))
		}
		if r.StateProof != nil {
			out.StateProof = b64(protocol.Encode(r.StateProof))
			for round := uint64(stateProofLifetime); round <= uint64(r.LastValid); round += stateProofLifetime {
				s, err := reg.GetStateProofSecretsForRound(r.ParticipationID, basics.Round(round))
				if err != nil || s.StateProofSecrets == nil || s.StateProofSecrets.SigningKey == nil {
					continue
				}
				out.StateProofKeys = append(out.StateProofKeys, stateProofKey{Round: round, Key: b64(protocol.Encode(s.StateProofSecrets.SigningKey))})
			}
		}
		d.Records = append(d.Records, out)
	}
	reg.Close()
	return d
}

type spec struct {
	seed       byte
	first      basics.Round
	last       basics.Round
	dilution   uint64
	batches    uint64
	stateProof bool
}

func participation(s spec) account.Participation {
	var parent basics.Address
	for i := range parent {
		parent[i] = s.seed
	}
	var seed [32]byte
	for i := range seed {
		seed[i] = s.seed + 100
	}
	pk, sk := crypto.VrfKeygenFromSeed(seed)
	part := account.Participation{
		Parent:      parent,
		VRF:         &crypto.VRFSecrets{PK: pk, SK: sk},
		Voting:      crypto.GenerateOneTimeSignatureSecrets(uint64(s.first)/s.dilution, s.batches),
		FirstValid:  s.first,
		LastValid:   s.last,
		KeyDilution: s.dilution,
	}
	if s.stateProof {
		sp, err := merklesignature.New(uint64(s.first), uint64(s.last), stateProofLifetime)
		check(err)
		part.StateProofSecrets = sp
	}
	return part
}

func insert(reg account.ParticipationRegistry, s spec) (account.ParticipationID, account.Participation) {
	part := participation(s)
	id, err := reg.Insert(part)
	check(err)
	if part.StateProofSecrets != nil {
		keys := part.StateProofSecrets.GetAllKeys()
		check(reg.AppendKeys(id, account.StateProofKeys(keys)))
	}
	check(reg.Flush(10 * time.Second))
	return id, part
}

// generate writes current.sqlite: one key per state of the voting secrets.
func generate(path string) {
	reg, _ := open(path)
	// not started when the deletion below runs: whole batches only
	insert(reg, spec{seed: 1, first: 1000, last: 2000, dilution: 10, batches: 5})
	// rolled into its third batch, part way through it
	rolled, _ := insert(reg, spec{seed: 2, first: 0, last: 1000, dilution: 10, batches: 6})
	// all its batches are behind it: exhausted
	insert(reg, spec{seed: 3, first: 0, last: 900, dilution: 10, batches: 2})
	// offsets of the first batch
	insert(reg, spec{seed: 4, first: 0, last: 800, dilution: 100, batches: 3})
	// state proof keys
	sp, _ := insert(reg, spec{seed: 5, first: 1000, last: 3000, dilution: 100, batches: 3, stateProof: true})

	// no VRF and no voting secrets (go TestParticipion_EmptyBlobs)
	empty := participation(spec{seed: 6, first: 0, last: 700, dilution: 10, batches: 1})
	empty.VRF = nil
	empty.Voting = nil
	_, err := reg.Insert(empty)
	check(err)
	check(reg.Flush(10 * time.Second))

	check(reg.Register(rolled, 1))
	rec := reg.Get(rolled)
	check(reg.Record(rec.Account, 12, account.Vote))
	check(reg.Record(rec.Account, 13, account.BlockProposal))
	check(reg.Record(rec.Account, 14, account.StateProof))
	check(reg.DeleteExpired(25, config.Consensus[protocol.ConsensusCurrentVersion]))
	check(reg.Flush(10 * time.Second))
	check(reg.DeleteStateProofKeys(sp, 1500))
	check(reg.Flush(10 * time.Second))
	reg.Close()
}

// generateV1 writes the registry as go-algorand kept it before the per-subkey
// rows (user_version 1, one blob in Rolling.voting).
func generateV1(path string) {
	pair, err := db.OpenErasablePair(path)
	check(err)
	check(pair.Wdb.Atomic(func(ctx context.Context, tx *sql.Tx) error {
		for _, q := range []string{
			`CREATE TABLE Keysets (
			pk INTEGER PRIMARY KEY NOT NULL,

			participationID BLOB NOT NULL,
			account         BLOB NOT NULL,

			firstValidRound INTEGER NOT NULL,
			lastValidRound  INTEGER NOT NULL,
			keyDilution     INTEGER NOT NULL,

			vrf BLOB,       --*  msgpack encoding of ParticipationAccount.vrf
			stateProof BLOB --*  msgpack encoding of merklesignature.SignerContext
		)`,
			`CREATE TABLE Rolling (
			pk INTEGER PRIMARY KEY NOT NULL,

			lastVoteRound               INTEGER,
			lastBlockProposalRound      INTEGER,
			lastStateProofRound         INTEGER,
			effectiveFirstRound         INTEGER,
			effectiveLastRound          INTEGER,

			voting BLOB --*  msgpack encoding of ParticipationAccount.voting
		)`,
			`CREATE TABLE StateProofKeys (
			pk    INTEGER NOT NULL, --* join with keyset to find key for a particular participation id
			round INTEGER NOT NULL, --*  committed round for this key
			key   BLOB    NOT NULL, --*  msgpack encoding of ParticipationAccount.BlockProof.SignatureAlgorithm
			PRIMARY KEY (pk, round)
		)`,
		} {
			_, err := tx.Exec(q)
			check(err)
		}
		for i, s := range []spec{
			{seed: 11, first: 0, last: 1000, dilution: 10, batches: 4},
			{seed: 12, first: 0, last: 900, dilution: 10, batches: 4},
		} {
			part := participation(s)
			if i == 1 {
				part.Voting.DeleteBeforeFineGrained(basics.OneTimeIDForRound(16, s.dilution), s.dilution)
			}
			id := part.ID()
			snap := part.Voting.Snapshot()
			_, err := tx.Exec("INSERT INTO Keysets (pk, participationID, account, firstValidRound, lastValidRound, keyDilution, vrf) VALUES (?, ?, ?, ?, ?, ?, ?)",
				i+1, id[:], part.Parent[:], part.FirstValid, part.LastValid, part.KeyDilution, protocol.Encode(part.VRF))
			check(err)
			_, err = tx.Exec("INSERT INTO Rolling (pk, lastVoteRound, voting) VALUES (?, ?, ?)", i+1, 7+i, protocol.Encode(&snap))
			check(err)
		}
		_, err := tx.Exec("PRAGMA user_version = 1")
		return err
	}))
	pair.Close()
}

func copyFile(from, to string) {
	in, err := os.Open(from)
	check(err)
	defer in.Close()
	out, err := os.Create(to)
	check(err)
	defer out.Close()
	_, err = io.Copy(out, in)
	check(err)
}

func writeJSON(path string, v any) {
	b, err := json.MarshalIndent(v, "", " ")
	check(err)
	check(os.WriteFile(path, append(b, '\n'), 0o644))
}

func main() {
	logging.Base().SetOutput(os.Stderr)
	switch os.Args[1] {
	case "gen":
		dir := os.Args[2]
		check(os.MkdirAll(dir, 0o755))
		current := filepath.Join(dir, "go_current.sqlite")
		v1 := filepath.Join(dir, "go_v1.sqlite")
		for _, p := range []string{current, v1} {
			os.Remove(p)
		}
		generate(current)
		writeJSON(filepath.Join(dir, "go_current.json"), dumpRegistry(current))
		generateV1(v1)
		upgraded := filepath.Join(dir, "v1_copy.sqlite")
		copyFile(v1, upgraded)
		writeJSON(filepath.Join(dir, "go_v1.json"), dumpRegistry(upgraded))
		os.Remove(upgraded)
	case "dump":
		b, err := json.Marshal(dumpRegistry(os.Args[2]))
		check(err)
		fmt.Println(string(b))
	default:
		panic("usage: gen <dir> | dump <registry>")
	}
}
