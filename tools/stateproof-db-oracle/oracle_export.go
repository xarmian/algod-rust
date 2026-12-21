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

// This file is copied into go-algorand's stateproof package (as
// stateproof/zz_oracle_export.go) by .github/workflows/stateproof-db-oracle.yml
// so that tools/stateproof-db-oracle/main.go can call go's own unexported
// state-proof database code (makeStateProofDB, addPendingSig, persistProver,
// getProver, spProver's msgp codec, insertSig) at v5.1.2-stable. Issue #2687.

package stateproof

import (
	"context"
	"database/sql"
	"encoding/hex"
	"sort"

	"github.com/algorand/msgp/msgp"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/crypto/stateproof"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/stateproofmsg"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/stateproof/verify"
	"github.com/algorand/go-algorand/util/db"
)

// The fixed inputs of the go-written file.
const (
	oracleRound       = basics.Round(512)
	oracleVotersRound = basics.Round(256)
	oracleKeyFirst    = 256
	oracleKeyLifetime = merklesignature.KeyLifetimeDefault
	oracleSigners     = 3
)

var oracleProto = protocol.ConsensusV43

// oracleKeyArray is merklesignature's committablePublicKeyArray (unexported
// there), over deterministic keys.
type oracleKeyArray struct {
	keys        []crypto.Falcon1024Signer
	firstValid  uint64
	keyLifetime uint64
}

func (a *oracleKeyArray) Length() uint64 { return uint64(len(a.keys)) }

func (a *oracleKeyArray) Marshal(pos uint64) (crypto.Hashable, error) {
	rofi := ((a.firstValid + a.keyLifetime - 1) / a.keyLifetime) * a.keyLifetime
	return &merklesignature.CommittablePublicKey{
		VerifyingKey: *a.keys[pos].GetVerifyingKey(),
		Round:        rofi + pos*a.keyLifetime,
	}, nil
}

type oracleSigner struct {
	addr   basics.Address
	signer merklesignature.Signer
	part   basics.Participant
}

// oracleSignerSet builds merklesignature secrets the way merklesignature.New
// does (one key per KeyLifetime round in [256, 512]), but from fixed Falcon
// seeds instead of random ones, so that the file is reproducible.
func oracleSignerSet() ([]oracleSigner, error) {
	var out []oracleSigner
	for i := 0; i < oracleSigners; i++ {
		keys := make([]crypto.Falcon1024Signer, 2)
		for k := range keys {
			var seed crypto.FalconSeed
			for j := range seed {
				seed[j] = byte(0x40 + 16*i + k)
			}
			key, err := crypto.GenerateFalcon1024Signer(seed)
			if err != nil {
				return nil, err
			}
			keys[k] = key
		}
		tree, err := merklearray.BuildVectorCommitmentTree(
			&oracleKeyArray{keys: keys, firstValid: oracleKeyFirst, keyLifetime: oracleKeyLifetime},
			crypto.HashFactory{HashType: merklesignature.MerkleSignatureSchemeHashFunction})
		if err != nil {
			return nil, err
		}
		ctx := merklesignature.SignerContext{FirstValid: oracleKeyFirst, KeyLifetime: oracleKeyLifetime, Tree: *tree}
		var addr basics.Address
		for j := range addr {
			addr[j] = byte(0x10 + i)
		}
		out = append(out, oracleSigner{
			addr:   addr,
			signer: merklesignature.Signer{SigningKey: &keys[1], Round: uint64(oracleRound), SignerContext: ctx},
			part:   basics.Participant{PK: *ctx.GetVerifier(), Weight: uint64(i+1) * 1_000_000},
		})
	}
	return out, nil
}

// oracleProver is go's createProver for the fixed inputs: the voters are the
// three signers, the voters header is round 256 and the message attests
// rounds 257..512.
func oracleProver(signers []oracleSigner) (spProver, error) {
	parts := make([]basics.Participant, len(signers))
	addrToPos := make(map[Address]uint64, len(signers))
	var total uint64
	for i, s := range signers {
		parts[i] = s.part
		addrToPos[s.addr] = uint64(i)
		total += s.part.Weight
	}
	tree, err := merklearray.BuildVectorCommitmentTree(basics.ParticipantsArray(parts), crypto.HashFactory{HashType: stateproof.HashType})
	if err != nil {
		return spProver{}, err
	}

	var gh crypto.Digest
	for j := range gh {
		gh[j] = 0xAB
	}
	votersHdr := bookkeeping.BlockHeader{
		Round:       oracleVotersRound,
		TimeStamp:   1_700_000_000,
		GenesisID:   "stateproof-db-oracle-v1",
		GenesisHash: gh,
		TxnCounter:  1234,
		StateProofTracking: map[protocol.StateProofType]bookkeeping.StateProofTrackingData{
			protocol.StateProofBasic: {
				StateProofVotersCommitment:  tree.Root(),
				StateProofOnlineTotalWeight: basics.MicroAlgos{Raw: total},
				StateProofNextRound:         oracleRound,
			},
		},
	}
	votersHdr.Branch[0] = 0x01
	votersHdr.Seed[0] = 0x02
	votersHdr.TxnCommitments.NativeSha512_256Commitment[0] = 0x03
	votersHdr.TxnCommitments.Sha256Commitment[0] = 0x04
	votersHdr.RewardsState.FeeSink[0] = 0x05
	votersHdr.RewardsState.RewardsPool[0] = 0x06
	votersHdr.RewardsState.RewardsLevel = 7
	votersHdr.UpgradeState.CurrentProtocol = oracleProto
	hdr := bookkeeping.BlockHeader{Round: oracleRound}
	hdr.UpgradeState.CurrentProtocol = oracleProto

	provenWeight, err := verify.GetProvenWeight(&votersHdr, &hdr)
	if err != nil {
		return spProver{}, err
	}
	lnProvenWeight, err := stateproof.LnIntApproximation(provenWeight)
	if err != nil {
		return spProver{}, err
	}
	bhc := make([]byte, 32)
	for j := range bhc {
		bhc[j] = 0x33
	}
	msg := stateproofmsg.Message{
		BlockHeadersCommitment: bhc,
		VotersCommitment:       tree.Root(),
		LnProvenWeight:         lnProvenWeight,
		FirstAttestedRound:     oracleVotersRound + 1,
		LastAttestedRound:      oracleRound,
	}

	var res spProver
	res.VotersHdr = votersHdr
	res.AddrToPos = addrToPos
	res.Message = msg
	res.Prover, err = stateproof.MakeProver(msg.Hash(), uint64(oracleRound), provenWeight, parts, tree,
		config.Consensus[votersHdr.CurrentProtocol].StateProofStrengthTarget)
	if err != nil {
		return spProver{}, err
	}
	return res, nil
}

// OracleWrite creates the go-written stateproof.sqlite at path: go's schema
// (makeStateProofDB), two signatures for round 512 (signers 0 and 2, one
// from this node, one relayed), the round-512 prover, and three edge-case
// prover rows (round 0: a nil prover, i.e. a corrupted row; round 1: an
// empty non-nil prover, as go's TestProversDB writes; round 2: a prover with
// an empty non-nil participant tree).
func OracleWrite(path string) error {
	acc, err := db.MakeAccessor(path, false, false)
	if err != nil {
		return err
	}
	defer acc.Close()
	if err := makeStateProofDB(acc); err != nil {
		return err
	}

	signers, err := oracleSignerSet()
	if err != nil {
		return err
	}
	prover, err := oracleProver(signers)
	if err != nil {
		return err
	}

	return acc.Atomic(func(_ context.Context, tx *sql.Tx) error {
		for _, i := range []int{0, 2} {
			sig, err := signers[i].signer.SignBytes(prover.Data[:])
			if err != nil {
				return err
			}
			if err := addPendingSig(tx, oracleRound, pendingSig{signer: signers[i].addr, sig: sig, fromThisNode: i == 0}); err != nil {
				return err
			}
		}
		if err := persistProver(tx, oracleRound, &prover); err != nil {
			return err
		}
		edge := []spProver{
			{},
			{Prover: &stateproof.Prover{}},
			{Prover: &stateproof.Prover{ProverPersistedFields: stateproof.ProverPersistedFields{Round: 2, Parttree: &merklearray.Tree{}}}},
		}
		edge[1].Round = 1
		for r := range edge {
			if err := persistProver(tx, basics.Round(r), &edge[r]); err != nil {
				return err
			}
		}
		return nil
	})
}

// OracleSchemaRow is one sqlite_master row.
type OracleSchemaRow struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	TblName string `json:"tbl_name"`
	SQL     string `json:"sql"`
}

// OracleSigRow is one sigs row as stored and as go decodes it.
type OracleSigRow struct {
	Sprnd         int64  `json:"sprnd"`
	Signer        string `json:"signer"`
	Sig           string `json:"sig"`
	FromThisNode  int64  `json:"from_this_node"`
	Types         string `json:"types"`
	DecodeError   string `json:"decode_error"`
	ReencodeEqual bool   `json:"reencode_equal"`
}

// OracleParticipant is one participant of a decoded prover.
type OracleParticipant struct {
	Commitment  string `json:"commitment"`
	KeyLifetime uint64 `json:"key_lifetime"`
	Weight      uint64 `json:"weight"`
}

// OracleAddrPos is one AddrToPos entry.
type OracleAddrPos struct {
	Addr string `json:"addr"`
	Pos  uint64 `json:"pos"`
}

// OracleProverRow is one provers row as stored and as go reads it back.
type OracleProverRow struct {
	Round         int64  `json:"round"`
	Types         string `json:"types"`
	Prover        string `json:"prover"`
	DecodeError   string `json:"decode_error"`
	Reencode      string `json:"reencode"`
	ReencodeEqual bool   `json:"reencode_equal"`
	// getProver's verdict: "" (loaded), or "corrupted" (nil Prover).
	GetProver string `json:"get_prover"`

	Data           string              `json:"data"`
	ProverRound    uint64              `json:"prover_round"`
	ProvenWeight   uint64              `json:"proven_weight"`
	LnProvenWeight uint64              `json:"ln_proven_weight"`
	StrengthTarget uint64              `json:"strength_target"`
	Participants   []OracleParticipant `json:"participants"`
	PartTreeNil    bool                `json:"parttree_nil"`
	PartTreeRoot   string              `json:"parttree_root"`
	PartTree       string              `json:"parttree"`
	AddrToPos      []OracleAddrPos     `json:"addr_to_pos"`
	VotersHdrRound uint64              `json:"voters_hdr_round"`
	VotersHdrHash  string              `json:"voters_hdr_hash"`
	VotersHdr      string              `json:"voters_hdr"`
	Message        string              `json:"message"`
	MessageHash    string              `json:"message_hash"`

	// loadSignaturesIntoProver (insertSig without verification), then the
	// same signatures inserted with verification into a fresh copy.
	LoadErrors     []string `json:"load_errors"`
	SignedWeight   uint64   `json:"signed_weight"`
	VerifyErrors   []string `json:"verify_errors"`
	VerifiedWeight uint64   `json:"verified_weight"`
	Ready          bool     `json:"ready"`
	Proof          string   `json:"proof"`
	ProofError     string   `json:"proof_error"`
}

// OracleDumpResult is the whole dump of a stateproof.sqlite file.
type OracleDumpResult struct {
	UserVersion int64             `json:"user_version"`
	JournalMode string            `json:"journal_mode"`
	Schema      []OracleSchemaRow `json:"schema"`
	Sigs        []OracleSigRow    `json:"sigs"`
	Provers     []OracleProverRow `json:"provers"`
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// OracleDump reads a stateproof.sqlite (written by go or by algod-rust) with
// go's own decoders, without migrating or changing it.
func OracleDump(path string) (*OracleDumpResult, error) {
	acc, err := db.MakeAccessor(path, false, false)
	if err != nil {
		return nil, err
	}
	defer acc.Close()

	res := &OracleDumpResult{Schema: []OracleSchemaRow{}, Sigs: []OracleSigRow{}, Provers: []OracleProverRow{}}
	err = acc.Atomic(func(_ context.Context, tx *sql.Tx) error {
		if err := tx.QueryRow("PRAGMA user_version").Scan(&res.UserVersion); err != nil {
			return err
		}
		if err := tx.QueryRow("PRAGMA journal_mode").Scan(&res.JournalMode); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name")
		if err != nil {
			return err
		}
		for rows.Next() {
			var r OracleSchemaRow
			if err := rows.Scan(&r.Type, &r.Name, &r.TblName, &r.SQL); err != nil {
				rows.Close()
				return err
			}
			res.Schema = append(res.Schema, r)
		}
		rows.Close()

		rows, err = tx.Query(`SELECT sprnd, signer, sig, from_this_node,
			typeof(sprnd) || ',' || typeof(signer) || ',' || typeof(sig) || ',' || typeof(from_this_node)
			FROM sigs ORDER BY sprnd, signer`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r OracleSigRow
			var signer, sigbuf []byte
			if err := rows.Scan(&r.Sprnd, &signer, &sigbuf, &r.FromThisNode, &r.Types); err != nil {
				rows.Close()
				return err
			}
			r.Signer = hex.EncodeToString(signer)
			r.Sig = hex.EncodeToString(sigbuf)
			var sig merklesignature.Signature
			if err := protocol.Decode(sigbuf, &sig); err != nil {
				r.DecodeError = err.Error()
			} else {
				r.ReencodeEqual = hex.EncodeToString(protocol.Encode(&sig)) == r.Sig
			}
			res.Sigs = append(res.Sigs, r)
		}
		rows.Close()

		rows, err = tx.Query("SELECT round, prover, typeof(round) || ',' || typeof(prover) FROM provers ORDER BY round")
		if err != nil {
			return err
		}
		var provers []OracleProverRow
		var raws [][]byte
		for rows.Next() {
			var r OracleProverRow
			var raw []byte
			if err := rows.Scan(&r.Round, &raw, &r.Types); err != nil {
				rows.Close()
				return err
			}
			r.Prover = hex.EncodeToString(raw)
			provers = append(provers, r)
			raws = append(raws, raw)
		}
		rows.Close()

		for i := range provers {
			if err := dumpProver(tx, &provers[i], raws[i]); err != nil {
				return err
			}
		}
		res.Provers = append(res.Provers, provers...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func dumpProver(tx *sql.Tx, r *OracleProverRow, raw []byte) error {
	r.Participants = []OracleParticipant{}
	r.AddrToPos = []OracleAddrPos{}
	r.LoadErrors = []string{}
	r.VerifyErrors = []string{}

	var p spProver
	if err := protocol.Decode(raw, &p); err != nil {
		r.DecodeError = err.Error()
		return nil
	}
	r.Reencode = hex.EncodeToString(protocol.Encode(&p))
	r.ReencodeEqual = r.Reencode == r.Prover
	r.VotersHdrRound = uint64(p.VotersHdr.Round)
	hh := p.VotersHdr.Hash()
	r.VotersHdrHash = hex.EncodeToString(hh[:])
	r.VotersHdr = hex.EncodeToString(protocol.Encode(&p.VotersHdr))
	r.Message = hex.EncodeToString(protocol.Encode(&p.Message))
	mh := p.Message.Hash()
	r.MessageHash = hex.EncodeToString(mh[:])
	keys := make([]Address, 0, len(p.AddrToPos))
	for a := range p.AddrToPos {
		keys = append(keys, a)
	}
	sort.Sort(SortAddress(keys))
	for _, a := range keys {
		r.AddrToPos = append(r.AddrToPos, OracleAddrPos{Addr: hex.EncodeToString(a[:]), Pos: p.AddrToPos[a]})
	}

	// getProver (db.go:192-213) on the same bytes.
	loaded, err := getProver(tx, basics.Round(r.Round))
	if err != nil {
		r.GetProver = err.Error()
		return nil
	}
	r.Data = hex.EncodeToString(loaded.Data[:])
	r.ProverRound = loaded.Round
	r.ProvenWeight = loaded.ProvenWeight
	r.LnProvenWeight = loaded.LnProvenWeight
	r.StrengthTarget = loaded.StrengthTarget
	for _, part := range loaded.Participants {
		r.Participants = append(r.Participants, OracleParticipant{
			Commitment:  hex.EncodeToString(part.PK.Commitment[:]),
			KeyLifetime: part.PK.KeyLifetime,
			Weight:      part.Weight,
		})
	}
	r.PartTreeNil = loaded.Parttree == nil
	if loaded.Parttree != nil {
		r.PartTreeRoot = hex.EncodeToString(loaded.Parttree.Root())
		r.PartTree = hex.EncodeToString(protocol.Encode(loaded.Parttree))
	}

	// loadSignaturesIntoProver (builder.go:161-179).
	sigs, err := getPendingSigsForRound(tx, basics.Round(loaded.Round))
	if err != nil {
		return err
	}
	sort.Slice(sigs, func(i, j int) bool { return string(sigs[i].signer[:]) < string(sigs[j].signer[:]) })
	for i := range sigs {
		if err := loaded.insertSig(&sigs[i], false); err != nil {
			r.LoadErrors = append(r.LoadErrors, err.Error())
		}
	}
	r.SignedWeight = loaded.SignedWeight()

	verified, err := getProver(tx, basics.Round(r.Round))
	if err != nil {
		return err
	}
	for i := range sigs {
		if err := verified.insertSig(&sigs[i], true); err != nil {
			r.VerifyErrors = append(r.VerifyErrors, err.Error())
		}
	}
	r.VerifiedWeight = verified.SignedWeight()
	r.Ready = loaded.Ready()
	if r.Ready {
		proof, err := loaded.CreateProof()
		if err != nil {
			r.ProofError = err.Error()
		} else {
			r.Proof = hex.EncodeToString(protocol.Encode(proof))
		}
	}
	r.LoadErrors = nonNilStrings(r.LoadErrors)
	r.VerifyErrors = nonNilStrings(r.VerifyErrors)
	return nil
}

// OracleDecodeCase is one hand-built spProver encoding and go's verdict.
type OracleDecodeCase struct {
	Name        string `json:"name"`
	Hex         string `json:"hex"`
	DecodeOK    bool   `json:"decode_ok"`
	Error       string `json:"error"`
	ProverNil   bool   `json:"prover_nil"`
	Reencode    string `json:"reencode"`
	Description string `json:"description"`
}

// msgp building helpers for the decode cases.
func mkey(b []byte, k string) []byte { return msgp.AppendString(b, k) }

func mmap(kv ...interface{}) []byte {
	o := msgp.AppendMapHeader(nil, uint32(len(kv)/2))
	for i := 0; i < len(kv); i += 2 {
		switch k := kv[i].(type) {
		case string:
			o = mkey(o, k)
		case []byte:
			o = append(o, k...) // a raw, pre-encoded key
		}
		o = append(o, kv[i+1].([]byte)...)
	}
	return o
}

func marr(elems ...[]byte) []byte {
	o := msgp.AppendArrayHeader(nil, uint32(len(elems)))
	for _, e := range elems {
		o = append(o, e...)
	}
	return o
}

func mu(v uint64) []byte   { return msgp.AppendUint64(nil, v) }
func mi(v int64) []byte    { return msgp.AppendInt64(nil, v) }
func mbin(b []byte) []byte { return msgp.AppendBytes(nil, b) }
func mstr(s string) []byte { return msgp.AppendString(nil, s) }
func mnil() []byte         { return msgp.AppendNil(nil) }
func mbool(v bool) []byte  { return msgp.AppendBool(nil, v) }
func fill(n int, v byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func oracleCaseInputs() [][3]interface{} {
	verifier := mmap("cmt", mbin(fill(64, 0x22)), "lf", mu(256))
	part := mmap("p", verifier, "w", mu(5))
	addr1 := mbin(fill(32, 0x01))
	addr2 := mbin(fill(32, 0x02))
	manyLevels := msgp.AppendArrayHeader(nil, 18)
	for i := 0; i < 18; i++ {
		manyLevels = append(manyLevels, mnil()...)
	}
	tooManyParts := msgp.AppendArrayHeader(nil, 1025)
	tooManyAddrs := msgp.AppendMapHeader(nil, 1025)
	valid := mmap("prv", mmap("rnd", mu(9)))
	return [][3]interface{}{
		{"empty_map", mmap(), "no field: Prover nil (getProver: corrupted)"},
		{"nil", mnil(), "nil reads as the zero spProver"},
		{"prv_empty", mmap("prv", mmap()), "an empty non-nil Prover (go TestProversDB rows)"},
		{"prv_nil", mmap("prv", mnil()), "explicit nil Prover"},
		{"unknown_top_key", mmap("zz", mu(1)), "msgp.ErrNoField"},
		{"unknown_prover_key", mmap("prv", mmap("zz", mu(1))), "msgp.ErrNoField in Prover"},
		{"array_form", marr(), "an array is not a struct (msgp 1.1.66)"},
		{"prover_array_form", mmap("prv", marr()), "an array is not a struct"},
		{"data_short", mmap("prv", mmap("data", mbin(fill(31, 0x11)))), "ReadExactBytes copies 31 bytes"},
		{"data_long", mmap("prv", mmap("data", mbin(fill(33, 0x11)))), "ReadExactBytes copies 32 of 33 bytes"},
		{"data_str", mmap("prv", mmap("data", mstr(string(fill(32, 0x41))))), "a str for a [32]byte"},
		{"participant_ok", mmap("prv", mmap("parts", marr(part))), "one participant"},
		{"participant_missing_p", mmap("prv", mmap("parts", marr(mmap("w", mu(5))))), "required field p"},
		{"participant_zero_p", mmap("prv", mmap("parts", marr(mmap("p", mmap(), "w", mu(5))))), "required field p (zero)"},
		{"participant_unknown_key", mmap("prv", mmap("parts", marr(mmap("p", verifier, "w", mu(5), "zz", mu(1))))), "msgp.ErrNoField in Participant"},
		{"verifier_unknown_key", mmap("prv", mmap("parts", marr(mmap("p", mmap("cmt", mbin(fill(64, 0x22)), "zz", mu(1)))))), "msgp.ErrNoField in Verifier"},
		{"parts_too_many", mmap("prv", mmap("parts", tooManyParts)), "1025 > VotersAllocBound"},
		{"parttree_nil", mmap("prv", mmap("parttree", mnil())), "nil Parttree"},
		{"parttree_empty", mmap("prv", mmap("parttree", mmap())), "empty non-nil Parttree"},
		{"tree_unknown_key", mmap("prv", mmap("parttree", mmap("zz", mu(1)))), "msgp.ErrNoField in Tree"},
		{"tree_nil_layer", mmap("prv", mmap("parttree", mmap("lvls", marr(mnil(), marr(mbin(fill(32, 0x55))))))), "a nil Layer"},
		{"tree_nil_and_empty_digest", mmap("prv", mmap("parttree", mmap("lvls", marr(marr(mnil(), mbin([]byte{}), mbin(fill(64, 0x66))))))), "nil and empty GenericDigest"},
		{"tree_digest_too_long", mmap("prv", mmap("parttree", mmap("lvls", marr(marr(mbin(fill(65, 0x66))))))), "65 > MaxHashDigestSize"},
		{"tree_too_many_levels", mmap("prv", mmap("parttree", mmap("lvls", manyLevels))), "18 > MaxEncodedTreeDepth+1"},
		{"tree_fields", mmap("prv", mmap("parttree", mmap("hsh", mmap("t", mu(1)), "nl", mu(3), "vc", mbool(true)))), "Tree scalars"},
		{"tree_vc_nil", mmap("prv", mmap("parttree", mmap("vc", mnil()))), "nil bool"},
		{"addr_nil", mmap("addr", mnil()), "nil AddrToPos"},
		{"addr_unsorted", mmap("addr", mmap([]byte(addr2), mu(1), []byte(addr1), mu(0))), "AddrToPos re-encoded sorted"},
		{"addr_short_key", mmap("addr", mmap([]byte(mbin(fill(31, 0x03))), mu(4))), "ReadExactBytes for an Address key"},
		{"addr_too_many", mmap("addr", tooManyAddrs), "1025 > VotersAllocBound"},
		{"rnd_negative", mmap("prv", mmap("rnd", mi(-1))), "UintBelowZero"},
		{"rnd_nil", mmap("prv", mmap("rnd", mnil())), "nil uint is 0"},
		{"rnd_int_positive", mmap("prv", mmap("rnd", mi(300))), "a positive int for a uint"},
		{"repeated_prv", mmap("prv", mmap("rnd", mu(5)), "prv", mmap("str", mu(7))), "a repeated key decodes into the same Prover"},
		{"trailing_bytes", append(append([]byte{}, valid...), 0xc0), "protocol.Decode allows trailing bytes"},
		{"bin_key", mmap([]byte(mbin([]byte("prv"))), mmap()), "ReadMapKeyZC accepts a bin key"},
		{"hdr_unknown_key", mmap("hdr", mmap("zz", mu(1))), "msgp.ErrNoField in BlockHeader"},
		{"hdr_round", mmap("hdr", mmap("rnd", mu(256))), "a voters header"},
		{"msg_unknown_key", mmap("msg", mmap("zz", mu(1))), "msgp.ErrNoField in Message"},
		{"msg_fields", mmap("msg", mmap("P", mu(9), "f", mu(1), "l", mu(2))), "a message"},
		{"truncated", valid[:len(valid)-1], "truncated input"},
	}
}

// OracleDecodeCases runs protocol.Decode on hand-built spProver encodings.
func OracleDecodeCases() []OracleDecodeCase {
	var out []OracleDecodeCase
	for _, in := range oracleCaseInputs() {
		raw := in[1].([]byte)
		c := OracleDecodeCase{Name: in[0].(string), Hex: hex.EncodeToString(raw), Description: in[2].(string)}
		var p spProver
		if err := protocol.Decode(raw, &p); err != nil {
			c.Error = err.Error()
		} else {
			c.DecodeOK = true
			c.ProverNil = p.Prover == nil
			c.Reencode = hex.EncodeToString(protocol.Encode(&p))
		}
		out = append(out, c)
	}
	return out
}

// OracleSigDecodeCase is one hand-built merklesignature.Signature ("sig", a
// sigs row) or sigFromAddr ("sfa", a gossip message) and go's verdict. Issue
// #2801.
type OracleSigDecodeCase struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Hex      string `json:"hex"`
	Error    string `json:"error"`
	Reencode string `json:"reencode"`
}

// OracleSigDecodeCases runs protocol.Decode on every case.
func OracleSigDecodeCases() []OracleSigDecodeCase {
	k := mbin(fill(crypto.Falcon1024PublicKeySize, 0x77))
	zeroK := mbin(fill(crypto.Falcon1024PublicKeySize, 0))
	vkey := mmap("k", k)
	sig := mbin([]byte{0xba, 0, 1})
	full := mmap("idx", mu(1), "prf", mmap("hsh", mmap("t", mu(1)), "td", mu(1)), "sig", sig, "vkey", vkey)
	addr := mbin(fill(32, 0x11))

	// the encodings of a signature, on their own and as a message's `s`
	sigs := []struct {
		name string
		raw  []byte
	}{
		{"full", full},
		{"vkey_only", mmap("vkey", vkey)},
		{"empty_map", mmap()},
		{"nil", mnil()},
		{"vkey_missing", mmap("idx", mu(1), "sig", sig)},
		{"vkey_nil", mmap("sig", sig, "vkey", mnil())},
		{"vkey_empty_map", mmap("sig", sig, "vkey", mmap())},
		{"vkey_zero_key", mmap("sig", sig, "vkey", mmap("k", zeroK))},
		{"vkey_nil_key", mmap("sig", sig, "vkey", mmap("k", mnil()))},
		{"vkey_short_key", mmap("vkey", mmap("k", mbin([]byte{7})))},
		{"vkey_unknown_key", mmap("vkey", mmap("k", k, "zz", mu(1)))},
		{"vkey_repeated_empty", mmap("vkey", vkey, "vkey", mmap())},
		{"vkey_repeated_nil", mmap("vkey", vkey, "vkey", mnil())},
		{"unknown_key", mmap("vkey", vkey, "zz", mu(1))},
		{"unsorted_keys", mmap("vkey", vkey, "idx", mu(1))},
		{"sig_too_long", mmap("sig", mbin(fill(crypto.Falcon1024MaxSignatureSize+1, 1)), "vkey", vkey)},
		{"sig_too_long_and_vkey_missing", mmap("sig", mbin(fill(crypto.Falcon1024MaxSignatureSize+1, 1)))},
		{"hash_type_unknown", mmap("prf", mmap("hsh", mmap("t", mu(4))), "vkey", vkey)},
		{"array", marr(sig, mu(1), mmap(), vkey)},
		{"string", mstr("x")},
	}
	var out []OracleSigDecodeCase
	add := func(kind, name string, raw []byte) {
		c := OracleSigDecodeCase{Name: name, Kind: kind, Hex: hex.EncodeToString(raw)}
		var s merklesignature.Signature
		var m sigFromAddr
		var v interface {
			msgp.Marshaler
			msgp.Unmarshaler
		} = &s
		if kind == "sfa" {
			v = &m
		}
		if err := protocol.Decode(raw, v); err != nil {
			c.Error = err.Error()
		} else {
			c.Reencode = hex.EncodeToString(protocol.Encode(v))
		}
		out = append(out, c)
	}
	for _, s := range sigs {
		add("sig", s.name, s.raw)
		add("sfa", "s_"+s.name, mmap("a", addr, "r", mu(512), "s", s.raw))
	}
	add("sig", "trailing_bytes", append(append([]byte{}, full...), 0xc0))
	add("sfa", "empty_map", mmap())
	add("sfa", "nil", mnil())
	add("sfa", "s_missing", mmap("a", addr, "r", mu(512)))
	add("sfa", "a_short", mmap("a", mbin([]byte{4, 5}), "s", full))
	add("sfa", "a_nil", mmap("a", mnil(), "s", full))
	add("sfa", "a_int", mmap("a", mu(5), "s", full))
	add("sfa", "r_nil", mmap("r", mnil(), "s", full))
	add("sfa", "r_string", mmap("r", mstr("5"), "s", full))
	add("sfa", "r_negative", mmap("r", mi(-1), "s", full))
	add("sfa", "s_repeated_without_vkey", mmap("s", full, "s", mmap("idx", mu(9))))
	add("sfa", "s_repeated_nil", mmap("s", full, "s", mnil()))
	add("sfa", "unknown_key", mmap("a", addr, "s", full, "zz", mu(1)))
	add("sfa", "array", marr(addr, mu(512), full))
	add("sfa", "trailing_bytes", append(mmap("s", full), 0xc0))
	add("sfa", "truncated", mmap("a", addr, "s", full)[:40])
	return out
}
