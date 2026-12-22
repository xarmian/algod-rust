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

// Command stateproof-verify-oracle is the parity oracle of algod-rust issue
// #2802: what go-algorand v5.1.2-stable's verify.ValidateStateProof
// (stateproof/verify/stateproof.go) answers for a genuine state proof and for
// proofs damaged in one or two places, with the exact error text. The order of
// the checks in crypto/stateproof.Verifier.Verify shows in the rows that are
// damaged twice.
//
//	write          build the inputs and print one JSON object per case
//	check <file>   re-validate the inputs of a file written by `write` and
//	               fail unless go still gives the recorded answer (go's state
//	               proof keys are random, so `write` is not reproducible)
//	weights        print verify.AcceptableStateProofWeight as rows of
//	               [version, total online weight, first valid round, weight]
//	               for voters of block 256 (committed as
//	               stateproof_weights_go.jsonl next to the other fixture)
//
// The output is committed as
// crates/core/algo-ledger/tests/fixtures/stateproof_verify_go.jsonl and compared
// by crates/core/algo-ledger/tests/stateproof_verify_go_parity.rs.
//
// Build inside a go-algorand checkout (`make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/stateproof-verify-oracle
//	cp tools/stateproof-verify-oracle/main.go ../go-algorand/cmd/stateproof-verify-oracle/
//	(cd ../go-algorand && go build -o /tmp/stateproof-verify-oracle ./cmd/stateproof-verify-oracle)
//	/tmp/stateproof-verify-oracle write > stateproof_verify_go.jsonl
//	/tmp/stateproof-verify-oracle check stateproof_verify_go.jsonl
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/merklearray"
	"github.com/algorand/go-algorand/crypto/merklesignature"
	"github.com/algorand/go-algorand/crypto/stateproof"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/data/stateproofmsg"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/stateproof/verify"
)

const (
	lastAttested = 512
	interval     = 256
	totalWeight  = 1000000
)

// row is one case: the inputs of ValidateStateProof and its error text.
type row struct {
	Name    string `json:"name"`
	Stxn    string `json:"stxn"` // the state proof and its message, in a SignedTxn
	Voters  string `json:"voters"`
	Weight  uint64 `json:"weight"`
	Last    uint64 `json:"last"`
	Version string `json:"version"`
	AtRound uint64 `json:"at_round"`
	Err     string `json:"err"` // "" = valid
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// validate decodes the row's transaction, as a node does, and validates it.
func validate(r *row) string {
	enc, err := hex.DecodeString(r.Stxn)
	must(err)
	var stxn transactions.SignedTxn
	must(protocol.Decode(enc, &stxn))
	voters, err := hex.DecodeString(r.Voters)
	must(err)
	ctx := ledgercore.StateProofVerificationContext{
		LastAttestedRound: basics.Round(r.Last),
		VotersCommitment:  voters,
		OnlineTotalWeight: basics.MicroAlgos{Raw: r.Weight},
		Version:           protocol.ConsensusVersion(r.Version),
	}
	if err := verify.ValidateStateProof(&ctx, &stxn.Txn.StateProof, basics.Round(r.AtRound), &stxn.Txn.Message); err != nil {
		return err.Error()
	}
	return ""
}

// world is a genuine state proof with everything needed to damage it.
type world struct {
	voters crypto.GenericDigest
	key    *merklesignature.Secrets
	parts  []basics.Participant
	sp     []byte
	msg    stateproofmsg.Message
}

func (w *world) proof() *stateproof.StateProof {
	var sp stateproof.StateProof
	must(protocol.Decode(w.sp, &sp))
	return &sp
}

func newKey() *merklesignature.Secrets {
	k, err := merklesignature.New(lastAttested, lastAttested, interval)
	must(err)
	return k
}

func tree(parts []basics.Participant) *merklearray.Tree {
	t, err := merklearray.BuildVectorCommitmentTree(basics.ParticipantsArray(parts), crypto.HashFactory{HashType: stateproof.HashType})
	must(err)
	return t
}

func newWorld(weights ...uint64) *world {
	w := &world{key: newKey(), msg: stateproofmsg.Message{
		BlockHeadersCommitment: make([]byte, 32),
		VotersCommitment:       make([]byte, 64),
		LnProvenWeight:         1,
		FirstAttestedRound:     lastAttested - interval + 1,
		LastAttestedRound:      lastAttested,
	}}
	for _, weight := range weights {
		w.parts = append(w.parts, basics.Participant{PK: *w.key.GetVerifier(), Weight: weight})
	}
	t := tree(w.parts)
	w.voters = t.Root()
	data := w.msg.Hash()
	b, err := stateproof.MakeProver(data, lastAttested, totalWeight*3/10, w.parts, t, 256)
	must(err)
	for i := range w.parts {
		sig, err := w.key.GetSigner(lastAttested).SignBytes(data[:])
		must(err)
		must(b.IsValid(uint64(i), &sig, true))
		must(b.Add(uint64(i), sig))
	}
	sp, err := b.CreateProof()
	must(err)
	w.sp = protocol.Encode(sp)
	return w
}

func write() {
	w := newWorld(totalWeight)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	// emit prints one case: edit damages a fresh copy of the row and proof.
	emit := func(w *world, name string, edit func(r *row, sp *stateproof.StateProof)) {
		r := row{Name: name, Voters: hex.EncodeToString(w.voters), Weight: totalWeight, Last: lastAttested,
			Version: string(protocol.ConsensusCurrentVersion), AtRound: lastAttested + 2*interval}
		sp := w.proof()
		edit(&r, sp)
		stxn := transactions.SignedTxn{Txn: transactions.Transaction{Type: protocol.StateProofTx}}
		stxn.Txn.Sender = transactions.StateProofSender
		stxn.Txn.StateProof = *sp
		stxn.Txn.Message = w.msg
		r.Stxn = hex.EncodeToString(protocol.Encode(&stxn))
		r.Err = validate(&r)
		line, err := json.Marshal(r)
		must(err)
		fmt.Fprintf(out, "%s\n", line)
	}
	// reveal edits the only reveal of a single-participant proof.
	reveal := func(f func(v *stateproof.Reveal)) func(*row, *stateproof.StateProof) {
		return func(_ *row, sp *stateproof.StateProof) {
			v := sp.Reveals[0]
			v.SigSlot.Sig.Signature = append(crypto.Falcon1024Signature(nil), v.SigSlot.Sig.Signature...)
			f(&v)
			sp.Reveals[0] = v
		}
	}
	sigBytes := func(b ...byte) func(*row, *stateproof.StateProof) {
		return reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature = b })
	}
	otherVoters := func(r *row) { r.Voters = hex.EncodeToString(make([]byte, 64)) }
	both := func(f func(*row, *stateproof.StateProof)) func(*row, *stateproof.StateProof) {
		return func(r *row, sp *stateproof.StateProof) { f(r, sp); otherVoters(r) }
	}
	otherMsgSig, err := w.key.GetSigner(lastAttested).SignBytes([]byte{1, 2})
	must(err)
	otherSig := reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig = otherMsgSig })

	emit(w, "valid", func(*row, *stateproof.StateProof) {})
	emit(newWorld(totalWeight/2, totalWeight/4, totalWeight/4), "valid with three participants", func(*row, *stateproof.StateProof) {})

	// ValidateStateProof's own checks.
	emit(w, "state proofs not enabled", func(r *row, _ *stateproof.StateProof) { r.Version = string(protocol.ConsensusV30) })
	emit(w, "round not a multiple", func(r *row, _ *stateproof.StateProof) { r.Last = lastAttested + 1 })
	emit(w, "insufficient weight", func(r *row, sp *stateproof.StateProof) { sp.SignedWeight = totalWeight / 4 })
	emit(w, "all weight required before the interval ends", func(r *row, sp *stateproof.StateProof) {
		r.AtRound = lastAttested
		sp.SignedWeight = totalWeight - 1
	})
	emit(w, "scaled weight", func(r *row, sp *stateproof.StateProof) {
		r.AtRound = lastAttested + interval/2 + 40
		sp.SignedWeight = totalWeight / 2
	})
	emit(w, "zero online weight", func(r *row, _ *stateproof.StateProof) { r.Weight = 0 })

	// verifyStateProofAlgorithms, trees depth, weights, salt version.
	emit(w, "SigProofs hash type", func(_ *row, sp *stateproof.StateProof) { sp.SigProofs.HashFactory.HashType = crypto.Sha512_256 })
	emit(w, "PartProofs hash type", func(_ *row, sp *stateproof.StateProof) { sp.PartProofs.HashFactory.HashType = crypto.Sha256 })
	emit(w, "SigCommit size", func(_ *row, sp *stateproof.StateProof) { sp.SigCommit = sp.SigCommit[:32] })
	emit(w, "SigCommit empty", func(_ *row, sp *stateproof.StateProof) { sp.SigCommit = nil })
	emit(w, "reveal hash type", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Proof.HashFactory.HashType = crypto.Sha512_256 }))
	emit(w, "SigProofs depth", func(_ *row, sp *stateproof.StateProof) { sp.SigProofs.TreeDepth = 21 })
	emit(w, "PartProofs depth", func(_ *row, sp *stateproof.StateProof) { sp.PartProofs.TreeDepth = 22 })
	emit(w, "no positions", func(_ *row, sp *stateproof.StateProof) { sp.PositionsToReveal = nil })
	emit(w, "salt version", func(_ *row, sp *stateproof.StateProof) { sp.MerkleSignatureSaltVersion = 1 })
	emit(w, "signature salt version", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature[1] = 1 }))

	// The participant commitment comes before the signatures (v5.1.2).
	emit(w, "other voters commitment", func(r *row, _ *stateproof.StateProof) { otherVoters(r) })
	emit(w, "participant weight", reveal(func(v *stateproof.Reveal) { v.Part.Weight++ }))
	emit(w, "signature on another message", otherSig)
	emit(w, "signature on another message, other voters commitment", both(otherSig))
	emit(w, "one-byte signature", sigBytes(0xba))
	emit(w, "one-byte signature, other voters commitment", both(sigBytes(0xba)))
	emit(w, "empty signature", sigBytes())
	emit(w, "empty signature, other voters commitment", both(sigBytes()))
	emit(w, "signature proof depth", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Proof.TreeDepth = 17 }))
	emit(w, "signature proof depth, other voters commitment", both(reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Proof.TreeDepth = 17 })))

	// The participant commitment's own failures.
	emit(w, "PartProofs extra path element", func(_ *row, sp *stateproof.StateProof) {
		sp.PartProofs.Path = append(sp.PartProofs.Path, make([]byte, 64))
	})
	emit(w, "PartProofs path element size", func(_ *row, sp *stateproof.StateProof) {
		sp.PartProofs.Path = []crypto.GenericDigest{make([]byte, 32)}
	})
	emit(w, "reveal outside the participants tree", func(_ *row, sp *stateproof.StateProof) {
		sp.Reveals[7] = sp.Reveals[0]
		delete(sp.Reveals, 0)
	})
	emit(w, "two reveals with too few path elements", func(_ *row, sp *stateproof.StateProof) {
		sp.PartProofs.TreeDepth = 2
		sp.Reveals[1] = sp.Reveals[0]
	})
	emit(w, "no reveals", func(_ *row, sp *stateproof.StateProof) { sp.Reveals = nil })
	emit(w, "no reveals, path left over", func(_ *row, sp *stateproof.StateProof) {
		sp.Reveals = nil
		sp.PartProofs.Path = []crypto.GenericDigest{make([]byte, 64)}
	})

	// Per-reveal signature failures: the CT conversion, then VerifyBytes.
	emit(w, "two-byte signature", sigBytes(0xba, 0))
	emit(w, "signature header", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature[0] ^= 0xff }))
	emit(w, "signature cut", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature = v.SigSlot.Sig.Signature[:600] }))
	emit(w, "signature with a trailing byte", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature = append(v.SigSlot.Sig.Signature, 1) }))
	emit(w, "signature first coefficient", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.Signature[2] ^= 0x01 }))
	emit(w, "ephemeral key", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.VerifyingKey.PublicKey[100] ^= 1 }))
	emit(w, "signature index outside its tree", reveal(func(v *stateproof.Reveal) { v.SigSlot.Sig.VectorCommitmentIndex = 9 }))
	emit(w, "signature proof path element size", reveal(func(v *stateproof.Reveal) {
		v.SigSlot.Sig.Proof.Path = []crypto.GenericDigest{make([]byte, 10)}
	}))

	// A committed participant whose key has no lifetime.
	noLife := []basics.Participant{{PK: *w.key.GetVerifier(), Weight: totalWeight}}
	noLife[0].PK.KeyLifetime = 0
	noLifeTree := tree(noLife)
	emit(w, "zero key lifetime", func(r *row, sp *stateproof.StateProof) {
		p, err := noLifeTree.Prove([]uint64{0})
		must(err)
		sp.PartProofs = *p
		r.Voters = hex.EncodeToString(noLifeTree.Root())
		v := sp.Reveals[0]
		v.Part = noLife[0]
		sp.Reveals[0] = v
	})

	// The signature commitment, then the coins.
	emit(w, "SigCommit root", func(_ *row, sp *stateproof.StateProof) { sp.SigCommit[0] ^= 1 })
	emit(w, "slot L", reveal(func(v *stateproof.Reveal) { v.SigSlot.L = 1<<64 - 1 }))
	emit(w, "position without a reveal", func(_ *row, sp *stateproof.StateProof) { sp.PositionsToReveal[0] = 5 })
	emit(w, "coin out of range", func(_ *row, sp *stateproof.StateProof) { sp.SignedWeight = 1 << 60 })
}

func check(path string) {
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<24)
	n, bad := 0, 0
	for sc.Scan() {
		var r row
		must(json.Unmarshal(sc.Bytes(), &r))
		n++
		if got := validate(&r); got != r.Err {
			bad++
			fmt.Printf("%s: recorded %q, go answers %q\n", r.Name, r.Err, got)
		}
	}
	must(sc.Err())
	fmt.Printf("%d cases, %d differ\n", n, bad)
	if n == 0 || bad != 0 {
		os.Exit(1)
	}
}

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "write":
		write()
	case len(os.Args) == 2 && os.Args[1] == "weights":
		weights()
	case len(os.Args) == 3 && os.Args[1] == "check":
		check(os.Args[2])
	default:
		must(fmt.Errorf("usage: stateproof-verify-oracle write | weights | check <file>"))
	}
}

// weights covers every first valid round around the attested one for a few
// totals, and the largest totals at the turning points of the schedule.
func weights() {
	row := func(version protocol.ConsensusVersion, total uint64, firstValid basics.Round) {
		hdr := bookkeeping.BlockHeader{Round: interval}
		hdr.CurrentProtocol = version
		hdr.StateProofTracking = map[protocol.StateProofType]bookkeeping.StateProofTrackingData{
			protocol.StateProofBasic: {StateProofOnlineTotalWeight: basics.MicroAlgos{Raw: total}},
		}
		out, err := json.Marshal([]any{version, total, firstValid,
			verify.AcceptableStateProofWeight(&hdr, firstValid, logging.Base())})
		if err != nil {
			panic(err)
		}
		fmt.Println(string(out))
	}
	for _, total := range []uint64{1, 10, totalWeight} {
		for r := basics.Round(lastAttested - 2); r <= lastAttested+interval+2; r++ {
			row(protocol.ConsensusV41, total, r)
		}
	}
	for _, total := range []uint64{0, 2, 3, 7, 1 << 32, 1<<53 + 1, 10_000_000_000_000_000, 1 << 63, math.MaxUint64} {
		for _, r := range []basics.Round{0, 256, 512, 513, 640, 641, 700, 767, 768, 769, 5000} {
			row(protocol.ConsensusV41, total, r)
		}
	}
	// without state proofs, and unknown
	for _, version := range []protocol.ConsensusVersion{protocol.ConsensusV33, "none"} {
		for _, r := range []basics.Round{0, 255, 256, 257, 512} {
			row(version, 10, r)
		}
	}
}
