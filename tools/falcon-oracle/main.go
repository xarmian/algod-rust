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

// falcon-oracle replays the malformed-input / trailing-byte parity corpus of
// the deterministic Falcon layer (crates/core/algo-falcon/tests/fixtures/
// falcon/parity_cases.jsonl) through go-algorand's real crypto package
// (crypto.VerifyFalcon1024/512, Falcon{1024,512}Signature.
// GetFixedLengthHashableRepresentation / IsSaltVersionEqual) and
// github.com/algorand/falcon (cfalcon) directly, and writes one JSON line of
// go's answer per input line to parity_go.jsonl.
//
// Build and run (Linux/WSL; go-algorand's crypto package links libsodium and
// falcon through cgo, so run `make libsodium` in ../go-algorand first, and use
// the same toolchain the other oracles use):
//
//	cd tools/falcon-oracle
//	GOTOOLCHAIN=go1.27.4 go build -o /tmp/falcon-oracle .
//	/tmp/falcon-oracle --in ../../crates/core/algo-falcon/tests/fixtures/falcon/parity_cases.jsonl \
//	                   --out ../../crates/core/algo-falcon/tests/fixtures/falcon/parity_go.jsonl
//
// (the go.mod `replace` points at ../../../go-algorand, which must be checked
// out at v5.1.1-stable; this is the same arrangement as
// tools/falcon-vector-capture). The Rust side regenerates the input with
// `REGEN_FALCON_PARITY_CORPUS=1 cargo test -p algo-falcon --lib corpus_parity::regen`
// and `cargo test -p algo-falcon --lib corpus_parity` replays go's answers
// against the pure-Rust port and the vendored C library.
//
// Input line kinds (see src/corpus_parity.rs for the generator):
//
//	{"op":"blob","id":ID,"hex":HEX}                      a reusable byte string
//	{"op":"case","name":..,"class":..,"scheme":1024|512,"pk":F,"sig":F,"msg":F}
//	{"op":"keygen","name":..,"scheme":..,"seed":HEX}
//	{"op":"sign","name":..,"scheme":..,"seed":HEX,"msg":F}
//
// where a field F is either a literal hex string or a derived blob
// {"id":ID,"patch":[[offset,"hex"],..],"trunc":N,"append":"hex"}: the bytes of
// blob ID, with the patches written over them, cut to N bytes (if present),
// then extended by the appended bytes. Output lines carry the same index "i".
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/protocol"

	cfalcon "github.com/algorand/falcon"
)

// rawMsg is a crypto.Hashable whose HashRep is exactly its bytes.
type rawMsg []byte

func (m rawMsg) ToBeHashed() (protocol.HashID, []byte) { return "", []byte(m) }

type derived struct {
	ID     string              `json:"id"`
	Patch  [][]json.RawMessage `json:"patch"`
	Trunc  *int                `json:"trunc"`
	Append string              `json:"append"`
}

type line struct {
	Op     string          `json:"op"`
	ID     string          `json:"id"`
	Hex    string          `json:"hex"`
	Name   string          `json:"name"`
	Class  string          `json:"class"`
	Scheme int             `json:"scheme"`
	PK     json.RawMessage `json:"pk"`
	Sig    json.RawMessage `json:"sig"`
	Msg    json.RawMessage `json:"msg"`
	Seed   string          `json:"seed"`
}

type verifyRes struct {
	OK   bool   `json:"ok"`
	Cls  string `json:"cls"` // ok | pubkey_size | empty | code
	Code *int   `json:"code"`
	Err  string `json:"err"`
}

type convertRes struct {
	OK    bool   `json:"ok"`
	Cls   string `json:"cls"` // ok | short | code
	Code  *int   `json:"code"`
	CtSha string `json:"ct_sha"`
	Err   string `json:"err"`
}

type caseOut struct {
	I       int        `json:"i"`
	Op      string     `json:"op"`
	Name    string     `json:"name"`
	Verify  verifyRes  `json:"verify"`
	Convert convertRes `json:"convert"`
	Salt    int        `json:"salt"`
	// IsSaltV0 is go's Falcon{1024,512}Signature.IsSaltVersionEqual(0).
	IsSaltV0 bool `json:"salt_eq0"`
}

type keygenOut struct {
	I     int    `json:"i"`
	Op    string `json:"op"`
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	PkSha string `json:"pk_sha"`
	SkSha string `json:"sk_sha"`
	Err   string `json:"err"`
}

type signOut struct {
	I      int    `json:"i"`
	Op     string `json:"op"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	SigLen int    `json:"sig_len"`
	SigSha string `json:"sig_sha"`
	PkSha  string `json:"pk_sha"`
	Err    string `json:"err"`
}

type blobOut struct {
	I  int    `json:"i"`
	Op string `json:"op"`
}

var codeRe = regexp.MustCompile(`error code (?:is )?(-?\d+)`)

func codeOf(err error) *int {
	m := codeRe.FindStringSubmatch(err.Error())
	if m == nil {
		return nil
	}
	n, e := strconv.Atoi(m[1])
	if e != nil {
		return nil
	}
	return &n
}

func sha(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "falcon-oracle:", err)
		os.Exit(1)
	}
}

func resolve(blobs map[string][]byte, raw json.RawMessage) []byte {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		b, e := hex.DecodeString(s)
		must(e)
		return b
	}
	var d derived
	must(json.Unmarshal(raw, &d))
	base, ok := blobs[d.ID]
	if !ok {
		must(fmt.Errorf("unknown blob %q", d.ID))
	}
	out := append([]byte(nil), base...)
	for _, p := range d.Patch {
		var off int
		var h string
		must(json.Unmarshal(p[0], &off))
		must(json.Unmarshal(p[1], &h))
		b, e := hex.DecodeString(h)
		must(e)
		copy(out[off:], b)
	}
	if d.Trunc != nil {
		out = out[:*d.Trunc]
	}
	if d.Append != "" {
		b, e := hex.DecodeString(d.Append)
		must(e)
		out = append(out, b...)
	}
	return out
}

func runCase(i int, l line, blobs map[string][]byte) caseOut {
	pk := resolve(blobs, l.PK)
	sig := resolve(blobs, l.Sig)
	msg := resolve(blobs, l.Msg)
	out := caseOut{I: i, Op: "case", Name: l.Name}

	// verify: the exact path go-algorand's transaction/logicsig code uses.
	var verr error
	if l.Scheme == 1024 {
		verr = crypto.VerifyFalcon1024(rawMsg(msg), pk, sig)
	} else {
		verr = crypto.VerifyFalcon512(rawMsg(msg), pk, sig)
	}
	if verr == nil {
		out.Verify = verifyRes{OK: true, Cls: "ok"}
	} else {
		out.Verify = verifyRes{Err: verr.Error(), Code: codeOf(verr)}
		switch {
		case out.Verify.Code != nil:
			out.Verify.Cls = "code"
		case len(sig) == 0 && ((l.Scheme == 1024 && len(pk) == crypto.Falcon1024PublicKeySize) ||
			(l.Scheme == 512 && len(pk) == crypto.Falcon512PublicKeySize)):
			out.Verify.Cls = "empty"
		default:
			out.Verify.Cls = "pubkey_size"
		}
	}

	// convert: go-algorand's GetFixedLengthHashableRepresentation.
	var ct []byte
	var cerr error
	if l.Scheme == 1024 {
		ct, cerr = crypto.Falcon1024Signature(sig).GetFixedLengthHashableRepresentation()
	} else {
		ct, cerr = crypto.Falcon512Signature(sig).GetFixedLengthHashableRepresentation()
	}
	if cerr == nil {
		out.Convert = convertRes{OK: true, Cls: "ok", CtSha: sha(ct)}
	} else {
		out.Convert = convertRes{Err: cerr.Error(), Code: codeOf(cerr)}
		if out.Convert.Code != nil {
			out.Convert.Cls = "code"
		} else {
			out.Convert.Cls = "short"
		}
	}

	// salt version: cfalcon's SaltVersion (len<2 -> 0, else sig[1]).
	if l.Scheme == 1024 {
		out.Salt = int(cfalcon.CompressedSignature(sig).SaltVersion())
		out.IsSaltV0 = crypto.Falcon1024Signature(sig).IsSaltVersionEqual(0)
	} else {
		out.Salt = int(cfalcon.Det512CompressedSignature(sig).SaltVersion())
		out.IsSaltV0 = crypto.Falcon512Signature(sig).IsSaltVersionEqual(0)
	}
	return out
}

func runKeygen(i int, l line) keygenOut {
	seed, e := hex.DecodeString(l.Seed)
	must(e)
	out := keygenOut{I: i, Op: "keygen", Name: l.Name}
	if l.Scheme == 1024 {
		pk, sk, err := cfalcon.GenerateKey(seed)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		out.OK, out.PkSha, out.SkSha = true, sha(pk[:]), sha(sk[:])
	} else {
		pk, sk, err := cfalcon.Det512GenerateKey(seed)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		out.OK, out.PkSha, out.SkSha = true, sha(pk[:]), sha(sk[:])
	}
	return out
}

func runSign(i int, l line, blobs map[string][]byte) signOut {
	seed, e := hex.DecodeString(l.Seed)
	must(e)
	msg := resolve(blobs, l.Msg)
	out := signOut{I: i, Op: "sign", Name: l.Name}
	if l.Scheme == 1024 {
		pk, sk, err := cfalcon.GenerateKey(seed)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		sig, err := sk.SignCompressed(msg)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		out.OK, out.SigLen, out.SigSha, out.PkSha = true, len(sig), sha(sig), sha(pk[:])
	} else {
		pk, sk, err := cfalcon.Det512GenerateKey(seed)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		sig, err := sk.SignCompressed(msg)
		if err != nil {
			out.Err = err.Error()
			return out
		}
		out.OK, out.SigLen, out.SigSha, out.PkSha = true, len(sig), sha(sig), sha(pk[:])
	}
	return out
}

func main() {
	in := flag.String("in", "", "input corpus (JSONL)")
	outPath := flag.String("out", "", "output file (JSONL)")
	flag.Parse()
	if *in == "" || *outPath == "" {
		must(fmt.Errorf("usage: falcon-oracle --in CASES --out RESULTS"))
	}
	f, err := os.Open(*in)
	must(err)
	defer f.Close()
	o, err := os.Create(*outPath)
	must(err)
	defer o.Close()
	w := bufio.NewWriterSize(o, 1<<20)
	defer w.Flush()
	enc := json.NewEncoder(w)

	blobs := map[string][]byte{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	i := 0
	for sc.Scan() {
		var l line
		must(json.Unmarshal(sc.Bytes(), &l))
		switch l.Op {
		case "blob":
			b, e := hex.DecodeString(l.Hex)
			must(e)
			blobs[l.ID] = b
			must(enc.Encode(blobOut{I: i, Op: "blob"}))
		case "case":
			must(enc.Encode(runCase(i, l, blobs)))
		case "keygen":
			must(enc.Encode(runKeygen(i, l)))
		case "sign":
			must(enc.Encode(runSign(i, l, blobs)))
		default:
			must(fmt.Errorf("line %d: unknown op %q", i, l.Op))
		}
		i++
	}
	must(sc.Err())
}
