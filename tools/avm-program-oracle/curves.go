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
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"math/rand"
	"strings"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	bls12381fp "github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	bn254fp "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/crypto/secp256k1"
	"github.com/algorand/go-algorand/data/transactions/logic"
	"github.com/algorand/go-algorand/protocol"
)

// ecGroup is one of the four groups of the ec_* opcodes: its immediate, a
// multiple of the generator, a point on the curve but outside the prime order
// subgroup (nil where there is none), and the sizes and moduli.
type ecGroup struct {
	imm     byte
	mul     func(k int64) []byte
	outside []byte
	field   int // bytes of a base field element
	size    int // bytes of a point
	p, r    *big.Int
}

func flat(parts ...[]byte) []byte { return cat(parts...) }

func ecGroups() []ecGroup {
	_, _, bn1, bn2 := bn254.Generators()
	_, _, bl1, bl2 := bls12381.Generators()

	bnG2 := func(p *bn254.G2Affine) []byte {
		a, b, c, d := p.X.A0.Bytes(), p.X.A1.Bytes(), p.Y.A0.Bytes(), p.Y.A1.Bytes()
		return flat(a[:], b[:], c[:], d[:])
	}
	blG1 := func(p *bls12381.G1Affine) []byte {
		a, b := p.X.Bytes(), p.Y.Bytes()
		return flat(a[:], b[:])
	}
	blG2 := func(p *bls12381.G2Affine) []byte {
		a, b, c, d := p.X.A0.Bytes(), p.X.A1.Bytes(), p.Y.A0.Bytes(), p.Y.A1.Bytes()
		return flat(a[:], b[:], c[:], d[:])
	}

	// The curve's b, from the generator: b = y^2 - x^3. Then the first x with a
	// square x^3 + b whose point is not in the subgroup.
	var bnOut bn254.G2Affine
	{
		var b, t bn254.E2
		b.Square(&bn2.Y)
		t.Square(&bn2.X).Mul(&t, &bn2.X)
		b.Sub(&b, &t)
		for i := uint64(1); ; i++ {
			bnOut.X.A0.SetUint64(i)
			bnOut.X.A1.SetZero()
			t.Square(&bnOut.X).Mul(&t, &bnOut.X).Add(&t, &b)
			if t.Legendre() != 1 {
				continue
			}
			bnOut.Y.Sqrt(&t)
			if !bnOut.IsInSubGroup() {
				break
			}
		}
	}
	var blOut1 bls12381.G1Affine
	{
		var b, t bls12381fp.Element
		b.Square(&bl1.Y)
		t.Square(&bl1.X).Mul(&t, &bl1.X)
		b.Sub(&b, &t)
		for i := uint64(1); ; i++ {
			blOut1.X.SetUint64(i)
			t.Square(&blOut1.X).Mul(&t, &blOut1.X).Add(&t, &b)
			if blOut1.Y.Sqrt(&t) != nil && !blOut1.IsInSubGroup() {
				break
			}
		}
	}
	var blOut2 bls12381.G2Affine
	{
		var b, t bls12381.E2
		b.Square(&bl2.Y)
		t.Square(&bl2.X).Mul(&t, &bl2.X)
		b.Sub(&b, &t)
		for i := uint64(1); ; i++ {
			blOut2.X.A0.SetUint64(i)
			blOut2.X.A1.SetZero()
			t.Square(&blOut2.X).Mul(&t, &blOut2.X).Add(&t, &b)
			if t.Legendre() != 1 {
				continue
			}
			blOut2.Y.Sqrt(&t)
			if !blOut2.IsInSubGroup() {
				break
			}
		}
	}
	return []ecGroup{
		{0, func(k int64) []byte {
			var p bn254.G1Affine
			p.ScalarMultiplication(&bn1, big.NewInt(k))
			a, b := p.X.Bytes(), p.Y.Bytes()
			return flat(a[:], b[:])
		}, nil, 32, 64, bn254fp.Modulus(), bn254fr.Modulus()},
		{1, func(k int64) []byte {
			var p bn254.G2Affine
			p.ScalarMultiplication(&bn2, big.NewInt(k))
			return bnG2(&p)
		}, bnG2(&bnOut), 32, 128, bn254fp.Modulus(), bn254fr.Modulus()},
		{2, func(k int64) []byte {
			var p bls12381.G1Affine
			p.ScalarMultiplication(&bl1, big.NewInt(k))
			return blG1(&p)
		}, blG1(&blOut1), 48, 96, bls12381fp.Modulus(), bls12381fr.Modulus()},
		{3, func(k int64) []byte {
			var p bls12381.G2Affine
			p.ScalarMultiplication(&bl2, big.NewInt(k))
			return blG2(&p)
		}, blG2(&blOut2), 48, 192, bls12381fp.Modulus(), bls12381fr.Modulus()},
	}
}

func (o *oracle) curves() {
	op := func(code, imm byte, args ...[]byte) {
		var p []byte
		for _, a := range args {
			p = append(p, pushBytes(a)...)
		}
		o.emit(caseIn{program: append(p, code, imm)}, latest)
	}
	groups := ecGroups()
	be := func(v *big.Int, n int) []byte { return v.FillBytes(make([]byte, n)) }
	sub := func(a *big.Int, d int64) *big.Int { return new(big.Int).Sub(a, big.NewInt(d)) }
	for gi, g := range groups {
		zero := make([]byte, g.size)
		p1, p2 := g.mul(1), g.mul(2)
		off := append([]byte{}, p1...)
		off[g.size-1] ^= 1
		big1 := flat(be(g.p, g.field), p1[g.field:])                 // x = p
		big2 := flat(p1[:g.size-g.field], be(sub(g.p, -1), g.field)) // last element = p+1
		noY := flat(p1[:g.size/2], make([]byte, g.size/2))
		points := [][]byte{p1, p2, g.mul(-1), zero, off, big1, big2, noY, {}, p1[1:], flat(p1, p2), flat(p1, zero), flat(zero, zero), flat(p1, off), flat(p1, []byte{1})}
		if g.outside != nil {
			points = append(points, g.outside, flat(p1, g.outside))
		}
		for _, p := range points {
			op(0xe0, g.imm, p, p1) // ec_add
			op(0xe0, g.imm, p1, p)
			op(0xe4, g.imm, p)                   // ec_subgroup_check
			op(0xe1, g.imm, p, []byte{5})        // ec_scalar_mul
			op(0xe3, g.imm, p, be(g.r, 32))      // ec_multi_scalar_mul
			op(0xe3, g.imm, p, fill(64, 1))      //
			other := groups[gi^1]                // its pairing partner
			op(0xe2, g.imm, p, other.mul(1))     // ec_pairing_check
			op(0xe2, g.imm, p, other.mul(1)[1:]) //
			op(0xe2, other.imm, other.mul(1), p)
			op(0xe2, g.imm, p, flat(other.mul(1), make([]byte, other.size)))
			op(0xe2, g.imm, p, nil)
		}
		// Outside the subgroup the product depends on how gnark splits the scalar,
		// and on the number of points (MultiMulSmall or MultiExp).
		if g.outside != nil {
			var ks []byte
			for k := byte(0); k < 4; k++ {
				h := sha512.Sum512_256([]byte{k})
				ks = append(ks, h[:]...)
				op(0xe1, g.imm, g.outside, h[:16+4*k])
				op(0xe1, g.imm, g.outside, h[:])
			}
			op(0xe1, g.imm, g.outside, bytes.Repeat([]byte{0xff}, 32))
			two := flat(g.outside, p1)
			op(0xe3, g.imm, two, ks[:64])
			op(0xe3, g.imm, flat(two, g.outside), ks[:96])
			op(0xe3, g.imm, flat(two, two), ks)
		}
		op(0xe0, g.imm, zero, zero)
		// e(aP, Q) e(-P, aQ) = 1
		other := groups[gi^1]
		op(0xe2, g.imm, flat(g.mul(3), g.mul(-1)), flat(other.mul(1), other.mul(3)))
		op(0xe2, g.imm, flat(g.mul(3), g.mul(-1)), flat(other.mul(1), other.mul(4)))
		op(0xe2, g.imm, nil, nil)
		for _, k := range [][]byte{{}, {0}, be(g.r, 32), be(sub(g.r, 1), 32), be(sub(g.r, -1), 32), fill(32, 0xf0), fill(33, 1), make([]byte, 33)} {
			op(0xe1, g.imm, p2, k)
			op(0xe1, g.imm, zero, k)
			op(0xe3, g.imm, p2, k)
		}
		op(0xe3, g.imm, nil, nil)
		op(0xe3, g.imm, flat(p1, p2, zero), flat(be(big.NewInt(7), 32), be(sub(g.r, 2), 32), fill(32, 9)))
		many := []byte{}
		for k := int64(1); k <= 5; k++ {
			many = append(many, g.mul(k)...)
		}
		op(0xe3, g.imm, many, fill(160, 1))
		n := g.field
		if gi%2 == 1 {
			n *= 2 // ec_map_to a second group takes an element of Fp2
		}
		one := make([]byte, n)
		one[n-1] = 1
		for _, f := range [][]byte{make([]byte, n), one, fill(n, 0), fill(n, 1), be(sub(g.p, 1), n), be(g.p, n), {}, one[1:], fill(n, 0x17)} {
			op(0xe5, g.imm, f)
		}
		if n > g.field {
			op(0xe5, g.imm, flat(make([]byte, g.field), be(g.p, g.field)))
			op(0xe5, g.imm, flat(be(sub(g.p, 1), g.field), be(sub(g.p, 1), g.field)))
		}
	}
}

// signatures covers the verify opcodes: a good input, then every argument
// damaged, short and long.
func (o *oracle) signatures() {
	sweep := func(version int, tail []byte, good ...[]byte) {
		run := func(args ...[]byte) {
			var p []byte
			for _, a := range args {
				p = append(p, pushBytes(a)...)
			}
			o.emit(caseIn{program: append(p, tail...)}, version)
		}
		run(good...)
		for i := range good {
			with := func(a []byte) {
				args := append([][]byte{}, good...)
				args[i] = a
				run(args...)
			}
			if len(good[i]) > 0 {
				flipped := append([]byte{}, good[i]...)
				flipped[len(flipped)-1] ^= 1
				with(flipped)
				flipped = append([]byte{}, good[i]...)
				flipped[0] ^= 0x80
				with(flipped)
				with(good[i][1:])
				with(make([]byte, len(good[i])))
				ff := make([]byte, len(good[i]))
				for j := range ff {
					ff[j] = 0xff
				}
				with(ff)
			}
			with(append([]byte{0}, good[i]...))
			with(append(append([]byte{}, good[i]...), 0))
			with(nil)
		}
	}
	msg := sha512.Sum512_256([]byte("testdata"))

	// ed25519verify_bare
	edKey := ed25519.NewKeyFromSeed(fill(32, 9))
	sweep(latest, []byte{0x84}, []byte("a message"), ed25519.Sign(edKey, []byte("a message")), edKey.Public().(ed25519.PublicKey))
	sweep(latest, []byte{0x04}, []byte("a message"), ed25519.Sign(edKey, []byte("a message")), edKey.Public().(ed25519.PublicKey))
	for _, op := range []byte{0x84, 0x04} {
		verify := func(msg, sig, key []byte) {
			o.emit(caseIn{program: cat(pushBytes(msg), pushBytes(sig), pushBytes(key), []byte{op})}, latest)
		}
		for _, s := range edgeSignatures {
			verify(must(hex.DecodeString(s[0])), must(hex.DecodeString(s[2])), must(hex.DecodeString(s[1])))
		}
		for _, s := range smallOrderPoints {
			point := must(hex.DecodeString(s))
			verify([]byte("Zcash"), cat(point, make([]byte, 32)), point)
			verify([]byte("Zcash"), cat(point, make([]byte, 32)), edKey.Public().(ed25519.PublicKey))
		}
	}
	// a signature over the program itself takes arguments
	var seed crypto.Seed
	copy(seed[:], fill(32, 9))
	secrets := crypto.GenerateSignatureSecrets(seed)
	program := asm("arg 0; arg 1; arg 2; ed25519verify")
	full := append([]byte{latest}, program...)
	sig := secrets.Sign(logic.Msg{ProgramHash: crypto.HashObj(logic.Program(full)), Data: []byte("data")})
	o.emit(caseIn{program: program, args: [][]byte{[]byte("data"), sig[:], secrets.SignatureVerifier[:]}}, latest)
	o.emit(caseIn{program: program, args: [][]byte{[]byte("datA"), sig[:], secrets.SignatureVerifier[:]}}, latest)

	// ecdsa over secp256k1
	k1 := secp256k1.S256()
	sk := fill(32, 0x21)
	px, py := k1.ScalarBaseMult(sk)
	x, y := px.FillBytes(make([]byte, 32)), py.FillBytes(make([]byte, 32))
	sig1 := must(secp256k1.Sign(msg[:], sk))
	r1, s1 := sig1[:32], sig1[32:64]
	sweep(latest, []byte{0x05, 0}, msg[:], r1, s1, x, y)
	sweep(5, []byte{0x05, 0}, msg[:], r1, s1, x, y)
	n := k1.Params().N
	high := new(big.Int).Sub(n, new(big.Int).SetBytes(s1)).FillBytes(make([]byte, 32))
	order := n.FillBytes(make([]byte, 32))
	ecdsa := func(version int, curve byte, args ...[]byte) {
		var p []byte
		for _, a := range args {
			p = append(p, pushBytes(a)...)
		}
		o.emit(caseIn{program: append(p, 0x05, curve)}, version)
	}
	ecdsa(latest, 0, msg[:], r1, high, x, y)
	ecdsa(latest, 0, msg[:], order, s1, x, y)
	ecdsa(latest, 0, msg[:], r1, order, x, y)
	compressed := append([]byte{2 + y[31]&1}, x...)
	sweep(latest, []byte{0x06, 0}, compressed)
	sweep(5, []byte{0x06, 0}, compressed)
	for _, first := range []byte{0, 1, 2, 3, 4, 5, 6, 7} {
		o.emit(caseIn{program: append(pushBytes(append([]byte{first}, x...)), 0x06, 0)}, latest)
	}
	for id := uint64(0); id < 5; id++ {
		o.emit(caseIn{program: cat(pushBytes(msg[:]), pushInt(id), pushBytes(r1), pushBytes(s1), []byte{0x07, 0})}, latest)
	}

	// ecdsa over secp256r1, a fixed signature (Go's is not deterministic)
	h := func(s string) []byte { return must(hex.DecodeString(s)) }
	x2, y2 := h("4862227ae813aba1b5eb1481b08fa0b3f8d3fec9a35e31f997397d4f87dd45df"), h("a2681e878625fa1e9375f7a90ea70171939ff4660a56426c6401319fd5df28e5")
	r2, s2 := h("af68083e4d09ed721b67db3c2823942559c1a29b1178dbbcf148f3647408915a"), h("b6463ea21b152286c5dcaec9672f2a747efadb911289038aeb18e0a4451c9bd2")
	sweep(latest, []byte{0x05, 1}, msg[:], r2, s2, x2, y2)
	sweep(6, []byte{0x05, 1}, msg[:], r2, s2, x2, y2)
	// before v38 EnablePrecheckECDSACurve is off
	for _, proto := range []protocol.ConsensusVersion{protocol.ConsensusV37, protocol.ConsensusV38} {
		for _, key := range [][2][]byte{{x2, y2}, {y2, x2}, {nil, nil}, {x2, append([]byte{1}, y2...)}, {x, y}} {
			p := cat(pushBytes(msg[:]), pushBytes(r2), pushBytes(s2), pushBytes(key[0]), pushBytes(key[1]), []byte{0x05, 1})
			o.emit(caseIn{program: p, proto: proto}, 7)
		}
	}
	n2 := elliptic.P256().Params().N
	ecdsa(latest, 1, msg[:], r2, new(big.Int).Sub(n2, new(big.Int).SetBytes(s2)).FillBytes(make([]byte, 32)), x2, y2)
	ecdsa(latest, 1, msg[:], n2.FillBytes(make([]byte, 32)), s2, x2, y2)
	ecdsa(latest, 1, msg[:], r2, n2.FillBytes(make([]byte, 32)), x2, y2)
	compressed2 := append([]byte{2 + y2[31]&1}, x2...)
	sweep(latest, []byte{0x06, 1}, compressed2)
	for _, first := range []byte{0, 1, 2, 3, 4, 5, 6, 7} {
		o.emit(caseIn{program: append(pushBytes(append([]byte{first}, x2...)), 0x06, 1)}, latest)
	}
	for id := uint64(0); id < 5; id++ {
		o.emit(caseIn{program: cat(pushBytes(msg[:]), pushInt(id), pushBytes(r2), pushBytes(s2), []byte{0x07, 1})}, latest)
	}

	// vrf_verify
	pk, sk2 := crypto.VrfKeygenFromSeed([32]byte(fill(32, 0x33)))
	proof, _ := sk2.Prove(vrfMessage("alpha"))
	sweep(latest, []byte{0xd0, 0}, []byte("alpha"), proof[:], pk[:])
}

type vrfMessage string

func (m vrfMessage) ToBeHashed() (protocol.HashID, []byte) { return "", []byte(m) }

// ---- random programs ----

var randomInts = []uint64{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257, 997, 998, 999, 1000, 4095, 4096, 4097,
	1 << 31, 1<<31 - 1, 1 << 32, 1<<32 - 1, 1 << 63, 1<<63 - 1, 1<<64 - 1, 1<<64 - 2}

func randomBytes(r *rand.Rand) []byte {
	texts := []string{"", "a", "abc", "aGVsbG8=", "aGVsbG8", `{"a":1,"b":"x","c":{"d":[1,2]}}`, "a\x00b"}
	switch r.Intn(6) {
	case 0, 1:
		return []byte(texts[r.Intn(len(texts))])
	case 2:
		b := make([]byte, r.Intn(12))
		r.Read(b)
		return b
	case 3:
		return make([]byte, []int{1, 8, 31, 32, 33, 64, 65, 80}[r.Intn(8)])
	case 4:
		b := make([]byte, []int{8, 32, 33, 64, 65, 96, 128, 200}[r.Intn(8)])
		r.Read(b)
		return b
	default:
		b := make([]byte, r.Intn(70))
		for i := range b {
			b[i] = 0xff
		}
		return b
	}
}

// random emits programs of up to a dozen opcodes of the version, each fed
// arguments that mostly have the types it wants, with random immediates.
func (o *oracle) random(r *rand.Rand, count int) {
	specs := map[int][]logic.OpSpec{}
	for _, v := range versions(3) {
		for _, s := range logic.OpcodesByVersion(uint64(v)) {
			// Application opcodes only ever fail on the mode.
			if s.Modes&logic.ModeSig != 0 || r.Intn(20) == 0 {
				specs[v] = append(specs[v], s)
			}
		}
	}
	for range count {
		v := 3 + r.Intn(latest-2)
		if r.Intn(3) == 0 {
			v = latest
		}
		var p []byte
		push := func(kind string) {
			if kind == "any" && r.Intn(2) == 0 || kind == "uint64" != (r.Intn(40) == 0) {
				if r.Intn(4) == 0 {
					p = append(p, pushInt(r.Uint64()>>r.Intn(64))...)
				} else {
					p = append(p, pushInt(randomInts[r.Intn(len(randomInts))])...)
				}
			} else {
				p = append(p, pushBytes(randomBytes(r))...)
			}
		}
		for range r.Intn(4) {
			push("any")
		}
		for range 1 + r.Intn(10) {
			s := specs[v][r.Intn(len(specs[v]))]
			for _, a := range s.Arg.Types {
				if r.Intn(5) != 0 {
					push(a.AVMType.String())
				}
			}
			switch {
			case s.Name == "err" || s.Name == "return":
				if r.Intn(4) != 0 {
					continue
				}
				p = append(p, s.Opcode)
			case s.Name == "intcblock":
				p = append(p, s.Opcode, 2, byte(r.Intn(100)), 0xc8, 1)
			case s.Name == "bytecblock":
				p = append(p, s.Opcode, 2, 0, 3, 'a', 'b', 'c')
			case s.Name == "pushints" || s.Name == "pushbytess":
				p = append(p, s.Opcode, 2, 1, 7, 1, 8)
			case s.Name == "pushint":
				push("uint64")
			case s.Name == "pushbytes":
				push("[]byte")
			case s.Name == "switch" || s.Name == "match":
				p = append(p, s.Opcode, 2, 0, byte(r.Intn(6)), 0, byte(r.Intn(6)))
			case s.Size == 0: // varint branch
				p = append(p, s.Opcode, byte(r.Intn(12)*2))
			case strings.Contains("b bz bnz callsub", s.Name):
				p = append(p, s.Opcode, 0, byte(r.Intn(6)))
			default:
				p = append(p, s.Opcode)
				if s.SubOpcode != 0 {
					p = append(p, s.SubOpcode)
				}
				for range s.Immediates {
					imm := byte(r.Intn(4))
					if r.Intn(3) == 0 {
						imm = byte(r.Intn(70))
					}
					if r.Intn(20) == 0 {
						imm = byte(r.Intn(256))
					}
					p = append(p, imm)
				}
			}
		}
		if r.Intn(30) == 0 {
			p = p[:r.Intn(len(p)+1)]
		}
		if r.Intn(30) == 0 && len(p) > 0 {
			p[r.Intn(len(p))] = byte(r.Intn(256))
		}
		c := caseIn{program: p}
		if r.Intn(3) == 0 {
			c.group, c.index = 1, r.Intn(len(o.groups[1]))
		}
		for range r.Intn(3) {
			c.args = append(c.args, randomBytes(r))
		}
		o.emit(c, v)
	}
}
