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

// Command avm-assembler-oracle writes what go-algorand's logic.AssembleString
// and logic.Disassemble say about a table of sources and programs: the bytecode,
// every error and warning text, and the disassembly.
//
// Its output is crates/core/algo-avm/tests/fixtures/assembler_oracle.jsonl, which
// tests/assembler_oracle_parity.rs compares algod-rust's assembler and
// disassembler against.
//
//	mkdir -p ../go-algorand/cmd/avm-assembler-oracle
//	cp tools/avm-assembler-oracle/*.go ../go-algorand/cmd/avm-assembler-oracle/
//	(cd ../go-algorand && make libsodium && go build -o /tmp/avm-assembler-oracle ./cmd/avm-assembler-oracle)
//	rm -r ../go-algorand/cmd/avm-assembler-oracle
//	/tmp/avm-assembler-oracle > crates/core/algo-avm/tests/fixtures/assembler_oracle.jsonl
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strings"

	"github.com/algorand/go-algorand/data/transactions/logic"
)

const latest = logic.LogicVersion

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func versions(from int) (vs []int) {
	for v := from; v <= latest; v++ {
		vs = append(vs, v)
	}
	return vs
}

func main() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	a := &asmOracle{out: enc, seen: map[string]bool{}}
	a.asmRows()
	a.disassemblies()
	fmt.Fprintln(os.Stderr, a.rows, "rows")
}

// asmRow is what go's assembler says about a source, or its disassembler about
// a program. "; " in Source stands for a line break.
type asmRow struct {
	Source   string   `json:"s,omitempty"`
	Versions []int    `json:"v,omitempty"` // first and last version with this outcome
	Code     string   `json:"b,omitempty"` // without the version; "#" and its SHA-256 when long
	Errors   []string `json:"e,omitempty"`
	Warnings []string `json:"w,omitempty"`

	Program string `json:"d,omitempty"`
	Text    string `json:"t,omitempty"`
	Failure string `json:"f,omitempty"`
}

type asmOracle struct {
	out  *json.Encoder
	seen map[string]bool
	rows int
}

func (o *asmOracle) emit(row *asmRow) {
	if err := o.out.Encode(row); err != nil {
		panic(err)
	}
	o.rows++
}

func (o *asmOracle) source(s string, versions ...int) {
	if o.seen[s] {
		return
	}
	o.seen[s] = true
	var order []string
	byOutcome := map[string]*asmRow{}
	for _, v := range versions {
		row, ok := assembleAt(s, v)
		if !ok {
			continue
		}
		key := string(must(json.Marshal(row)))
		if have, dup := byOutcome[key]; dup {
			have.Versions = []int{have.Versions[0], v}
			continue
		}
		row.Versions = []int{v}
		byOutcome[key] = row
		order = append(order, key)
	}
	for _, k := range order {
		o.emit(byOutcome[k])
	}
}

func asmText(s string, v int) string {
	return fmt.Sprintf("#pragma version %d\n%s\n", v, strings.ReplaceAll(s, "; ", "\n"))
}

// assembleAt is false where go's assembler panics.
func assembleAt(s string, v int) (row *asmRow, ok bool) {
	defer func() {
		if recover() != nil {
			row, ok = nil, false
		}
	}()
	text := asmText(s, v)
	ops, _ := logic.AssembleString(text)
	row = &asmRow{Source: s}
	if len(ops.Program) > 0 {
		row.Code = hex.EncodeToString(ops.Program[1:])
		if len(ops.Program) > 500 {
			row.Code = fmt.Sprintf("#%x", sha256.Sum256(ops.Program[1:]))
		}
	}
	for _, e := range ops.Errors {
		row.Errors = append(row.Errors, e.Error())
	}
	for _, w := range ops.Warnings {
		row.Warnings = append(row.Warnings, w.Error())
	}
	return row, true
}

func (o *asmOracle) disassemble(program []byte) {
	row := &asmRow{Program: hex.EncodeToString(program)}
	if o.seen[row.Program] {
		return
	}
	o.seen[row.Program] = true
	text, err := logic.Disassemble(program)
	if err != nil {
		row.Failure = err.Error()
	} else {
		row.Text = text
	}
	o.emit(row)
}

// asmRows drives every opcode through the assembler: immediates missing, too
// many, out of range, of the wrong kind; every field name in every position it
// can have; and arguments of the right and the wrong type on the stack.
func (o *asmOracle) asmRows() {
	all := versions(0)
	fieldVersions := []int{0, 2, 4, 6, 8, 10, 12, 13, latest}
	names := map[string]bool{}
	for _, v := range versions(1) {
		for _, spec := range logic.OpcodesByVersion(uint64(v)) {
			if names[spec.Name] {
				continue
			}
			names[spec.Name] = true
			n := spec.Name
			o.source(n, all...)
			for _, args := range []string{"0", "1 2", "1 2 3", "256", "-129", "x", "0 0 x", "0 Sender", "L; L:"} {
				o.source(n+" "+args, latest)
			}
			const u, b = "pushint 1", `pushbytes "a"`
			for _, stack := range [][]string{{u, u, u, u, u}, {b, b, b, b, b}, {b, u, b, u, b}, {b, b}} {
				o.source(strings.Join(stack, "; ")+"; "+n, latest)
			}
			for i := range spec.Immediates {
				if group := spec.Immediates[i].Group; group != nil {
					zeros := strings.Repeat("0 ", i)
					rest := strings.Repeat(" 0", len(spec.Immediates)-1-i)
					for _, name := range group.Names {
						if name != "" {
							o.source("#pragma typetrack false; "+n+" "+zeros+name+rest, fieldVersions...)
						}
					}
				}
			}
		}
	}
	for _, s := range strings.Split(strings.TrimSpace(asmSources), "\n") {
		o.source(s, 0, 1, 2, 3, 4, 6, 8, 12, latest)
	}
	for _, s := range extraSources {
		o.source(s, 1, 2, 3, 13, latest)
	}
	// The pseudo ops, which take their form from the number of immediates.
	for _, n := range []string{"txn", "gtxn", "gtxns", "itxn", "gitxn", "extract", "replace"} {
		for _, args := range []string{"", "0", "Sender", "Fee 0", "0 Sender", "ApplicationArgs", "0 ApplicationArgs", "Sender 1 2", "0 Sender 1 2", "0 0 Sender 1", "Sender Sender", "0 1 2 3 4", "ApplicationArgs x", "x ApplicationArgs 0"} {
			o.source(strings.TrimSpace(n+" "+args), all...)
		}
	}
	for _, name := range []string{"AppProgramBytes", "AppGlobalNumUint", "AppSizeSponsor", "AppVersion", "AppForeignBoxReads", "AppFamilyBoxAccess", "AppUpdatable", "nope"} {
		o.source("int 1; app_params_set "+name, all...)
	}

	many := func(line string, n int) string { return strings.TrimSuffix(strings.Repeat(line+"; ", n), "; ") }
	var ints, blobs []string
	for i := range 300 {
		ints = append(ints, fmt.Sprintf("int %d; pop", i+1000))
		blobs = append(blobs, fmt.Sprintf("byte 0x%04x; pop", i))
	}
	o.source(strings.Join(ints, "; "), 4)
	o.source(strings.Join(blobs, "; "), 4)
	block := "#define X pushbytes 0x" + strings.Repeat("00", 100) + "; " + many("X; pop", 320)
	o.source("b end; "+block+"; end:; int 1", 4, latest)
	o.source("back:; "+block+"; b back", 4, latest)
	// either side of the branch offset limit, both ways
	for n := 321; n <= 323; n++ {
		far := "#define X pushbytes 0x" + strings.Repeat("00", 100) + "; " + many("X; pop", n)
		o.source("b end; "+far+"; end:; int 1", 4, latest)
		o.source("back:; "+far+"; b back", 4, latest)
		o.source("int 1; switch end; "+far+"; end:; int 1", latest)
		o.source("int 1; callsub end; "+far+"; end:; retsub", 4, latest)
	}
	// either side of bufio.Scanner's 64 KiB line limit
	for _, n := range []int{65534, 65535, 65536, 65537} {
		o.source("int 1; //"+strings.Repeat("x", n-2), latest)
	}

}

func (o *asmOracle) disassemblies() {
	for _, v := range []int{1, 6, latest} {
		for op := 0; op < 256; op++ {
			for _, tail := range [][]byte{{}, {1, 1, 1, 1}, {200, 200, 200, 200}} {
				if len(tail) != 4 || tail[0] != 200 || v == latest {
					o.disassemble(append([]byte{byte(v), byte(op)}, tail...))
				}
			}
		}
	}
	for sub := byte(0); sub < 16; sub++ {
		o.disassemble([]byte{latest, 0xd4, sub})
		o.disassemble([]byte{latest, 0xd5, sub, 1})
	}
	for f := 0; f < 256; f++ {
		for _, op := range []byte{0x31, 0x32, 0x70, 0x71, 0x72, 0x73, 0x74, 0x76, 0xd1, 0xb2, 0x05, 0x5d, 0x5e, 0x5f, 0xd0, 0xe0, 0xe5, 0xe6, 0xe7, 0xe8, 0x85} {
			if f < 80 || f == 255 {
				o.disassemble([]byte{latest, op, byte(f)})
			}
		}
	}
	for _, h := range strings.Fields(rawPrograms) {
		body := must(hex.DecodeString(h))
		for _, v := range []byte{1, 4, 8, latest} {
			o.disassemble(append([]byte{v}, body...))
		}
	}
	o.disassemble([]byte{0, 0x20, 1, 1, 0x22})
	o.disassemble([]byte{latest + 1, 0x20, 1, 1, 0x22})
	o.disassemble(nil)
	o.disassemble([]byte{0x80})
	o.disassemble([]byte{0x88, 0x00, 0x22})
	// Assembled programs, so that labels, constants and comments come together.
	for _, s := range strings.Split(strings.TrimSpace(asmSources), "\n") {
		for _, v := range []int{4, 12, latest} {
			row, ok := assembleAt("#pragma typetrack false; "+s, v)
			if ok && len(row.Errors) == 0 && row.Code != "" && row.Code[0] != '#' {
				o.disassemble(append([]byte{byte(v)}, must(hex.DecodeString(row.Code))...))
			}
		}
	}
	r := rand.New(rand.NewSource(7))
	for range 300 {
		p := make([]byte, 2+r.Intn(20))
		r.Read(p)
		p[0] = byte(1 + r.Intn(latest))
		o.disassemble(p)
	}
}

const asmSources = `
int; int 1 2; int x; int -1; int 0x; int 0xg; int 0b101; int 0o17; int 017; int 1_000; int 18446744073709551615; int 18446744073709551616
int pay; int keyreg; int acfg; int axfer; int afrz; int appl; int stpf; int hb; int unknown; int NoOp; int OptIn; int CloseOut; int ClearState; int UpdateApplication; int DeleteApplication
pushint pay; pushint NoOp; pushint x; pushint -1; pushint 0x10; pushint
pushints pay 1 0x10; pushints x; pushints 1 -1; pushints
byte; byte 0x; byte 0x1; byte 0xzz; byte 0x0102; byte "a" "b"; byte abc; byte ""
byte base64 aGk=; byte b64 aGk=; byte base64(aGk=); byte b64(aGk=); byte base64 aGk; byte base64 !; byte base64; byte b64; byte base64(aGk=; byte b64(aGk=)x; byte base64 aGk= x
byte base32 NBUQ; byte b32 NBUQ; byte base32(NBUQ); byte b32(NBUQ); byte base32 NBUQ====; byte base32 nbuq; byte base32 1; byte base32; byte b32; byte base32(NBUQ; byte b32(NBUQ)x; byte base32 NBUQ x
byte "a\nb\tc\rd\\e\"f\x41"; byte "\q"; byte "\x4"; byte "\xzz"; byte "\x"; byte "abc\"; byte "abc; byte abc"
byte "a b; c"; byte "a//b" // comment; byte "a" "b"// x
pushbytes; pushbytes 0x01; pushbytes "x" y; pushbytes base64 aGk=; pushbytes q; pushbytes b64(aGk=)
pushbytess; pushbytess 0x01 "b" base64 aGk= b32(NBUQ); pushbytess 0x01 q; pushbytess base64
bytecblock; bytecblock 0x01 "b" base64 aGk=; bytecblock q; bytecblock 0x01 b64
bytecblock 0x01 0x02; bytec 1; bytec_0; byte 0x01; byte 0x03; bytec 2; bytec x; bytec; bytec 256
bytec 0; bytec_1; intc 0; intc_1; intc x; intc; intc 256
intcblock; intcblock 1 2 3; intcblock x; intcblock -1; intcblock pay
intcblock 1 2 3; int 2; int 4; intc 2; intc 3; intc_0; intc_3
intcblock 1; intcblock 2; int 1; int 2
int 1; intcblock 1; int 1
bnz a; intcblock 1; a:; int 1
byte 0x01; bytecblock 0x01; byte 0x01
bytecblock 0x01; callsub f; int 1; return; f:; byte 0x01; pop; retsub
int 1; int 2; int 1; int 3; int 3; int 4; int 5; int 6
byte 0x01; byte 0x02; byte 0x02; byte 0x03; byte 0x04; byte 0x05; byte 0x06; concat
int 1; byte 0x01; pushint 1; pushbytes 0x01
addr; addr x; addr AAAA; addr YYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BMQ; addr YYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BMR; addr YYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BMQ x; addr yykr; addr AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ; addr YYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BM1
method; method x; method "x"; method "f(uint64)void"; method "f(uint64,string)(bool,byte[3])" ; method "f(uint64,)void"; method f(uint64)void; method "f(x)y" z
method "f()void"; method "f(uint8,uint16,uint512,uint520,uint7,uint0)void"; method "f(ufixed64x2)void"; method "f(ufixed64x161)void"; method "f(ufixed64)void"; method "f(ufixed8x0)void"
method "f(byte[],bool[],address,account,asset,application,txn,pay,keyreg,acfg,axfer,afrz,appl)uint64"; method "f((uint64,(bool,string)),uint64[4][])string"; method "f((uint64,bool)void"; method "f(uint64))void"; method "f(uint64[-1])void"; method "f(uint64[x])void"
method "f"; method "f("; method "f)"; method "()void"; method "f()"; method "f(void)void"; method "f()account"; method "f()txn"; method " f()void"; method "f(uint64 )void"; method "f(,)void"; method "f(())void"; method "f(()[2])void"
method "f(uint64)void)"; method "f(uint64[01])void"; method "f(uint64[70000])void"; method "f(uint064)void"; method "f(ufixed064x02)void"; method "f(ufixed64x)void"; method "f(ufixedx2)void"; method "1f()void"; method "f-g()void"
b; b a; b a b; bnz; bz missing; callsub missing; callsub
b a; a:; a:; int 1
a:; b a; int 1
int 1; bnz a; int 2; a:; int 1
a b:; int 1
:; int 1
a: int 1; int 2
int: ; int 1
1a:; int 1
sender:; Sender:; int 1
a:b; int 1
label:label2:; int 1
switch; int 0; switch; int 0; switch a; int 0; switch a missing; a:; int 1
int 0; switch a a; a:; int 1
int 0; int 0; match a; int 1; a:; int 1
match; match a; a:; int 1
byte 0x01; int 1; match a; int 1; a:; int 1
proto; proto 1; proto 1 1; proto 256 1; proto x 1; proto 1 1 1
callsub f; int 1; return; f:; proto 0 0; retsub
callsub f; f:; proto 0 0; retsub
int 5; callsub f; return; f:; proto 1 1; frame_dig -1; frame_dig -2; frame_dig 0; frame_dig -200; frame_dig 128; frame_dig x; frame_dig; retsub
int 5; callsub f; return; f:; proto 1 1; int 1; frame_bury 0; int 1; frame_bury -1; int 1; frame_bury -2; int 1; frame_bury 5; frame_bury; retsub
int 5; callsub f; return; f:; proto 1 1; byte 0x01; frame_dig 0; +; retsub
int 5; callsub f; return; f:; proto 1 2; frame_dig -1; retsub
int 5; callsub f; return; f:; proto 1 1; retsub
int 5; callsub f; return; f:; proto 0 1; frame_dig -1; retsub
frame_dig 0; int 1; frame_bury 0
int 1; dig 1; dig 0; dig; dig 256
int 1; bury 1; bury 0; bury; int 1; int 2; bury 1
int 1; cover 1; cover 0; cover; uncover 1; uncover 0; uncover
int 1; byte 0x01; int 2; cover 2; +; int 1; byte 0x01; int 2; uncover 1; concat
int 1; dupn 3; +; +; +; dupn; dupn x
int 1; int 2; popn 1; popn 2; popn
int 1; byte 0x01; swap; +; int 1; byte 0x01; dup2; +
int 1; byte 0x01; int 1; select; +
int 1; byte 0x01; int 1; select; len
int 1; store 0; load 0; len; load 1; +
byte 0x01; store 0; int 0; loads; +; int 1; int 2; stores; load 0; +
int 5; byte 0x01; stores; load 5; +
int 300; loads
load; load 256; store x; load 1 2; gload 0; gload 0 0; gload 0 0 0; gload 256 0; gloads 0; gloadss 0
int 1; setbit; byte 0x01; int 1; int 1; setbit; +
byte 0x01; int 1; int 1; setbit; len
int 1; int 1; int 1; setbit; len
int 1; byte 0x01; ==; byte 0x01; int 1; !=; int 1; byte 0x01; <
byte 0x01; +; int 1; len; byte 0x01; btoi; len
int 1; return; +; int 1
err; +; int 1
b a; +; a:; int 1; +
callsub a; +; a:; +
int 1; retsub; +
int 1; assert; assert
txn; txn Sender; txn sender; txn Sender 0; txn ApplicationArgs; txn ApplicationArgs 0; txn ApplicationArgs x; txn ApplicationArgs 256; txn 0; txn Logs 0; txn NumLogs; txn Bad
txna; txna ApplicationArgs; txna ApplicationArgs 0; txna Sender 0; txna Bad 0; txna ApplicationArgs x; txna ApplicationArgs 0 0
gtxn; gtxn 0; gtxn 0 Sender; gtxn x Sender; gtxn 256 Sender; gtxn 0 Bad; gtxn 0 Accounts; gtxn 0 Accounts 1; gtxn 0 Accounts 1 1; gtxn 0 Sender 1; gtxn Sender 0
gtxna; gtxna 0 Accounts; gtxna 0 Accounts 1; gtxna 0 Sender 1; gtxna x Accounts 1; gtxna 0 Accounts x; gtxna 0 Bad 1
int 0; gtxns Sender; int 0; gtxns Accounts; int 0; gtxns Accounts 1; int 0; gtxns Bad; gtxns; gtxns Sender
int 0; gtxnsa Accounts 1; int 0; gtxnsa Accounts; int 0; gtxnsa Sender 1; gtxnsa
int 0; txnas Accounts; int 0; txnas Sender; int 0; txnas; int 0; txnas Accounts 1; int 0; gtxnas 0 Accounts; int 0; gtxnas 0 Sender; int 0; gtxnas 0; int 0; int 0; gtxnsas Accounts; int 0; int 0; gtxnsas Sender
itxn; itxn Sender; itxn Logs; itxn Logs 0; itxn Logs 0 0; itxna Logs 0; itxna Logs; gitxn 0 Sender; gitxn 0 Logs; gitxn 0 Logs 1; gitxn 0; gitxna 0 Logs 1; gitxna 0 Logs; int 0; itxnas Logs; int 0; gitxnas 0 Logs; int 0; itxnas Sender
itxn_begin; int 1; itxn_field Sender; txn Sender; itxn_field Sender; itxn_field; int 1; itxn_field Bad; int 1; itxn_field FirstValid; int 1; itxn_field Fee; itxn_submit
global; global Round; global Bad; global MinTxnFee; global MinTxnFee 1; global round
asset_holding_get; asset_params_get; app_params_get; acct_params_get; voter_params_get Bad; block Bad; app_params_set; app_params_set AppCreator; app_params_set AppVersion; int 1; app_params_set AppForeignBoxReads
ecdsa_verify; ecdsa_verify Secp256k1; ecdsa_verify Secp256r1; ecdsa_verify BadCurve; ecdsa_verify 0; ec_add BN254g1; ec_add Bad; base64_decode StdEncoding; base64_decode Std; json_ref JSONString; json_ref Bad; vrf_verify VrfAlgorand; vrf_verify VrfStandard; vrf_verify x
substring 1; substring 1 2; substring 2 1; substring 1 256; byte 0x01; substring 2 1; byte 0x01; substring 1 2; extract 1 2; extract 1; extract; extract 256 1; byte 0x01; extract 0 1; byte 0x01; int 0; int 1; extract; byte 0x01; int 0; int 1; substring
byte 0x01; byte 0x02; replace 0; byte 0x01; int 0; byte 0x02; replace; replace x; replace2; replace3 1
gload; txna ApplicationArgs 0 // x; arg; arg 0; arg 3; arg 4; arg x; arg 256; arg_0; args; int 0; args
#pragma; #pragma version; #pragma version 3; #pragma version x; #pragma version 3 4; #pragma foo; #pragma foo bar; #pragma typetrack; #pragma typetrack x; #pragma typetrack true; #pragma typetrack false x; #pragma autosalt; #pragma autosalt x; #pragma autosalt true x
#pragma autosalt true; int 1
#pragma autosalt true; app_opted_in; int 1
#pragma autosalt true; int 1; byte 0x01; app_global_put
#pragma autosalt false; int 1; #pragma autosalt true
#pragma autosalt false; int 2
#pragma autosalt false; int 3
#pragma autosalt false; int 4
#pragma autosalt false; int 5
int 1; #pragma version 5
#define; #define X; #define X 1; int X; X; #define X 2; int X; #define 1X 2; #define X+ 1; #define -X 1; #define -1 1; #define +1 1; #define int 1; #define pay 1; #define Sender 1; #define #x 1; #define X' 1; #define NoOp 1; #define EVENT 1
#define ADD +; int 1; int 2; ADD
#define A B; #define B A; A
#define A A; A
#define A B; #define B C; #define C int 7; A
lab:; #define lab 1; int 1
#define lab 1; lab:; int 1
#define byte 1; #define b 2; #define base64 3; #define b32 3; #define base32( 1; #define "x" 1; #define true 1; #define false 1; #define version 5
#define AppBalance 1; int AppBalance; #define AssetBalance 2; #define TxnField 9; int TxnField
#define sha3_256 1; #define ecdsa_verify 1; #define mldsa_verify 1; #define RejectVersion 2
#include x; # pragma version 3; #
int 1;int 2;+
int 1 ;; int 2 ; +
int 1 //c; int 2//d; +;//e
"quoted"; 'x'; int "1"; int 1"
unknown; UNKNOWN 1; Int 1; +1
+ 1; dup x; pop 0; return 1; err x; sha256 a
b+ 1; b+; log; log 1; box_create; box_create 1
bzero; int 5000; bzero; int 1; bzero; +
box_put; int 1; int 1; box_put; byte 0x; byte 0x; box_put
int 1; byte 0x01; app_local_put; int 0; byte 0x01; int 1; app_local_put
int 1; int 1; app_global_put; byte 0x01; app_global_get; +; byte 0x01; app_global_get; len
`

// rawPrograms are bodies (no version byte) the assembler would not write:
// truncated immediates, bad varuints, constant blocks cut short, branches out
// of the program or into an instruction, unknown fields and opcodes.
const rawPrograms = `
20 2001 2002 200201 20ffffffffffffffffffff01 20ffffffffffffffffff02 2001ffffffffffffffffffff01 2001ff 20ffff7f 200022
26 2601 260102 26010261 26ff7f 2601ff 2601ffffffffffffffffffff01 260181800161 2601ffffffff0f61 26002828
80 8003 800261 80ff 80ffffffffffffffffffff01 81 81ff 81ffffffffffffffffffff01 81ffffffffffffffffff02 81ffffffffffffffffff01
82 8201 82010261 820102 8202016101 82ff 82ffffff7f 8200 830101 83 8301 8302ff01 83ffffffffffffffffffff01 8300
2001012242 200101224200 20010122420000 200101224240 20010122420001 2001012242ffff 2001012242fffd 20010122427fff 20010122428000 200101224201 20010122420280
20010122400002 20010122400001 2001012241 200101224100 2001012288 20010122880000 200101228800 2001012288fffc
2001012240ffffffffffffffffffff01 200101224280 200101224202 20010122427f 200101224201 20010122428001 2001012242808080808080808080 2001012242ffffffffffffffffff01
260108f000000000000000 5703 2601022233 28570302 260102223328570302 31 33 3300 36 3600 37 3700 370000 38 39 c0 c1 c100 c2 32 2d 21 27 2c 2101 2701 317f 32ff 3300ff 36ff00 361a 2001012238ff 200101223901 200101223900
34 35 4b 45 46 47 4e 4f 200101224b 200101224501 2001012246 2001012247 200101224e 200101224f
51 5100 57 5700 5c 5e 5e00 5f 2601016128 26010161285101 2601016128570100 26010161285e02 26010161285e07 260101612828 2601016128285f03 2601016128285fff
8a 8a01 8b 8c 8d 8d01 8d0100 8d010000 8e 8e01 8e0100 20010122 8d8d 200101228d01 200101228d0100 200101228d010000 200101228d010001 200101228dff 200101228e010000 200101228d020000ffff 200101228d01fffb 200101228d017f 200101228d0101
d0 d0ff d1 d1ff 20010122d1ff d4 d400 d401 d40a d4ff e0 e1 e2 e3 e4 e5 e6 e7 e8 e0ff 26010161 28 28e4ff 28e6ff 28e7ff 28e5ff 2601016128e4ff 2601016128e6ff 2601016128e7ff 2601016128e5ff 260101612828e0ff 260101612828e1ff 260101612828e2ff 260101612828e3ff
05 06 07 05ff 06ff 07ff 85 85ff 2601016128282885ff 2601016128282805ff 2601016128282828280503 2601016128060a 26010161280601 26010161280600 26010128 000000
2601016128282828e8ff 2601016128282828e800 2601016128282828e801 2601016128282885 260101612828288500 260101612828288501 2601016128282804 2601016128282884 2601016128282828280500 2601016128282828280501 26010161282828d000 26010161282828d0ff
26010161200101222828280700 260101612001012822282807ff 26010161200101282228280701 26010161200101282228280700
2001022222222222 2001012243 2001002243 2601016128 43 2001012248 20010122222243 0e0e 140102 9f a8 ff f0 fe b0 b1 d3 90 77
`

// extraSources hold the encodings and characters go's decoders and quoting tell
// apart.
var extraSources = func() (all []string) {
	for _, b := range []string{"a", "a=", "a===", "aG", "aG=", "aG==", "aG=x", "aG==x", "aGk=x", "aGk=aGk=", "=aGk", "aG!k", "aGkaG", "aGkaa", "aH==", "aGl=", "%"} {
		all = append(all, "byte base64 "+b, "byte b64("+b+")")
	}
	for _, b := range []string{"N", "NA", "NB", "NBU", "NBUQ", "NBUQA", "NBUQAA", "NBUQAAA", "NBUQAAAA", "NBUQAAAAA", "N=======", "NA======", "NBUQ===", "NBUQ=====", "NBUQ====A", "NBUQA==", "NB=UQ===", "=NBUQ", "NBU!", "NBUQAAAA=", "NBUQAAAA========"} {
		all = append(all, "byte base32 "+b, "byte b32("+b+")")
	}
	for _, r := range "\a\b\f\v\r\x01\x7f\u00a0\u00e9\u0301\u2028\ufeff\U0001f600\U000e0001" {
		all = append(all, "b x"+string(r)+"y", "byte 0x1"+string(r), "int "+string(r))
	}
	return append(all, `byte "\x\x41"`, `byte "\x4\"`, `byte "a"b"`, `byte "\`, `byte "`,
		"int KeyRegistration; int AssetConfig; int AssetTransfer; int AssetFreeze; int ApplicationCall; int Payment; int StateProof; int Heartbeat",
		"int 1; app_params_set AppForeignBoxReads", "int 1; app_params_set AppFamilyBoxAccess",
		"addr ZYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BMQ",
		"bytecblock 0x01; bytecblock 0x02; byte 0x03", "intcblock 1; intcblock 2; int 3",
		"bytecblock 0x01; bytecblock 0x02; addr YYKRMERAFXMXCDWMBNR6BUUWQXDCUR53FPUGXLUYS7VNASRTJW2ENQ7BMQ",
		`bytecblock 0x01; bytecblock 0x02; method "f()void"`)
}()
