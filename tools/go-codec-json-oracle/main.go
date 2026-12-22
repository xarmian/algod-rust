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

// Command go-codec-json-oracle is the parity oracle of algod-rust issue
// #2466: it decodes algod answer bodies exactly as go-algorand
// v5.1.1-stable's restClient.submitForm does
// (protocol.NewJSONDecoder over an http.MaxBytesReader, Decode(&response)
// with response an `any` holding a pointer to the answer type) and prints
// what that made of each.
//
// Input: JSON lines {"ty": "account"|"version"|"status"|"supply"|
// "asset"|"application"|"account-assets"|"account-applications"|"account-asset"|
// "participation-keys"|"post-participation"|"catchpoint" (issue #2476),
// "params"|"post-transactions"|"pending" (issue #2489),
// "body": <base64>}. Output: the same lines plus "err" (go-codec's error
// text, or null) and "value" (the decoded struct as encoding/json prints
// it, or null on an error). It writes
// crates/tools/goal-rust/tests/fixtures/go_codec_json_decode.jsonl, which
// tests/go_codec_json_parity.rs compares goal-rust's port against.
//
// Build inside a go-algorand checkout (its crypto package needs the
// vendored libsodium: `make libsodium` first):
//
//	mkdir -p ../go-algorand/cmd/go-codec-json-oracle
//	cp tools/go-codec-json-oracle/main.go ../go-algorand/cmd/go-codec-json-oracle/
//	(cd ../go-algorand && go build -o /tmp/go-codec-json-oracle ./cmd/go-codec-json-oracle)
//	/tmp/go-codec-json-oracle < crates/tools/goal-rust/tests/fixtures/go_codec_json_decode.jsonl > /tmp/out.jsonl
//
// A body go-codec never finishes decoding (an array cut after a comma:
// each element reads the comma again, the slice grows until the process
// runs out of memory) makes the oracle hang; keep such bodies out of the
// corpus. They are listed apart, in
// crates/tools/goal-rust/tests/fixtures/go_codec_json_endless.jsonl (issue
// #2537: found by running the oracle under `timeout -s KILL 1.5`), where
// goal-rust is tested to loop as well.
//
// With the argument "types" it instead writes a corpus of its own: bodies
// decoded into a struct with a field of every kind algo-codec's port knows,
// and into single values, through both of go-codec's readers:
//
//	/tmp/go-codec-json-oracle types \
//	  > crates/core/algo-codec/tests/fixtures/go_codec_json_types.jsonl
//
// Each line is {"io": the io.Reader (else the []byte) reader, "ty": the
// target, "body": base64, "pad": bytes of 'a' put before the last 5 of the
// body, "err" or "value" (of the struct only the fields that are not zero)}.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"reflect"
	"strings"

	"github.com/algorand/go-codec/codec"

	"github.com/algorand/go-algorand/daemon/algod/api/server/v2/generated/model"
	"github.com/algorand/go-algorand/daemon/algod/api/spec/common"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/protocol"
)

type row struct {
	Ty    string          `json:"ty"`
	Body  string          `json:"body"`
	Err   *string         `json:"err"`
	Value json.RawMessage `json:"value"`
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	if len(os.Args) > 1 && os.Args[1] == "types" {
		types(w)
		return
	}
	for sc.Scan() {
		var in row
		if err := json.Unmarshal(sc.Bytes(), &in); err != nil {
			panic(err)
		}
		body, err := base64.StdEncoding.DecodeString(in.Body)
		if err != nil {
			panic(err)
		}
		var target any
		switch in.Ty {
		case "account":
			target = &model.Account{}
		case "version":
			target = &common.Version{}
		case "status":
			target = &model.NodeStatusResponse{}
		case "supply":
			target = &model.SupplyResponse{}
		case "asset":
			target = &model.Asset{}
		case "application":
			target = &model.Application{}
		case "account-assets":
			target = &model.AccountAssetsInformationResponse{}
		case "account-applications":
			target = &model.AccountApplicationsInformationResponse{}
		case "account-asset":
			target = &model.AccountAssetResponse{}
		case "participation-keys":
			// a nil slice, as the client's `var response` holds
			target = new(model.ParticipationKeysResponse)
		case "post-participation":
			target = &model.PostParticipationResponse{}
		case "catchpoint":
			target = &model.CatchpointStartResponse{}
		case "params":
			target = &model.TransactionParametersResponse{}
		case "post-transactions":
			target = &model.PostTransactionsResponse{}
		case "pending":
			target = &model.PendingTransactionResponse{}
		default:
			panic(in.Ty)
		}
		// as restClient.submitForm: the body behind a MaxBytesReader (no
		// io.ByteScanner, so go-codec reads it one byte at a time)
		response := target
		r := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(body)), 50e6)
		out := row{Ty: in.Ty, Body: in.Body}
		if err := protocol.NewJSONDecoder(r).Decode(&response); err != nil {
			s := err.Error()
			out.Err = &s
		} else {
			if p, ok := target.(*model.PendingTransactionResponse); ok {
				stringKeys(p)
			}
			out.Value, _ = json.Marshal(target)
		}
		b, _ := json.Marshal(out)
		w.Write(b)
		w.WriteByte('\n')
		w.Flush()
	}
}

// stringKeys makes a decoded PendingTransactionResponse printable by
// encoding/json: go-codec decodes the nested objects of its `txn`
// (`map[string]interface{}`) as `map[interface{}]interface{}`, which
// encoding/json refuses; their keys are printed as fmt.Sprint does.
func stringKeys(p *model.PendingTransactionResponse) {
	for k, v := range p.Txn {
		p.Txn[k] = nakedValue(v)
	}
	if p.InnerTxns != nil {
		for i := range *p.InnerTxns {
			stringKeys(&(*p.InnerTxns)[i])
		}
	}
}

func nakedValue(v any) any {
	switch x := v.(type) {
	case map[interface{}]interface{}:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = nakedValue(e)
		}
		return m
	case []interface{}:
		for i := range x {
			x[i] = nakedValue(x[i])
		}
		return x
	default:
		return v
	}
}

type pair struct {
	A uint8   `codec:"a"`
	B [2]byte `codec:"b"`
}

type every struct {
	S  string          `codec:"s"`
	N  uint64          `codec:"n"`
	W  uint32          `codec:"w"`
	H  uint16          `codec:"h"`
	C  uint8           `codec:"c"`
	I  int64           `codec:"i"`
	T  bool            `codec:"t"`
	Bs []byte          `codec:"bs"`
	D  [4]byte         `codec:"d"`
	Ad basics.Address  `codec:"ad"`
	Ss []string        `codec:"ss"`
	Us []uint64        `codec:"us"`
	Mu map[uint64]pair `codec:"mu"`
	Mb map[bool]uint64 `codec:"mb"`
	P  *uint64         `codec:"p"`
	L  []pair          `codec:"l"`
	R  codec.Raw       `codec:"r"`
	X  interface{}     `codec:"x"`
}

type typesRow struct {
	Io    bool    `json:"io,omitempty"`
	Ty    string  `json:"ty,omitempty"`
	Body  string  `json:"body"`
	Pad   int     `json:"pad,omitempty"`
	Err   *string `json:"err,omitempty"`
	Value any     `json:"value,omitempty"`
}

// printed is v as algo-codec's port returns it: a byte array as base64, a nil
// pointer left out, a float JSON has no number for as null.
func printed(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Struct:
		m := map[string]any{}
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.Kind() != reflect.Ptr || !f.IsNil() {
				m[v.Type().Field(i).Tag.Get("codec")] = printed(f)
			}
		}
		return m
	case reflect.Ptr:
		return printed(v.Elem())
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return printed(v.Elem())
	case reflect.Float64:
		if f := v.Float(); math.IsInf(f, 0) || math.IsNaN(f) {
			return nil
		}
	case reflect.Array:
		if a, ok := v.Interface().(basics.Address); ok {
			return a.String()
		}
		b := make([]byte, v.Len())
		reflect.Copy(reflect.ValueOf(b), v)
		return b
	case reflect.Map:
		if v.IsNil() {
			return nil
		}
		m := map[string]any{}
		for it := v.MapRange(); it.Next(); {
			m[fmt.Sprint(it.Key().Interface())] = printed(it.Value())
		}
		return m
	case reflect.Slice:
		if v.IsNil() || v.Type().Elem().Kind() == reflect.Uint8 {
			break
		}
		l := make([]any, v.Len())
		for i := range l {
			l[i] = printed(v.Index(i))
		}
		return l
	}
	return v.Interface()
}

func types(w io.Writer) {
	enc := json.NewEncoder(w)
	zero := printed(reflect.ValueOf(every{})).(map[string]any)
	run := func(isIo bool, ty string, body string, pad int) {
		target := map[string]any{
			"": &every{}, "u64": new(uint64), "i64": new(int64), "bool": new(bool), "str": new(string),
		}[ty]
		row := typesRow{Io: isIo, Ty: ty, Body: base64.StdEncoding.EncodeToString([]byte(body)), Pad: pad}
		if pad > 0 {
			body = body[:len(body)-5] + strings.Repeat("a", pad) + body[len(body)-5:]
		}
		var err error
		if isIo {
			response := target
			r := http.MaxBytesReader(nil, io.NopCloser(strings.NewReader(body)), 50e6)
			err = protocol.NewJSONDecoder(r).Decode(&response)
		} else {
			err = codec.NewDecoderBytes([]byte(body), protocol.JSONStrictHandle).Decode(target)
		}
		if err != nil {
			t := err.Error()
			row.Err = &t
		} else {
			row.Value = printed(reflect.ValueOf(target))
			if m, ok := row.Value.(map[string]any); ok {
				for name, z := range zero {
					if reflect.DeepEqual(m[name], z) {
						delete(m, name)
					}
				}
			}
		}
		if err := enc.Encode(row); err != nil {
			panic(err)
		}
	}
	both := func(ty string, body string) {
		run(false, ty, body, 0)
		run(true, ty, body, 0)
	}

	addr := basics.Address{1, 2, 3}.String()
	values := strings.Split(strings.TrimSpace(`
null
nul!
true
trux
false
fals
0
1
255
256
65536
4294967295
4294967296
18446744073709551615
18446744073709551616
-1
-0
-9223372036854775808
-9223372036854775809
9223372036854775808
+5
1e3
-1e3
1.0
1.5
1e19
1e20
1e400
1e
.
"7"
"-7"
"0x1p4"
"-0x1p4"
"0X1.8P1"
"0xABCp0"
"0x123456789abcdef01p0"
"0x1230000000000000000p0"
"0x1p2000"
"1_0"
"+1_0"
"1_.5"
"_1"
"0x_1p1"
"1.2.3"
"12345678901234567890123"
"inf"
"-Infinity"
"+inf"
"nan"
""
"abc"
"a\r\n\t\b\f\/\\\"\'\u0041\u00e9"
"\ud83d\ude00!"
"\ud83d\u12G4"
"\ud83dx"
"\u00G0"
"\q"
"\u12"
"AQI="
"AQIDBAUG"
"+/+/"
"QQ"
"QQ="
"QQ=\n="
"QQ==\n"
"QQ=\nx"
"Q=Q="
"Q!=="
"QUI=\r\nQUI="
[]
[1]
[1,2,3,4]
[1,2,3,4,5]
[1,null,3]
[null]
[256]
[-1]
["a",null,true,5]
[1 2]
[1}
{}
{]
{"a":1}
{"a":1,"b":"AQI="}
{"a":1 "b":2}
{"a" 1}
{"1":{"a":1}}
{"1":null}
{"1":{"a":1},"2":{}}
{"-1":{}}
{"true":1,"false":null}
{true:1}
{"trux":1}
{"t
{"":1}
{"zz":1}
{1:2,3:4}
[{"a":1},null,{"b":[1,2]}]
[[1,"AQI="],[2],[]]
[[1,"AQI=",3]]
[{"a":300}]
[{"b":[1,2,3]}]
[1,2
{"a":1
"abc
,
`), "\n")
	values = append(values, `"`+addr+`"`, `"`+strings.ToLower(addr)+`"`, `"`+addr[:57]+`"`, `"`+addr+`A"`, `"B`+addr[1:]+`"`)
	// 0xff is base32.NoPadding's padding character
	const pad = "\xff\xff\xff\xff\xff\xff\xff\xff"
	for _, n := range []int{1, 2, 3, 4, 5, 6, 7, 50, 52, 53, 55} {
		text := strings.Repeat("A", n)
		values = append(values, `"`+text+`"`, `"`+text+pad[:8-n%8]+`"`, `"`+text+pad[:7-n%8]+`"`)
	}
	values = append(values, "\"AA\xff\xffA\xff\xff\xff\"", "\"AQ\nI=\"", "\"a\xffb\"")

	t := reflect.TypeOf(every{})
	for i := 0; i < t.NumField(); i++ {
		name := t.Field(i).Tag.Get("codec")
		for _, v := range values {
			both("", `{"`+name+`":`+v+`}`)
		}
	}
	// a repeated key decodes into the value already there (the rules for a
	// value that cannot be set, for a hidden element of a slice and for an
	// interface{} that holds a value are not ported: no rows)
	for _, vs := range [][3]string{
		{"bs", `"AQID"`, `[9]`}, {"bs", `[1,2,3]`, `[null,7]`}, {"bs", `[1,2]`, `null`}, {"d", `"AQIDBA=="`, `"CQ=="`},
		{"d", `[1,2,3,4]`, `[null,9]`}, {"us", `[1,2,3]`, `[4]`}, {"ss", `["a","b"]`, `[null]`}, {"p", `1`, `null`}, {"p", `1`, `2`},
		{"l", `[{"a":1},{"a":2}]`, `[{"b":"AQI="}]`}, {"mu", `{"1":{"a":1}}`, `{"1":{"a":3},"2":{"a":2}}`}, {"mu", `{"1":{"a":1}}`, `{"1":null}`},
		{"r", `{"a": [1, 2 ]}`, `null`}, {"r", ` 5 `, ` "x" `},
	} {
		both("", `{"`+vs[0]+`":`+vs[1]+`,"`+vs[0]+`":`+vs[2]+`}`)
	}
	whole := `{"s":"\u0041b","n":1,"w":2,"h":3,"c":4,"i":-5,"t":true,"bs":"AQID","d":[1,2],"ad":"` + addr +
		`","ss":["a"],"us":[1,2],"mu":{"1":{"a":1}},"mb":{"true":1},"p":1,"l":[{"a":1}],"r":{"a":[1]},"x":{"a":[1,2.5,null]}} tail`
	array := `["s",1,2,3,4,-5,false,"AQID","AQID","` + addr + `",["a"],[1],{"1":[1]},{"false":1},null,[[1]],[1, 2],[true]]`
	both("", whole)
	both("", array)
	both("", array[:len(array)-1]+`,1]`)
	// (the io.Reader reader does not finish an array cut after a comma)
	for i := range whole {
		run(false, "", whole[:i], 0)
	}
	for i := range array {
		run(false, "", array[:i], 0)
	}
	for _, ty := range []string{"u64", "i64", "bool", "str"} {
		for _, body := range []string{"", " ", "\x00", ",", "5", "5,", "-", "n", "nul", "null", " null 1", "t", "true", "\"", "\"5\"", "\"\\", "}", "{"} {
			both(ty, body)
		}
	}
	// a \u escape cut by the end of the string at every capacity the buffer of
	// the io.Reader reader grows through
	for buf := make([]byte, 64); len(buf) < 100000; buf = append(buf, 0)[:cap(append(buf, 0))] {
		for d := -1; d <= 1; d++ {
			run(true, "str", `"\u12"`, len(buf)-5+d)
		}
	}
}
