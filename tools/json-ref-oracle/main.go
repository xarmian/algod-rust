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

// Command json-ref-oracle is the parity oracle of algod-rust issue #2672:
// it runs go-algorand v5.1.1-stable's `json_ref` logic (`parseJSON`,
// `isPrimitiveJSON` and the body of `opJSONRef`, copied verbatim from
// data/transactions/logic/eval.go, since the logic package itself needs
// cgo/libsodium) on each input line and prints the result or go's exact
// error text.
//
// Input: JSON lines {"json": <text>, "key": <key>, "type":
// "JSONString"|"JSONUint64"|"JSONObject"}; a text or key that is not valid
// UTF-8 is given hex-encoded as "json_hex" / "key_hex" instead (issue #2674).
// Output: the same lines plus "err" (go's error text, or null), "bytes" (the
// pushed byte value for JSONString/JSONObject, or null) and "uint" (the
// pushed uint64 for JSONUint64, or null); a pushed value or error text that
// is not valid UTF-8 is also given hex-encoded as "bytes_hex" / "err_hex". It writes
// crates/core/algo-avm/tests/fixtures/json_ref_go.jsonl, which
// tests/json_ref_parity.rs compares algod-rust's `json_ref` against.
//
// The encoding/json texts depend on the Go toolchain (go-algorand
// 2a81aed60 changed TestOpJSONRef's expectations when moving to Go 1.27):
// build with the toolchain go-algorand pins (go1.27.4 at v5.1.1-stable).
// Only the protocol package is imported, so no `make libsodium` is needed:
//
//	mkdir -p ../go-algorand/cmd/json-ref-oracle
//	cp tools/json-ref-oracle/main.go ../go-algorand/cmd/json-ref-oracle/
//	(cd ../go-algorand && GOTOOLCHAIN=go1.27.4 go build -o /tmp/json-ref-oracle ./cmd/json-ref-oracle)
//	rm -r ../go-algorand/cmd/json-ref-oracle
//	timeout 60 /tmp/json-ref-oracle < crates/core/algo-avm/tests/fixtures/json_ref_go.jsonl > /tmp/out.jsonl
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/algorand/go-algorand/protocol"
)

const maxQuotedLen = 16

type limitedBytes []byte

func (b limitedBytes) String() string {
	shown := b[:min(len(b), maxQuotedLen)]
	var s string
	if isPrintable(shown) {
		s = string(shown)
	} else {
		s = "0x" + hex.EncodeToString(shown)
	}
	if len(shown) < len(b) {
		s += fmt.Sprintf("... (%d bytes)", len(b))
	}
	return s
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func isPrimitiveJSON(jsonText []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(jsonText))
	t, err := dec.Token()
	if err != nil {
		return false, err
	}
	t, ok := t.(json.Delim)
	if !ok || t.(json.Delim).String() != "{" {
		return true, nil
	}
	return false, nil
}

func parseJSON(jsonText []byte) (map[string]json.RawMessage, error) {
	// parse JSON with Algorand's standard JSON library
	var parsed map[any]json.RawMessage
	err := protocol.DecodeJSON(jsonText, &parsed)

	if err != nil {
		// if the error was caused by duplicate keys
		if strings.Contains(err.Error(), "cannot decode into a non-pointer value") {
			return nil, fmt.Errorf("invalid json text, duplicate keys not allowed")
		}

		// if the error was caused by non-json object
		if strings.Contains(err.Error(), "read map - expect char '{' but got char") {
			return nil, fmt.Errorf("invalid json text, only json object is allowed")
		}

		return nil, fmt.Errorf("invalid json text")
	}

	// check whether any keys are not strings
	stringMap := make(map[string]json.RawMessage)
	for k, v := range parsed {
		key, ok := k.(string)
		if !ok {
			return nil, fmt.Errorf("invalid json text")
		}
		stringMap[key] = v
	}

	return stringMap, nil
}

type result struct {
	bytes   []byte
	uint    uint64
	isBytes bool
}

// jsonRef is opJSONRef after the key pop and the type-immediate check.
func jsonRef(jsonText []byte, key string, expectedType string) (result, error) {
	parsed, err := parseJSON(jsonText)
	if err != nil {
		return result{}, fmt.Errorf("error while parsing JSON text, %v", err)
	}

	_, ok := parsed[key]
	if !ok {
		isPrimitive, err := isPrimitiveJSON(jsonText)
		if err == nil && isPrimitive {
			err = fmt.Errorf("invalid json text, only json object is allowed")
		}
		if err != nil {
			return result{}, fmt.Errorf("error while parsing JSON text, %v", err)
		}

		return result{}, fmt.Errorf("key %s not found in JSON text", limitedBytes(key))
	}

	switch expectedType {
	case "JSONString":
		var value string
		err := json.Unmarshal(parsed[key], &value)
		if err != nil {
			return result{}, err
		}
		return result{bytes: []byte(value), isBytes: true}, nil
	case "JSONUint64":
		var value uint64
		err := json.Unmarshal(parsed[key], &value)
		if err != nil {
			return result{}, err
		}
		return result{uint: value}, nil
	case "JSONObject":
		var value map[string]json.RawMessage
		err := json.Unmarshal(parsed[key], &value)
		if err != nil {
			return result{}, err
		}
		return result{bytes: parsed[key], isBytes: true}, nil
	default:
		return result{}, fmt.Errorf("unsupported json_ref return type %s", expectedType)
	}
}

type row struct {
	JSON     string  `json:"json"`
	JSONHex  string  `json:"json_hex,omitempty"`
	Key      string  `json:"key"`
	KeyHex   string  `json:"key_hex,omitempty"`
	Type     string  `json:"type"`
	Err      *string `json:"err"`
	ErrHex   string  `json:"err_hex,omitempty"`
	Bytes    *string `json:"bytes"`
	BytesHex string  `json:"bytes_hex,omitempty"`
	Uint     *uint64 `json:"uint"`
}

func fromHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad hex:", err)
		os.Exit(1)
	}
	return b
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		line := in.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r row
		if err := json.Unmarshal(line, &r); err != nil {
			fmt.Fprintln(os.Stderr, "bad input line:", err)
			os.Exit(1)
		}
		r.Err, r.Bytes, r.Uint, r.ErrHex, r.BytesHex = nil, nil, nil, "", ""
		jsonText, key := []byte(r.JSON), r.Key
		if r.JSONHex != "" {
			jsonText = fromHex(r.JSONHex)
		}
		if r.KeyHex != "" {
			key = string(fromHex(r.KeyHex))
		}
		res, err := jsonRef(jsonText, key, r.Type)
		if err != nil {
			s := err.Error()
			r.Err = &s
			if !utf8.ValidString(s) {
				r.ErrHex = hex.EncodeToString([]byte(s))
			}
		} else if res.isBytes {
			s := string(res.bytes)
			r.Bytes = &s
			if !utf8.Valid(res.bytes) {
				r.BytesHex = hex.EncodeToString(res.bytes)
			}
		} else {
			u := res.uint
			r.Uint = &u
		}
		enc, err := json.Marshal(r)
		if err != nil {
			fmt.Fprintln(os.Stderr, "marshal:", err)
			os.Exit(1)
		}
		out.Write(enc)
		out.WriteByte('\n')
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
}
