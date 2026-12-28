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

// api-token-oracle records what go-algorand's ValidateOrGenerateAPIToken does
// with a token file (issue #2986). Run from a go-algorand v5.1.2-stable
// checkout after `make libsodium`, as a non-root user:
//
//	mkdir -p cmd/api-token-oracle && cp <this file> cmd/api-token-oracle/
//	go run ./cmd/api-token-oracle > cases.jsonl
package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/algorand/go-algorand/util/tokens"
)

type row struct {
	Name string `json:"name"`
	// Hex of the file before the call; null when there is no file.
	File      *string `json:"file"`
	Dir       bool    `json:"path_is_dir"`
	ReadOnly  bool    `json:"read_only_dir"`
	Token     string  `json:"token"` // hex; empty when generated or failed
	Generated bool    `json:"generated"`
	Error     string  `json:"error"`
}

func main() {
	a := func(n int) []byte { return []byte(strings.Repeat("a", n)) }
	cat := func(p ...[]byte) []byte {
		out := []byte{}
		for _, b := range p {
			out = append(out, b...)
		}
		return out
	}
	s := func(x string) []byte { return []byte(x) }
	cases := []struct {
		name          string
		file          []byte // nil: no file
		dir, readOnly bool
	}{
		{name: "missing"},
		{name: "empty", file: []byte{}},
		{name: "newline_then_token", file: cat(s("\n"), a(64))},
		{name: "len_1", file: a(1)},
		{name: "len_63", file: a(63)},
		{name: "len_64", file: a(64)},
		{name: "len_256", file: a(256)},
		{name: "len_257", file: a(257)},
		{name: "trailing_newline", file: cat(a(64), s("\n"))},
		{name: "crlf", file: cat(a(64), s("\r\n"))},
		{name: "second_line", file: cat(a(64), s("\nmore"))},
		{name: "short_first_line", file: cat(a(8), s("\n"), a(64))},
		{name: "leading_space", file: cat(s(" "), a(64))},
		{name: "spaces_make_length", file: cat(a(62), s("  "))},
		{name: "only_spaces", file: s("   ")},
		{name: "not_utf8", file: cat([]byte{0xff, 0xfe}, a(62))},
		{name: "path_is_dir", dir: true},
		{name: "missing_read_only", readOnly: true},
	}
	enc := json.NewEncoder(os.Stdout)
	for _, c := range cases {
		dir, err := os.MkdirTemp("", "tok")
		if err != nil {
			panic(err)
		}
		path := filepath.Join(dir, tokens.AlgodTokenFilename)
		r := row{Name: c.name, Dir: c.dir, ReadOnly: c.readOnly}
		if c.file != nil {
			h := hex.EncodeToString(c.file)
			r.File = &h
			if err := os.WriteFile(path, c.file, 0600); err != nil {
				panic(err)
			}
		}
		if c.dir {
			if err := os.Mkdir(path, 0700); err != nil {
				panic(err)
			}
		}
		if c.readOnly {
			if err := os.Chmod(dir, 0500); err != nil {
				panic(err)
			}
		}
		token, wrote, err := tokens.ValidateOrGenerateAPIToken(dir, tokens.AlgodTokenFilename)
		r.Generated = wrote
		if err != nil {
			r.Error = strings.ReplaceAll(err.Error(), dir, "<dir>")
		} else if !wrote {
			r.Token = hex.EncodeToString([]byte(token))
		} else {
			on, err := os.ReadFile(path)
			if err != nil || string(on) != token || len(token) != 64 {
				panic("generated token is not the 64-byte file")
			}
		}
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
		os.Chmod(dir, 0700)
		os.RemoveAll(dir)
	}
}
