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

// goal-catchpoint-label-oracle records what `goal node catchup` makes of the
// answers to its catchpoint label lookup, and of the answers to its consent
// prompt (cmd/goal/node.go; issue #2973). getMissingCatchpointLabel is copied
// from there (package main cannot be imported).
//
//	cp -r tools/goal-catchpoint-label-oracle ../go-algorand/cmd/
//	(cd ../go-algorand && make libsodium && go run ./cmd/goal-catchpoint-label-oracle) \
//	  > crates/tools/goal-rust/tests/fixtures/catchpoint_label_go.jsonl
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/algorand/go-algorand/ledger/ledgercore"
)

func getMissingCatchpointLabel(URL string) (label string, err error) {
	resp, err := http.Get(URL)
	if err != nil {
		return
	}
	if resp.StatusCode != 200 {
		err = errors.New(resp.Status)
		return
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}
	label = string(body)
	label = strings.TrimSuffix(label, "\n")

	// check if label is a valid catchpoint label
	_, _, err = ledgercore.ParseCatchpointLabel(label)
	if err != nil {
		return
	}
	return
}

type row struct {
	Name    string   `json:"name"`
	Answers []string `json:"answers,omitempty"`
	Label   *string  `json:"label,omitempty"`
	Err     *string  `json:"err,omitempty"`
	Input   *string  `json:"input,omitempty"`
	Consent *bool    `json:"consent,omitempty"`
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// answer serves one raw response per connection, in turn.
func answer(answers [][]byte) (string, func()) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() {
		for _, a := range answers {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			c.Write(a)
			c.Close()
		}
	}()
	return "http://" + l.Addr().String(), func() { l.Close() }
}

func ok(headers string, body []byte) []byte {
	return append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n", headers, len(body))), body...)
}

func main() {
	hash := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
	good := "6500000#" + hash
	g := []byte(good + "\n")
	cases := []struct {
		name    string
		answers [][]byte
	}{
		{"valid", [][]byte{ok("", []byte(good))}},
		{"newline", [][]byte{ok("", g)}},
		{"two newlines", [][]byte{ok("", []byte(good+"\n\n"))}},
		{"crlf", [][]byte{ok("", []byte(good+"\r\n"))}},
		{"space", [][]byte{ok("", []byte(good+" "))}},
		{"bom", [][]byte{ok("", []byte("\xef\xbb\xbf"+good))}},
		{"charset utf-16", [][]byte{ok("Content-Type: text/plain; charset=utf-16\r\n", []byte(good))}},
		{"not utf-8 round", [][]byte{ok("", []byte("1\xff#"+hash))}},
		{"not utf-8 hash", [][]byte{ok("", []byte("1#AA\xff"))}},
		{"empty", [][]byte{ok("", nil)}},
		{"no hash mark", [][]byte{ok("", []byte("<html>no</html>"))}},
		{"two hash marks", [][]byte{ok("", []byte("1#AA#AA"))}},
		{"plus round", [][]byte{ok("", []byte("+1#"+hash))}},
		{"round too large", [][]byte{ok("", []byte("18446744073709551616#"+hash))}},
		{"quoted round", [][]byte{ok("", []byte("a\"\t\n\x01é#AA"))}},
		{"hash not base32", [][]byte{ok("", []byte("1#aa"))}},
		{"hash too long", [][]byte{ok("", []byte("1#"+strings.Repeat("A", 56)))}},
		{"hash short", [][]byte{ok("", []byte("1#AAAA"))}},
		{"hash empty", [][]byte{ok("", []byte("1#"))}},
		{"not found", [][]byte{[]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"bad request", [][]byte{[]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"forbidden", [][]byte{[]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"reason not utf-8", [][]byte{[]byte("HTTP/1.1 404 No\xff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"no answer", [][]byte{{}}},
		{"own reason", [][]byte{[]byte("HTTP/1.1 403 Go away: now\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"no reason", [][]byte{[]byte("HTTP/1.1 500\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"created", [][]byte{[]byte("HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}},
		{"redirect", [][]byte{[]byte("HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), ok("", g)}},
		{"cut short", [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 90\r\nConnection: close\r\n\r\n123#")}},
		{"deflate", [][]byte{ok("Content-Encoding: deflate\r\n", g)}},
	}
	enc := json.NewEncoder(os.Stdout)
	for _, c := range cases {
		url, stop := answer(c.answers)
		label, err := getMissingCatchpointLabel(url + "/latest.catchpoint")
		stop()
		r := row{Name: c.name}
		for _, a := range c.answers {
			r.Answers = append(r.Answers, b64(a))
		}
		if err != nil {
			s := b64([]byte(strings.ReplaceAll(err.Error(), url, "URL")))
			r.Err = &s
		} else {
			s := b64([]byte(label))
			r.Label = &s
		}
		enc.Encode(r)
	}
	for _, in := range []string{"yes\n", "yes", "yes\r\n", "yes\r", " yes\n", "yes \n", "YES\n", "y\n", "\n", "", "yes\nno\n", "no\nyes\n"} {
		text, _ := bufio.NewReader(strings.NewReader(in)).ReadString('\n')
		text = strings.ReplaceAll(text, "\n", "")
		accepted := text == "yes"
		s := in
		enc.Encode(row{Name: "consent", Input: &s, Consent: &accepted})
	}
}
