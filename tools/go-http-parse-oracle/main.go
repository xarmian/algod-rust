// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Algod DAO
//
// What go's net/http client reports for answers with unusual headers and
// chunked bodies. Standard library only:
//
//	go run tools/go-http-parse-oracle/main.go > crates/tools/goal-rust/tests/fixtures/http_parse_go.jsonl
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

type row struct {
	Name          string `json:"name"`
	In            string `json:"in"`
	Err           string `json:"err,omitempty"`
	Status        int    `json:"status,omitempty"`
	ContentLength int64  `json:"contentLength"`
	Body          string `json:"body,omitempty"`
	BodyErr       string `json:"bodyErr,omitempty"`
}

func run(name, answer string) row {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		io.WriteString(c, answer)
	}()
	url := "http://" + l.Addr().String() + "/x"
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}}
	out := row{Name: name, In: base64.StdEncoding.EncodeToString([]byte(answer))}
	resp, err := client.Get(url)
	if err != nil {
		out.Err = strings.Replace(err.Error(), "Get \""+url+"\": ", "", 1)
		return out
	}
	defer resp.Body.Close()
	out.Status, out.ContentLength = resp.StatusCode, resp.ContentLength
	body, err := io.ReadAll(resp.Body)
	out.Body = base64.StdEncoding.EncodeToString(body)
	if err != nil {
		out.BodyErr = err.Error()
	}
	return out
}

func main() {
	const ok = "HTTP/1.1 200 OK\r\n"
	head := func(h string) string { return ok + h + "\r\n\r\n" }
	chunked := func(b string) string { return ok + "Transfer-Encoding: chunked\r\n\r\n" + b }
	long := strings.Repeat("a", 100)
	cases := []struct{ name, answer string }{
		{"initial space", ok + " A: b\r\n\r\n"},
		{"initial tab", ok + "\tA: b\r\n\r\n"},
		{"initial space long", ok + " " + long + "\r\n\r\n"},
		{"initial space 80", ok + " " + long[:79] + "\r\n\r\n"},
		{"initial space 81", ok + " " + long[:80] + "\r\n\r\n"},
		{"initial space eof", ok + " A"},
		{"folded length", head("Content-Length:\r\n 2") + "ok"},
		{"folded length tab", head("Content-Length:\r\n\t2  ") + "ok"},
		{"folded value", head("A: b\r\n c\r\n\td\r\nContent-Length: 2") + "ok"},
		{"folded eof", ok + "A: b\r\n "},
		{"folded no colon first", head("abc\r\n : d")},
		{"folded bad value", head("A: b\r\n \x01")},
		{"key with space", head("a b: c")},
		{"space before colon", head("A : b")},
		{"key control", head("a\x01: c")},
		{"key high byte", head("a\xff: c")},
		{"key empty", head(": v")},
		{"value nul", head("A: \x00")},
		{"value del", head("A: \x7f")},
		{"value cr", head("A: b\rc")},
		{"value high byte", head("A: \x80\xff\r\nContent-Length: 2") + "ok"},
		{"value empty", head("A:\r\nContent-Length: 2") + "ok"},
		{"bare lf headers", "HTTP/1.1 200 OK\nContent-Length: 2\n\nok"},
		{"bad line with quote", head("A B: \"c\"\t\xff")},
		{"missing colon", head("bad \"x\" \xff")},
		{"eof in header line", ok + "A: b"},
		{"chunk plain", chunked("2\r\nok\r\n0\r\n\r\n")},
		{"chunk upper hex", chunked("A\r\n0123456789\r\n0\r\n\r\n")},
		{"chunk size empty", chunked("\r\nok\r\n0\r\n\r\n")},
		{"chunk size only ext", chunked(";x\r\nok\r\n0\r\n\r\n")},
		{"chunk size bad", chunked("zz\r\nok\r\n0\r\n\r\n")},
		{"chunk size leading space", chunked(" 2\r\nok\r\n0\r\n\r\n")},
		{"chunk size trailing space", chunked("2 \t\r\nok\r\n0\r\n\r\n")},
		{"chunk size space before ext", chunked("2 ;x\r\nok\r\n0\r\n\r\n")},
		{"chunk size plus", chunked("+2\r\nok\r\n0\r\n\r\n")},
		{"chunk size 16 digits", chunked("0000000000000002\r\nok\r\n0\r\n\r\n")},
		{"chunk size 17 digits", chunked("00000000000000002\r\nok\r\n0\r\n\r\n")},
		{"chunk size 17 then bad", chunked("00000000000000002z\r\nok\r\n0\r\n\r\n")},
		{"chunk size huge", chunked("ffffffffffffffff\r\nok")},
		{"chunk bare lf", chunked("2\nok\r\n0\r\n\r\n")},
		{"chunk bare cr", chunked("2;a\rb\r\nok\r\n0\r\n\r\n")},
		{"chunk no crlf", chunked("2\r\nokXX0\r\n\r\n")},
		{"chunk lf only after data", chunked("2\r\nok\n0\r\n\r\n")},
		{"chunk eof in size", chunked("2")},
		{"chunk eof no chunks", chunked("")},
		{"chunk eof in data", chunked("5\r\nok")},
		{"chunk eof after data", chunked("2\r\nok")},
		{"chunk eof in crlf", chunked("2\r\nok\r")},
		{"chunk eof before last", chunked("2\r\nok\r\n")},
		{"chunk line too long", chunked("2;" + strings.Repeat("e", 5000) + "\r\nok\r\n0\r\n\r\n")},
		{"chunk line 4094", chunked("2;" + strings.Repeat("e", 4092) + "\r\nok\r\n0\r\n\r\n")},
		{"chunk line 4095", chunked("2;" + strings.Repeat("e", 4093) + "\r\nok\r\n0\r\n\r\n")},
		{"chunk overhead", chunked(strings.Repeat("1;"+strings.Repeat("e", 4000)+"\r\na\r\n", 6) + "0\r\n\r\n")},
		{"trailer", chunked("2\r\nok\r\n0\r\nX-T: y\r\n\r\n")},
		{"trailer bad", chunked("2\r\nok\r\n0\r\nbad\r\n\r\n")},
		{"trailer bad key", chunked("2\r\nok\r\n0\r\na b: c\r\n\r\n")},
		{"trailer missing end", chunked("2\r\nok\r\n0\r\n")},
		{"trailer half end", chunked("2\r\nok\r\n0\r\n\r")},
		{"trailer no end after field", chunked("2\r\nok\r\n0\r\nX-T: y\r\n")},
		{"trailer bare lf", chunked("2\r\nok\r\n0\r\n\n")},
		{"trailer space", chunked("2\r\nok\r\n0\r\n X: y\r\n\r\n")},
		{"value extra cr", head("A: b\r")},
		{"continuation extra cr", head("A: b\r\n c\r")},
		{"line of one cr", ok + "A: b\r\n\r\r\n\r\n"},
		{"trailer 4096", chunked("2\r\nok\r\n0\r\nX: " + strings.Repeat("v", 4089) + "\r\n\r\n")},
		{"trailer 4097", chunked("2\r\nok\r\n0\r\nX: " + strings.Repeat("v", 4090) + "\r\n\r\n")},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	for _, c := range cases {
		if err := enc.Encode(run(c.name, c.answer)); err != nil {
			panic(err)
		}
	}
}
