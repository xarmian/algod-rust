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

// go-http-gzip-oracle records how go's HTTP client treats gzip (issue #2974):
// the request it sends, what a caller gets of an answer, and what
// compress/gzip makes of well-formed and damaged streams. It needs only the
// standard library:
//
//	go run ./tools/go-http-gzip-oracle | gzip -n -9 \
//	  > crates/tools/goal-rust/tests/fixtures/http_gzip_go.jsonl.gz
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
)

type row struct {
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	Method string   `json:"method,omitempty"`
	Body   *string  `json:"body,omitempty"`
	Header []string `json:"header,omitempty"`
	// base64: the gzip stream (kind "stream") or the raw answer
	In string `json:"in"`
	// base64: the request go sent, its host replaced by "HOST"
	Request string `json:"request,omitempty"`
	// base64 of what was read, or its length and CRC-32 when it is long
	Out    *string `json:"out,omitempty"`
	Len    *int    `json:"len,omitempty"`
	Crc    *uint32 `json:"crc,omitempty"`
	Err    string  `json:"err,omitempty"`
	Length *int64  `json:"contentLength,omitempty"`
}

var enc = json.NewEncoder(os.Stdout)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (r *row) read(out []byte, err error) {
	if err != nil {
		r.Err = err.Error()
		return
	}
	if len(out) > 1024 {
		n, c := len(out), crc32.ChecksumIEEE(out)
		r.Len, r.Crc = &n, &c
		return
	}
	s := b64(out)
	r.Out = &s
}

// stream is what a transport's gzip body reads: io.ReadAll over a reader that
// is made at the first Read, so an empty body is an empty result.
func stream(name string, in []byte) {
	r := row{Kind: "stream", Name: name, In: b64(in)}
	z, err := gzip.NewReader(bytes.NewReader(in))
	switch {
	case err == io.EOF:
		r.read(nil, nil)
	case err != nil:
		r.read(nil, err)
	default:
		r.read(io.ReadAll(z))
	}
	enc.Encode(r)
}

func zipLevel(b []byte, level int) []byte {
	var out bytes.Buffer
	w, err := gzip.NewWriterLevel(&out, level)
	if err != nil {
		panic(err)
	}
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func zip(b []byte) []byte { return zipLevel(b, gzip.DefaultCompression) }

// member is a gzip member with the given header flags and fields.
func member(flags byte, fields []byte, data []byte) []byte {
	z := zip(data)
	head := append([]byte(nil), z[:10]...)
	head[3] = flags
	head = append(head, fields...)
	if flags&2 != 0 {
		c := crc32.ChecksumIEEE(head)
		head = append(head, byte(c), byte(c>>8))
	}
	return append(head, z[10:]...)
}

func streams() {
	rng := rand.New(rand.NewSource(2974))
	words := []string{"round", "catchpoint", "label", "account", " ", "{", "}", ":", "\"", "1234567890"}
	var sb strings.Builder
	for sb.Len() < 700 {
		sb.WriteString(words[rng.Intn(len(words))])
	}
	text := []byte(sb.String())
	noise := make([]byte, 90000)
	rng.Read(noise)
	long := bytes.Repeat(text, 200)

	for _, level := range []int{gzip.NoCompression, gzip.BestSpeed, gzip.DefaultCompression, gzip.BestCompression, gzip.HuffmanOnly} {
		for i, data := range [][]byte{nil, []byte("a"), []byte("abcabcabcabc"), text, long} {
			stream(fmt.Sprintf("level %d data %d", level, i), zipLevel(data, level))
		}
	}
	stream("noise", zip(noise))
	stream("stored long", zipLevel(long, gzip.NoCompression))
	stream("noise then repeats", zip(append(append([]byte(nil), noise[:40000]...), noise[:40000]...)))
	var flushed bytes.Buffer
	w := gzip.NewWriter(&flushed)
	w.Write(text[:100])
	w.Flush()
	w.Write(text[100:])
	w.Close()
	stream("flushed", flushed.Bytes())

	good := zip(text)
	stream("two members", append(zip([]byte("one ")), zip([]byte("two"))...))
	for i := 1; i <= 12; i++ {
		stream(fmt.Sprintf("junk %d", i), append(append([]byte(nil), good...), bytes.Repeat([]byte{'j'}, i)...))
	}
	stream("member then half a header", append(append([]byte(nil), good...), good[:6]...))
	stream("extra", member(4, []byte{3, 0, 'x', 'y', 'z'}, text))
	stream("name", member(8, []byte("n\xffame\x00"), text))
	stream("comment", member(16, []byte("c\x00"), text))
	stream("header crc", member(2, nil, text))
	stream("all fields", member(30, []byte{1, 0, 'x', 'n', 0, 'c', 0}, text))
	stream("reserved flags", member(0xe1, nil, text))
	stream("name of 511", member(8, append(bytes.Repeat([]byte{'n'}, 511), 0), text))
	stream("name of 512", member(8, append(bytes.Repeat([]byte{'n'}, 512), 0), text))
	for _, flags := range []byte{2, 4, 8, 16} {
		m := member(flags, map[byte][]byte{4: {5, 0, 1, 2, 3, 4, 5}, 8: []byte("name\x00"), 16: []byte("com\x00")}[flags], nil)
		for n := 10; n < 18 && n < len(m); n++ {
			stream(fmt.Sprintf("flags %d cut at %d", flags, n), m[:n])
		}
	}
	bad := member(2, nil, text)
	bad[10] ^= 1
	stream("wrong header crc", bad)

	// every cut and every damaged byte of streams of each block kind
	short := []byte("abcabcabcabc round round round")
	for _, c := range []struct {
		name string
		z    []byte
	}{{"dynamic", good}, {"fixed", zip(short)}, {"stored", zipLevel(short, gzip.NoCompression)}} {
		for n := 0; n < len(c.z); n++ {
			stream(fmt.Sprintf("%s cut at %d", c.name, n), c.z[:n])
		}
		for i := 0; i < len(c.z); i++ {
			for _, x := range []byte{0x01, 0x80, 0xff} {
				d := append([]byte(nil), c.z...)
				d[i] ^= x
				stream(fmt.Sprintf("%s byte %d xor %d", c.name, i, x), d)
			}
		}
	}

	// garbage behind a good header
	head := good[:10]
	for i := 0; i < 1500; i++ {
		g := make([]byte, 1+rng.Intn(60))
		rng.Read(g)
		// a third each as they come, as a dynamic block, as a fixed one
		switch i % 3 {
		case 1:
			g[0] = g[0]&^6 | 4
		case 2:
			g[0] = g[0]&^6 | 2
		}
		stream(fmt.Sprintf("garbage %d", i), append(append([]byte(nil), head...), g...))
	}
}

// exchange sends one request with go's default client to a server that
// records it and writes `answer`.
func exchange(name, method string, body *string, header []string, answer []byte) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var req []byte
		length := 0
		for {
			line, err := br.ReadString('\n')
			req = append(req, line...)
			if n, ok := strings.CutPrefix(line, "Content-Length: "); ok {
				fmt.Sscan(n, &length)
			}
			if err != nil || line == "\r\n" {
				break
			}
		}
		b := make([]byte, length)
		io.ReadFull(br, b)
		got <- append(req, b...)
		c.Write(answer)
	}()
	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(*body)
	}
	req, err := http.NewRequest(method, "http://"+l.Addr().String()+"/p?q=1", reader)
	if err != nil {
		panic(err)
	}
	for _, h := range header {
		k, v, _ := strings.Cut(h, ": ")
		req.Header.Set(k, v)
	}
	r := row{Kind: "exchange", Name: name, Method: method, Body: body, Header: header, In: b64(answer)}
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Do(req)
	r.Request = b64([]byte(strings.ReplaceAll(string(<-got), l.Addr().String(), "HOST")))
	if err != nil {
		r.Err = "transport"
		enc.Encode(r)
		return
	}
	r.Length = &resp.ContentLength
	out, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	r.read(out, err)
	enc.Encode(r)
}

func answer(headers string, body []byte) []byte {
	return append([]byte("HTTP/1.1 200 OK\r\n"+headers+"Connection: close\r\n\r\n"), body...)
}

func sized(headers string, body []byte) []byte {
	return answer(fmt.Sprintf("%sContent-Length: %d\r\n", headers, len(body)), body)
}

func exchanges() {
	z := zip([]byte("hello, hello, hello"))
	gz := "Content-Encoding: gzip\r\n"
	plain := sized("", []byte("plain"))
	body := "the body"
	empty := ""
	token := []string{"X-Algo-API-Token: aaaa"}
	exchange("get", "GET", nil, token, plain)
	exchange("post with a body", "POST", &body, token, plain)
	exchange("post without one", "POST", nil, token, plain)
	exchange("post empty", "POST", &empty, token, plain)
	exchange("delete", "DELETE", nil, token, plain)
	exchange("head", "HEAD", nil, token, answer(gz+"Content-Length: 9\r\n", nil))
	exchange("two headers", "GET", nil, []string{"Content-Type: application/json", "X-Algo-API-Token: aaaa"}, plain)
	exchange("gzip", "GET", nil, nil, sized(gz, z))
	exchange("gzip capitals", "GET", nil, nil, sized("content-encoding: GZip\r\n", z))
	exchange("gzip twice named", "GET", nil, nil, sized("Content-Encoding: br\r\n"+gz, z))
	exchange("gzip first of two", "GET", nil, nil, sized(gz+"Content-Encoding: br\r\n", z))
	exchange("gzip list", "GET", nil, nil, sized("Content-Encoding: gzip, br\r\n", z))
	exchange("x-gzip", "GET", nil, nil, sized("Content-Encoding: x-gzip\r\n", z))
	exchange("gzip empty", "GET", nil, nil, sized(gz, nil))
	exchange("gzip no content", "DELETE", nil, nil, answer(gz+"Content-Length: 0\r\n", nil))
	exchange("gzip up to the close", "GET", nil, nil, answer(gz, z))
	exchange("gzip chunked", "GET", nil, nil, answer(gz+"Transfer-Encoding: chunked\r\n", []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(z), z))))
	exchange("gzip chunked cut", "GET", nil, nil, answer(gz+"Transfer-Encoding: chunked\r\n", []byte(fmt.Sprintf("%x\r\n%s\r\n", len(z), z))))
	exchange("gzip chunk too short", "GET", nil, nil, answer(gz+"Transfer-Encoding: chunked\r\n", []byte(fmt.Sprintf("%x\r\n%s", len(z), z[:12]))))
	exchange("gzip cut transfer", "GET", nil, nil, answer(gz+fmt.Sprintf("Content-Length: %d\r\n", len(z)), z[:14]))
	exchange("gzip all but the length", "GET", nil, nil, answer(gz+fmt.Sprintf("Content-Length: %d\r\n", len(z)+5), z))
	damaged := append([]byte(nil), z...)
	damaged[10] = 0x07
	exchange("gzip damaged in a cut transfer", "GET", nil, nil, answer(gz+fmt.Sprintf("Content-Length: %d\r\n", len(z)+5), damaged))
	exchange("gzip damaged", "GET", nil, nil, sized(gz, damaged))
	exchange("gzip own accept-encoding", "GET", nil, []string{"Accept-Encoding: gzip"}, sized(gz, z))
	exchange("range", "GET", nil, []string{"Range: bytes=0-"}, sized(gz, z))
}

func main() {
	exchanges()
	streams()
}
