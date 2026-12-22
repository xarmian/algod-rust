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

// Oracle for `algod-rust algocfg`: what go's `algocfg` prints, exits with and
// leaves in config.json, for every field of go's config.Local with values of
// every shape, for the profiles, and for the errors around the file (#2875).
//
//	cp -r tools/algocfg-oracle ../go-algorand/cmd/algocfg-oracle
//	cd ../go-algorand && make libsodium
//	go build -o /tmp/algocfg ./cmd/algocfg && go build -o /tmp/oracle ./cmd/algocfg-oracle
//	rm -r cmd/algocfg-oracle
//	/tmp/oracle /tmp/algocfg > ../algod-rust/bin/algod-rust/tests/fixtures/algocfg.jsonl
//
// The data directory is written as <DIR>. The lines of `profile list` and the
// names in the unknown-profile error come out of a go map, in random order.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/algorand/go-algorand/config"
)

type run struct {
	Args []string `json:"args"`
	// Config is config.json before the run; null for none.
	Config *string `json:"config"`
	Stdin  string  `json:"stdin,omitempty"`
	// Env is ALGORAND_DATA; Dirs the names of the data directories made.
	Env    string  `json:"env,omitempty"`
	Code   int     `json:"code"`
	Stdout string  `json:"stdout"`
	Stderr string  `json:"stderr,omitempty"`
	After  *string `json:"after"`
}

func do(bin string, r run) run {
	dir, err := os.MkdirTemp("", "algocfg")
	check(err)
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "config.json")
	if r.Config != nil {
		check(os.WriteFile(file, []byte(*r.Config), 0o644))
	}
	args := make([]string, len(r.Args))
	for i, a := range r.Args {
		args[i] = strings.ReplaceAll(a, "<DIR>", dir)
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if r.Env != "" {
		cmd.Env = append(cmd.Env, "ALGORAND_DATA="+strings.ReplaceAll(r.Env, "<DIR>", dir))
	}
	cmd.Stdin = strings.NewReader(r.Stdin)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		check(err)
	}
	r.Code = cmd.ProcessState.ExitCode()
	r.Stdout = strings.ReplaceAll(stdout.String(), dir, "<DIR>")
	r.Stderr = strings.ReplaceAll(stderr.String(), dir, "<DIR>")
	if after, err := os.ReadFile(file); err == nil {
		s := string(after)
		r.After = &s
	}
	return r
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func values(t reflect.Type) []string {
	switch t.Kind() {
	case reflect.Bool:
		return []string{"t", "True", "0", "FALSE", "yes", ""}
	case reflect.String:
		return []string{"", "a b&<\"\u00e9\u2028\\"}
	case reflect.Map:
		return []string{"{}"}
	}
	return []string{"0", "7", "+3", "-1", "-90000000001", "4294967297", "9223372036854775807",
		"9223372036854775808", "18446744073709551615", "18446744073709551616", "1.5", "0x10", "1_0", " 1", ""}
}

func main() {
	bin := os.Args[1]
	str := func(s string) *string { return &s }
	var runs []run
	add := func(config *string, stdin string, args ...string) {
		runs = append(runs, run{Args: args, Config: config, Stdin: stdin})
	}
	t := reflect.TypeOf(config.Local{})
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		add(nil, "", "get", "-p", f.Name, "-d", "<DIR>")
		for _, v := range values(f.Type) {
			add(nil, "", "set", "-p", f.Name, "-v", v, "-d", "<DIR>")
		}
		add(str(`{"Archival": true}`), "", "reset", "-p", f.Name, "-d", "<DIR>")
	}
	profiles := []string{"participation", "conduit", "wsRelay", "archival", "development",
		"hybridRelay", "hybridArchival", "hybridClient", "nosuch", ""}
	for _, p := range profiles {
		add(nil, "", "profile", "print", p)
		add(nil, "", "profile", "set", p, "-d", "<DIR>")
		add(str(`{"GossipFanout": 9}`), "", "profile", "set", p, "-y", "-d", "<DIR>")
	}
	for _, answer := range []string{"", "n", "n\n", " N \n", "y\n", "\n", "no\n"} {
		add(str(`{"GossipFanout": 9}`), answer, "profile", "set", "conduit", "-d", "<DIR>")
	}
	add(nil, "", "profile", "list")
	// configs go reads, migrates or refuses
	for _, c := range []string{`{}`, `{"Version": 3}`, `{"Version": 0, "GossipFanout": 4, "NetAddress": ":4160"}`,
		`{"Version": 38, "NetAddress": "1.2.3.4:5", "GoMemLimit": 5, "Unknown": 1}`, `{"Version": 99}`,
		`{"GossipFanout": "x"}`, `{"GossipFanout": -1}`, `{"GossipFanout": 1.5}`, ``, `[1]`, `{"gossipfanout": 8}`,
		`{"AccountUpdatesStatsInterval": 90000000001}`, `{"PriorityPeers": {"b": true, "a": false}}`,
		`{"NetAddress": 5}`, `{"NetAddress": null}`, `{"GossipFanout": 8} trailing`} {
		add(str(c), "", "get", "-p", "GossipFanout", "-d", "<DIR>")
		add(str(c), "", "set", "-p", "Archival", "-v", "true", "-d", "<DIR>")
		add(str(c), "", "reset", "-p", "GossipFanout", "-d", "<DIR>")
	}
	add(str(`{"PriorityPeers": {"b": true, "a": false}}`), "", "get", "-p", "PriorityPeers", "-d", "<DIR>")
	for _, d := range []int64{1, 1500, 1500000, 90000000001, 3600000000000, -5000000000} {
		add(str(fmt.Sprintf(`{"AccountUpdatesStatsInterval": %d}`, d)), "", "get", "-p", "AccountUpdatesStatsInterval", "-d", "<DIR>")
	}
	for _, name := range []string{"nosuch", "", "archival"} {
		add(nil, "", "get", "-p", name, "-d", "<DIR>")
		add(nil, "", "set", "-p", name, "-v", "1", "-d", "<DIR>")
		add(nil, "", "reset", "-p", name, "-d", "<DIR>")
	}
	// data directories: none, a missing one, several, the environment's
	add(nil, "", "get", "-p", "GossipFanout")
	add(nil, "", "set", "-p", "Archival", "-v", "true", "-d", "<DIR>/missing")
	add(nil, "", "get", "-p", "GossipFanout", "-d", "<DIR>/missing")
	add(nil, "", "profile", "set", "conduit", "-d", "<DIR>/missing")
	add(str(`{"GossipFanout": 9}`), "", "get", "-p", "GossipFanout", "-d", "<DIR>", "-d", "<DIR>/missing")
	add(str(`{"GossipFanout": "x"}`), "", "get", "-p", "GossipFanout", "-d", "<DIR>", "-d", "<DIR>/missing")
	runs = append(runs, run{Args: []string{"get", "-p", "GossipFanout"}, Env: "<DIR>", Config: str(`{"GossipFanout": 9}`)})

	out := make([]run, len(runs))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i := range runs {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			out[i] = do(bin, runs[i])
			<-slots
		}()
	}
	wg.Wait()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	for _, r := range out {
		check(enc.Encode(r))
	}
}
