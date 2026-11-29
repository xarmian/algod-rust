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

// Parity oracle for algod-rust issue #2642: go-algorand v5.1.1-stable's
// `Local.EnsureAndResolveGenesisDirs` (config/localTemplate.go), whose
// `moveDirIfExists` moves the crash and stateproof DB files (each with its
// `-shm`/`-wal`) from ColdDataDir to HotDataDir when separate hot and cold
// directories are configured and CrashDBDir/StateproofDir are not (v5.1.1,
// #6732: no source file means nothing to migrate, so a restart is a no-op; a
// file already in the destination is an error and nothing is moved). One JSON
// row per scenario: the mode, the files in the cold and hot directories before,
// the error (directories replaced by $COLD/$HOT) and the files in both after.
// The Rust test `config_dirs_oracle_rows_match_go` in
// bin/algod-rust/src/commands/participate.rs replays them.
//
// The test is staged into config/ of a go-algorand checkout at the pin
// (`make libsodium` first, as for every go-algorand build here):
//
//	cp tools/config-dirs-oracle/oracle_test.go //	   ../go-algorand/config/zz_algod_rust_dirs_oracle_test.go
//	(cd ../go-algorand && ORACLE_OUT=$PWD/dirs_out.jsonl go test -count=1 //	   -run '^TestAlgodRustDirsOracle$' ./config/)
//	cp ../go-algorand/dirs_out.jsonl //	   bin/algod-rust/tests/fixtures/config_dirs_migrate.jsonl
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type zzNopLogger struct{}

func (zzNopLogger) Infof(string, ...any) {}
func (zzNopLogger) Warnf(string, ...any) {}

var zzNames = []string{
	"crash.sqlite", "crash.sqlite-shm", "crash.sqlite-wal",
	"stateproof.sqlite", "stateproof.sqlite-shm", "stateproof.sqlite-wal",
}

func zzSubset(mask int) []string {
	out := []string{}
	for i, n := range zzNames {
		if mask&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func zzList(t *testing.T, dir string) []string {
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func TestAlgodRustDirsOracle(t *testing.T) {
	outPath := os.Getenv("ORACLE_OUT")
	require.NotEmpty(t, outPath, "set ORACLE_OUT")
	f, err := os.Create(outPath)
	require.NoError(t, err)
	defer f.Close()
	enc := json.NewEncoder(f)

	emit := func(mode string, coldMask, hotMask int) {
		if mode == "same_dir" || mode == "root_only" {
			hotMask = 0 // one directory: nothing separate to pre-fill
		}
		root := t.TempDir()
		cfg := GetDefaultLocal()
		coldBase, hotBase := filepath.Join(root, "cold"), filepath.Join(root, "hot")
		switch mode {
		case "split", "crash_dir", "stateproof_dir":
			cfg.HotDataDir, cfg.ColdDataDir = hotBase, coldBase
		case "same_dir":
			cfg.HotDataDir, cfg.ColdDataDir = coldBase, coldBase
			hotBase = coldBase
		case "root_only":
			coldBase, hotBase = root, root
		}
		if mode == "crash_dir" {
			cfg.CrashDBDir = filepath.Join(root, "crashdir")
		}
		if mode == "stateproof_dir" {
			cfg.StateproofDir = filepath.Join(root, "spdir")
		}
		coldDir, hotDir := filepath.Join(coldBase, "g"), filepath.Join(hotBase, "g")
		require.NoError(t, os.MkdirAll(coldDir, 0755))
		require.NoError(t, os.MkdirAll(hotDir, 0755))
		for _, n := range zzSubset(coldMask) {
			require.NoError(t, os.WriteFile(filepath.Join(coldDir, n), []byte("c-"+n), 0644))
		}
		for _, n := range zzSubset(hotMask) {
			require.NoError(t, os.WriteFile(filepath.Join(hotDir, n), []byte("h-"+n), 0644))
		}
		_, rerr := cfg.EnsureAndResolveGenesisDirs(root, "g", zzNopLogger{})
		errText := ""
		if rerr != nil {
			errText = strings.ReplaceAll(strings.ReplaceAll(rerr.Error(), coldDir, "$COLD"), hotDir, "$HOT")
		}
		// the content too: a moved file keeps its bytes, so which side a file
		// came from is visible
		content := func(dir string) map[string]string {
			m := map[string]string{}
			for _, n := range zzList(t, dir) {
				b, err := os.ReadFile(filepath.Join(dir, n))
				require.NoError(t, err)
				m[n] = string(b)
			}
			return m
		}
		require.NoError(t, enc.Encode(map[string]any{
			"mode": mode, "cold_before": zzSubset(coldMask), "hot_before": zzSubset(hotMask),
			"error": errText, "cold_after": content(coldDir), "hot_after": content(hotDir),
		}))
	}

	for cold := 0; cold < 64; cold++ {
		for hot := 0; hot < 64; hot++ {
			emit("split", cold, hot)
		}
		for _, mode := range []string{"crash_dir", "stateproof_dir", "same_dir", "root_only"} {
			for _, hot := range []int{0, 63, 1, 8} {
				emit(mode, cold, hot)
			}
		}
	}
}
