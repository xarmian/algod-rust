#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2947: stage fetch_and_write_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's catchup package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/catchup-fetch-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/core/algo-ledger/tests/fixtures/catchup_fetch_go.jsonl
trap 'rm -f "$G/catchup/zz_fetch_and_write_oracle_test.go"' EXIT
sed 's/\r$//' "$HERE/fetch_and_write_oracle_test.go.txt" > "$G/catchup/zz_fetch_and_write_oracle_test.go"
(cd "$G" && CATCHUP_FETCH_OUT=$FIX go test -count=1 -run '^TestFetchAndWriteOracle$' ./catchup/ | tail -15)
wc -l "$FIX"
