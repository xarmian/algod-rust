#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage rest_fault_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's REST server package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/rest-fault-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
P=$G/daemon/algod/api/server
OUT=$REPO/crates/node/algo-rest-api/tests/fixtures/rest_fault.jsonl
sed 's/\r$//' "$HERE/rest_fault_oracle_test.go.txt" > "$P/zz_rest_fault_oracle_test.go"
trap 'rm -f "$P/zz_rest_fault_oracle_test.go"' EXIT
cd "$G"
REST_FAULT_OUT=$OUT go test -count=1 -run '^TestRestFaultOracle$' ./daemon/algod/api/server/ | tail -15
gzip -9nf "$OUT"
ls -l "$OUT.gz"
