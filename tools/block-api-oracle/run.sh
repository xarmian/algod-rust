#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage block_api_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's REST API package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/block-api-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
P=$G/daemon/algod/api/server/v2
OUT=$REPO/crates/node/algo-rest-api/tests/fixtures/block_api.jsonl
sed 's/\r$//' "$HERE/block_api_oracle_test.go.txt" > "$P/zz_block_api_oracle_test.go"
trap 'rm -f "$P/zz_block_api_oracle_test.go"' EXIT
cd "$G"
BLOCK_API_OUT=$OUT go test -count=1 -run '^TestBlockAPIOracle$' ./daemon/algod/api/server/v2/ | tail -15
wc -lc "$OUT"
