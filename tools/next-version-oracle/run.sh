#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2905: stage next_version_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's node package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/next-version-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
P=$G/node
OUT=$REPO/crates/core/algo-types/tests/fixtures/next_version_go.jsonl.gz
sed 's/\r$//' "$HERE/next_version_oracle_test.go.txt" > "$P/zz_next_version_oracle_test.go"
TMP=$(mktemp)
trap 'rm -f "$P/zz_next_version_oracle_test.go" "$TMP"' EXIT
cd "$G"
NEXT_VERSION_OUT=$TMP go test -count=1 -run '^TestNextVersionOracle$' ./node/ | tail -15
mkdir -p "$(dirname "$OUT")"
gzip -9nc "$TMP" > "$OUT"
wc -l "$TMP"; wc -c "$OUT"
