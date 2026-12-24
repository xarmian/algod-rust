#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2955: stage the test of this folder into a go-algorand v5.1.2-stable
# checkout's data package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/tx-dup-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL. The
# keys are fixed, the genesis accounts of the last 16 rows are not: a run writes
# the same results with other bytes for those.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
export ORACLE_OUT=$(mktemp)
trap 'rm -f "$G/data/zz_tx_dup_oracle_test.go" "$ORACLE_OUT"' EXIT
sed 's/\r$//' "$HERE/tx_dup_oracle_test.go.txt" > "$G/data/zz_tx_dup_oracle_test.go"
(cd "$G" && go test -count=1 -run '^TestTxDupOracle$' ./data/ | tail -15)
wc -l "$ORACLE_OUT"
gzip -9nc "$ORACLE_OUT" > "$REPO/crates/node/algo-network/tests/fixtures/tx_dup_go.jsonl.gz"
