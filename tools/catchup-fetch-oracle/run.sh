#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issues #2947, #2948: stage the three tests of this folder into a go-algorand
# v5.1.2-stable checkout's catchup package, run them, write the fixtures.
#
#   GOALGORAND=$HOME/go-algorand tools/catchup-fetch-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
export CATCHUP_FETCH_OUT=$REPO/crates/core/algo-ledger/tests/fixtures/catchup_fetch_go.jsonl
export CATCHUP_ROUND_OUT=$REPO/bin/algod-rust/tests/fixtures/catchup_round_go.jsonl
export CATCHUP_HISTORY_OUT=$REPO/crates/node/algo-network/tests/fixtures/peer_history_go.jsonl
trap 'rm -f "$G"/catchup/zz_fetch_*_oracle_test.go' EXIT
for name in fetch_and_write fetch_round fetch_history; do
  sed 's/\r$//' "$HERE/${name}_oracle_test.go.txt" > "$G/catchup/zz_${name}_oracle_test.go"
done
(cd "$G" && go test -count=1 -run '^TestFetch(AndWrite|Round|History)Oracle$' ./catchup/ | tail -15)
wc -l "$CATCHUP_FETCH_OUT" "$CATCHUP_ROUND_OUT" "$CATCHUP_HISTORY_OUT"
