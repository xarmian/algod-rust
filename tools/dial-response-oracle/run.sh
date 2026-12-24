#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2969: stage the test of this folder into a go-algorand v5.1.2-stable
# checkout's network package, run it, write the two fixtures.
#
#   GOALGORAND=$HOME/go-algorand tools/dial-response-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
F=$REPO/crates/node/algo-network/tests/fixtures
export DIAL_OUT=$F/dial_response_go.jsonl ACCEPT_OUT=$F/accept_headers_go.jsonl
trap 'rm -f "$G/network/zz_dial_oracle_test.go"' EXIT
sed 's/\r$//' "$HERE/dial_oracle_test.go.txt" > "$G/network/zz_dial_oracle_test.go"
(cd "$G" && go test -count=1 -run '^Test(Dial|Accept)Oracle$' ./network/ | tail -15)
gzip -9nf "$DIAL_OUT"
ls -l "$DIAL_OUT.gz" "$ACCEPT_OUT"
