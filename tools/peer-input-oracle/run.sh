#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage peer_input_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's network package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/peer-input-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/node/algo-network/tests/fixtures/peer_input_go.jsonl
trap 'rm -f "$G/network/zz_peer_input_oracle_test.go"' EXIT
sed 's/\r$//' "$HERE/peer_input_oracle_test.go.txt" > "$G/network/zz_peer_input_oracle_test.go"
(cd "$G" && PEER_INPUT_OUT=$FIX go test -count=1 -run '^TestPeerInputOracle$' ./network/ | tail -15)
gzip -9nf "$FIX"
ls -l "$FIX.gz"
