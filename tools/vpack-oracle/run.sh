#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage vpack_oracle_test.go.txt into a go-algorand v5.1.2-stable
# checkout's network/vpack package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/vpack-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/node/algo-network/tests/fixtures/vpack_go.jsonl
sed 's/\r$//' "$HERE/vpack_oracle_test.go.txt" > "$G/network/vpack/zz_vpack_oracle_test.go"
trap 'rm -f "$G/network/vpack/zz_vpack_oracle_test.go"' EXIT
(cd "$G" && VPACK_OUT=$FIX go test -count=1 -run '^TestVpackOracle$' -v ./network/vpack/ | tail -15)
gzip -9nf "$FIX"
ls -l "$FIX.gz"
