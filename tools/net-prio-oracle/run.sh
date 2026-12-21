#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2838: stage net_prio_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's node package, run it, and write the fixture. The
# voting keys are random, so every run writes other bytes.
#
#   GOALGORAND=$HOME/go-algorand tools/net-prio-oracle/run.sh
#
# Needs `make libsodium` done in that checkout and Go 1.27.4 (the checkout's
# toolchain line). Run it on Linux/WSL, not on a CRLF Windows checkout.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/bin/algod-rust/tests/fixtures/net_prio
mkdir -p "$FIX"
sed 's/\r$//' "$HERE/net_prio_oracle_test.go.txt" > "$G/node/zz_net_prio_oracle_test.go"
trap 'rm -f "$G/node/zz_net_prio_oracle_test.go"' EXIT
cd "$G"
NP_OUT=$FIX/oracle.json go test -count=1 -run '^TestNetPrioOracle$' ./node/ | tail -30
wc -lc "$FIX/oracle.json"
