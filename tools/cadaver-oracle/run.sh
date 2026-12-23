#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2907: let algod-rust's agreement service write a cadaver, then stage
# cadaver_oracle_test.go.txt into a go-algorand v5.1.2-stable checkout's
# agreement package, let go read that file back and drive its own writer, and
# write the fixtures.
#
#   GOALGORAND=$HOME/go-algorand tools/cadaver-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/core/algo-agreement/tests/fixtures/cadaver
W=$(mktemp -d)
trap 'rm -rf "$W" "$G/agreement/zz_cadaver_oracle_test.go"' EXIT
mkdir -p "$FIX"
(cd "$REPO" && CADAVER_OUT=$W/service.cdv cargo test -q -p algo-agreement \
  --test service_multi_node_test service_writes_a_cadaver)
sed 's/\r$//' "$HERE/cadaver_oracle_test.go.txt" > "$G/agreement/zz_cadaver_oracle_test.go"
(cd "$G" && CADAVER_OUT=$W/go.jsonl CADAVER_IN=$W/service.cdv \
  go test -count=1 -run '^TestCadaver(Files|Read)$' -v ./agreement/ | tail -15)
mv "$W/go.jsonl" "$FIX/go.jsonl"
gzip -9nc "$W/service.cdv" > "$FIX/service.cdv.gz"
ls -l "$FIX"
