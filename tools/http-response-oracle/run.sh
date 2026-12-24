#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2953: stage the test of this folder into a go-algorand v5.1.2-stable
# checkout's rpcs package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/http-response-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
F=$REPO/crates/node/algo-rest-client/tests/fixtures/http_response_go.jsonl
export HTTP_RESPONSE_OUT=$F
mkdir -p "$(dirname "$F")"
trap 'rm -f "$G/rpcs/zz_http_response_oracle_test.go"' EXIT
sed 's/\r$//' "$HERE/http_response_oracle_test.go.txt" > "$G/rpcs/zz_http_response_oracle_test.go"
(cd "$G" && go test -count=1 -run '^TestHTTPResponseOracle$' ./rpcs/ | tail -15)
gzip -9nf "$F"
ls -l "$F.gz"
