#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2928: stage credential_oracle_test.go.txt into a go-algorand v5.1.2-stable
# checkout's data/committee package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/credential-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/core/algo-agreement/tests/fixtures/credential_go.json
sed 's/\r$//' "$HERE/credential_oracle_test.go.txt" > "$G/data/committee/zz_credential_oracle_test.go"
trap 'rm -f "$G/data/committee/zz_credential_oracle_test.go"' EXIT
(cd "$G" && CREDENTIAL_OUT=$FIX go test -count=1 -run '^TestCredentialOracle$' -v ./data/committee/ | tail -70)
gzip -9nf "$FIX"
ls -l "$FIX.gz"
