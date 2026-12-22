#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage agreement_text_oracle_test.go.txt into a go-algorand
# v5.1.2-stable checkout's agreement package, run it, write the fixture.
#
#   GOALGORAND=$HOME/go-algorand tools/agreement-text-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/core/algo-agreement/tests/fixtures
mkdir -p "$FIX"
sed 's/\r$//' "$HERE/agreement_text_oracle_test.go.txt" > "$G/agreement/zz_agreement_text_oracle_test.go"
trap 'rm -f "$G/agreement/zz_agreement_text_oracle_test.go"' EXIT
cd "$G"
TEXT_OUT=$FIX/texts.jsonl go test -count=1 -run '^TestAgreementTextOracle$' -v ./agreement/ | tail -15
wc -lc "$FIX/texts.jsonl"
