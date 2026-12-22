#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issue #2875: stage the *_test.go.txt files into a go-algorand v5.1.2-stable
# checkout (network, rpcs and config packages), run them, write the fixtures.
#
#   GOALGORAND=$HOME/go-algorand tools/address-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/node/algo-network/tests/fixtures
trap 'rm -f "$G"/{network/zz_address,rpcs/zz_redirect,config/zz_dns_bootstrap}_oracle_test.go' EXIT
stage() { sed 's/\r$//' "$HERE/$1_oracle_test.go.txt" > "$G/$2/zz_$1_oracle_test.go"; }
stage address network
stage redirect rpcs
stage dns_bootstrap config
(cd "$G" && ADDRESS_OUT=$FIX/address_go.jsonl REDIRECT_OUT=$FIX/redirect_go.jsonl \
  DNS_BOOTSTRAP_OUT=$FIX/dns_bootstrap_go.jsonl \
  go test -count=1 -run '^Test(Address|Redirect|DNSBootstrap)Oracle$' ./network/ ./rpcs/ ./config/ | tail -15)
gzip -9nf "$FIX"/{address,redirect,dns_bootstrap}_go.jsonl
ls -l "$FIX"/{address,redirect,dns_bootstrap}_go.jsonl.gz
