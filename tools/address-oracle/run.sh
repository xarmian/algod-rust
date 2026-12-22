#!/bin/bash
# Copyright (C) 2026 Algod DAO
# This file is part of algod-rust, a modified work based on go-algorand
# (https://github.com/algorand/go-algorand). Licensed AGPL-3.0-or-later.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Issues #2875, #2898: stage the *_test.go.txt files into a go-algorand v5.1.2-stable
# checkout (network, network/addr, network/p2p/dnsaddr, rpcs and config packages), run them, write the fixtures.
#
#   GOALGORAND=$HOME/go-algorand tools/address-oracle/run.sh
#
# Needs `make libsodium` in that checkout and Go 1.27.4. Run on Linux/WSL.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
G=${GOALGORAND:-$HOME/go-algorand}
FIX=$REPO/crates/node/algo-network/tests/fixtures
TYPES=$REPO/crates/core/algo-types/tests/fixtures
P2P=$REPO/crates/node/algo-p2p/tests/fixtures
trap 'rm -f "$G"/{network/zz_address,network/addr/zz_multiaddr,network/p2p/dnsaddr/zz_dnsaddr,rpcs/zz_redirect,config/zz_dns_bootstrap,config/zz_regexp}_oracle_test.go' EXIT
stage() { sed 's/\r$//' "$HERE/$1_oracle_test.go.txt" > "$G/$2/zz_$1_oracle_test.go"; }
stage address network
stage redirect rpcs
stage dns_bootstrap config
stage regexp config
stage multiaddr network/addr
stage dnsaddr network/p2p/dnsaddr
MA=$(cd "$G" && go list -m -f '{{.Dir}}' github.com/multiformats/go-multiaddr)
(cd "$G" && ADDRESS_OUT=$FIX/address_go.jsonl REDIRECT_OUT=$FIX/redirect_go.jsonl \
  DNS_BOOTSTRAP_OUT=$FIX/dns_bootstrap_go.jsonl REGEXP_OUT=$FIX/regexp_go.jsonl \
  REGEXP_TABLES_OUT=$REPO/crates/node/algo-network/src/go_unicode_tables.txt \
  MULTIADDR_TESTS=$MA/multiaddr_test.go MULTIADDR_OUT=$TYPES/multiaddr_go.jsonl \
  DNSADDR_OUT=$P2P/dnsaddr_go.jsonl \
  go test -count=1 -run '^Test(Address|Redirect|DNSBootstrap|Regexp|Multiaddr|Dnsaddr)Oracle$' ./network/ ./network/addr/ ./network/p2p/dnsaddr/ ./rpcs/ ./config/ | tail -15)
gzip -9nf "$FIX"/{address,redirect,dns_bootstrap,regexp}_go.jsonl "$TYPES/multiaddr_go.jsonl" "$P2P/dnsaddr_go.jsonl"
ls -l "$FIX"/{address,redirect,dns_bootstrap,regexp}_go.jsonl.gz "$TYPES/multiaddr_go.jsonl.gz" "$P2P/dnsaddr_go.jsonl.gz"
