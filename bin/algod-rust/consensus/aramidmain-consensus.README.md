# aramidmain-consensus.json provenance

- Source: `docker/algod-relay/aramidmain/context-aramid/consensus.json` in https://github.com/scholtz/AlgorandNodes, commit `7c2b0cfb67bba9f7908f73aa94d665567ae6c406` (fetched 2026-12-22), stored byte-for-byte.
- Defines the custom protocols `aramidmain-v1.0/1..4` (the chain runs `/3`, which approves an upgrade to `/4`; `/1` is the genesis protocol). `/1..3` carry the `MaxAbsolute*` caps go v5 needs (issue #2599). The file also carries stale copies of the standard protocols (`future`, `v7`..`v12`, spec URLs) from an older go-algorand; algod-rust ignores those: the preset bundle only contributes protocols the binary does not already define (DIV-006).
- Embedded as `NetworkPreset::consensus_json` for `--network aramidmain` (`network_common.rs`); a `<data_dir>/consensus.json` is merged on top and wins per protocol version.
- Pinned by `crates/core/algo-types/tests/aramidmain_consensus_test.rs`, against go v5.1.2's own reading of the file (`tools/custom-consensus-oracle`). After replacing the file, run that oracle again. The previous file (go v4.7.3) is kept as a test fixture.
- Line endings are pinned to LF (`.gitattributes` covers `bin/algod-rust/consensus/**`).
