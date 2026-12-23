// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// algod-rust is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::Path;

use algo_codec::go_codec_json::{self, Field, Ty};
use algo_error::AlgoError;
use algo_types::{raw_text, AccountData, AccountStatus, Address};
use data_encoding::BASE64;
use serde_json::Value;
use sha2::{Digest as _, Sha512_256};

use crate::state::LedgerState;
use crate::state_delta::AlgoCount;

/// go's `bookkeeping.Genesis` (`data/bookkeeping/genesis.go`), as
/// [`parse_genesis_json`] reads it from a genesis.json. The strings are in the
/// form of [`raw_text`]: a go string is any byte string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisJson {
    pub network: String,
    pub id: String,
    pub proto: String,
    pub alloc: Vec<GenesisAllocation>,
    pub fees: String,
    pub rwd: String,
    /// Genesis block timestamp (seconds since epoch).
    pub timestamp: i64,
    pub comment: String,
    /// "Developer mode networks are a single node network, that operates
    /// without the agreement service being active."
    pub devmode: bool,
}

/// go's `GenesisAllocation`: one account of the genesis block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisAllocation {
    pub addr: String,
    pub comment: String,
    pub state: GenesisAccountState,
}

/// go's `GenesisAccountData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisAccountState {
    pub onl: u8,
    pub algo: u64,
    pub vote: [u8; 32],
    pub stprf: [u8; 64],
    pub sel: [u8; 32],
    pub vote_fst: u64,
    pub vote_lst: u64,
    pub vote_kd: u64,
}

/// The type go decodes a genesis.json into, fields in go's order.
const GENESIS: Ty = Ty::Struct(&[
    Field("id", Ty::Str),
    Field("network", Ty::Str),
    Field("proto", Ty::Str),
    Field(
        "alloc",
        Ty::Slice(
            &Ty::Struct(&[
                Field("addr", Ty::Str),
                Field("comment", Ty::Str),
                Field(
                    "state",
                    Ty::Struct(&[
                        Field("onl", Ty::U8),
                        Field("algo", Ty::U64),
                        Field("vote", Ty::ByteArray(32)),
                        Field("stprf", Ty::ByteArray(64)),
                        Field("sel", Ty::ByteArray(32)),
                        Field("voteFst", Ty::U64),
                        Field("voteLst", Ty::U64),
                        Field("voteKD", Ty::U64),
                    ]),
                ),
            ]),
            "[]bookkeeping.GenesisAllocation",
        ),
    ),
    Field("rwd", Ty::Str),
    Field("fees", Ty::Str),
    Field("timestamp", Ty::I64),
    Field("comment", Ty::Str),
    Field("devmode", Ty::Bool),
]);

/// Resolve the account status a genesis allocation entry should actually get.
///
/// The **fee sink** is forced to `NotParticipating` regardless of the
/// genesis file's declared `onl` value only when the genesis protocol
/// version's `force_non_participating_fee_sink` consensus param is set (Go:
/// `ForceNonParticipatingFeeSink`, v15+, `config/consensus.go:181`,
/// consulted in `data/ledger.go`'s `LoadLedger`) -- issue #1279. Before v15,
/// go instead honors the genesis file's own declared status for the fee
/// sink, exactly like any other account. Verified live against
/// go-algorand v4.6.0-stable (a v15+ genesis protocol) with a *nonzero*
/// rewards-pool balance (issue #449) -- `GET /v2/accounts/{rewardsPool}`
/// reports `"Offline"` (matching this localnet genesis's `"onl": 0`), not
/// `"Not Participating"`; the rewards pool always honors its declared
/// status like any other account, at every protocol version.
///
/// A prior version of this function also forced the rewards pool to
/// `NotParticipating`, based on an earlier live comparison that used a
/// **zero**-balance rewards pool (PR #446) -- with a zero balance, "Offline"
/// and "NotParticipating" are observationally identical in every
/// balance-aggregate response (`/v2/ledger/supply`'s `total-money`), so
/// that comparison could not actually distinguish the two hypotheses. Once
/// the rewards pool carries a real balance (needed to unblock go's
/// dev-mode block production at all -- see
/// `docker/localnet-rust/data/genesis.json`), the distinction becomes
/// observable and the original claim doesn't hold.
fn effective_genesis_status(
    addr: &Address,
    state: &GenesisAccountState,
    fee_sink: &Address,
    force_fee_sink_not_participating: bool,
) -> Result<AccountStatus, AlgoError> {
    if addr == fee_sink && force_fee_sink_not_participating {
        return Ok(AccountStatus::NotParticipating);
    }
    match state.onl {
        0..=2 => Ok(AccountStatus::from(state.onl)),
        // go's `AccountTotals.statusField` panics on it
        other => Err(AlgoError::Ledger {
            message: format!("AccountTotals: unknown status {other}"),
        }),
    }
}

/// The addresses of a genesis file, parsed.
struct GenesisAddresses {
    /// One address for each entry of `alloc`, in order. No address repeats.
    alloc: Vec<Address>,
    fee_sink: Address,
    rewards_pool: Address,
}

/// Parse the addresses of a genesis file as go's `Genesis.Balances`
/// (`data/bookkeeping/genesis.go`) does: the allocations come first and each
/// address may appear in them once, then the fee sink, then the rewards pool.
fn genesis_addresses(genesis: &GenesisJson) -> Result<GenesisAddresses, AlgoError> {
    let parse = |what: &str, addr: &str| {
        go_codec_json::go_unmarshal_checksum_address(&raw_text::decode(addr))
            .map(Address)
            .map_err(|e| AlgoError::Ledger {
                message: format!(
                    "cannot parse {what} addr {addr}: {}",
                    String::from_utf8_lossy(&e)
                ),
            })
    };
    let mut seen = std::collections::HashSet::new();
    let mut alloc = Vec::with_capacity(genesis.alloc.len());
    for entry in &genesis.alloc {
        let addr = parse("genesis", &entry.addr)?;
        if !seen.insert(addr) {
            return Err(AlgoError::Ledger {
                message: format!("repeated allocation to {}", entry.addr),
            });
        }
        alloc.push(addr);
    }
    Ok(GenesisAddresses {
        alloc,
        fee_sink: parse("fee sink", &genesis.fees)?,
        rewards_pool: parse("rewards pool", &genesis.rwd)?,
    })
}

/// The accounts a ledger starts with, and what they hold by status.
struct GenesisAccounts {
    accounts: Vec<(Address, AccountData)>,
    fee_sink: Address,
    rewards_pool: Address,
    online: AlgoCount,
    offline: AlgoCount,
    not_participating: AlgoCount,
}

/// The accounts of a new ledger, as go's `LoadLedger` (`data/ledger.go`) and
/// `accountsInit` (`ledger/store/trackerdb/sqlitedriver/schema.go`) make them.
/// From v15 on the fee sink is an account that does not participate, also when
/// the file allocates nothing to it. What go's database cannot hold, a number
/// above `i64::MAX` in the totals or in the last round of an online account's
/// keys, is refused.
fn genesis_accounts(genesis: &GenesisJson) -> Result<GenesisAccounts, AlgoError> {
    let addresses = genesis_addresses(genesis)?;

    // Go: `config.Consensus[genesisProto].ForceNonParticipatingFeeSink`
    // (`data/ledger.go`'s `LoadLedger`) -- an unrecognized/unmodeled genesis
    // protocol conservatively defaults to `false` (the pre-v15 behavior),
    // matching go's zero-value `ConsensusParams` for a version it doesn't
    // know either.
    let force_fee_sink_not_participating = algo_types::consensus_params_for_version(&genesis.proto)
        .map(|p| p.force_non_participating_fee_sink)
        .unwrap_or(false);

    let mut out = GenesisAccounts {
        accounts: Vec::with_capacity(genesis.alloc.len() + 1),
        fee_sink: addresses.fee_sink,
        rewards_pool: addresses.rewards_pool,
        online: AlgoCount::default(),
        offline: AlgoCount::default(),
        not_participating: AlgoCount::default(),
    };
    for (alloc, addr) in genesis.alloc.iter().zip(&addresses.alloc) {
        let state = &alloc.state;
        let status =
            effective_genesis_status(addr, state, &out.fee_sink, force_fee_sink_not_participating)?;
        if status == AccountStatus::Online {
            check_storable("voteLst", state.vote_lst)?;
        }
        out.accounts.push((
            *addr,
            AccountData {
                micro_algos: state.algo,
                status,
                vote_id: nonzero(state.vote),
                selection_id: nonzero(state.sel),
                state_proof_id: nonzero(state.stprf),
                vote_first_valid: state.vote_fst,
                vote_last_valid: state.vote_lst,
                vote_key_dilution: state.vote_kd,
                ..Default::default()
            },
        ));
    }
    if force_fee_sink_not_participating && !addresses.alloc.contains(&out.fee_sink) {
        out.accounts.push((
            out.fee_sink,
            AccountData {
                status: AccountStatus::NotParticipating,
                ..Default::default()
            },
        ));
    }

    // Reward units per account are floor(microAlgos / RewardUnit), summed by
    // status — go's `AccountTotals` (`AlgoCount.RewardUnits`). The per-account
    // floor means the sum differs from total_money / RewardUnit, so it must be
    // accumulated per account, not derived from the status totals. These feed
    // the per-round rewards-level advance (`next_rewards_state`).
    //
    // RewardUnit is a fixed 1e6 microAlgos across every consensus version (go
    // documents it must never change), so use the crate constant rather than a
    // protocol lookup — consistent with `compute_pending_rewards`, and it avoids
    // erroring on the placeholder protocols used in some genesis fixtures.
    for (_, account) in &out.accounts {
        let count = match account.status {
            AccountStatus::Online => &mut out.online,
            AccountStatus::Offline => &mut out.offline,
            AccountStatus::NotParticipating => &mut out.not_participating,
        };
        // the reward units, a millionth, cannot overflow where this does not
        count.money = count
            .money
            .checked_add(account.micro_algos)
            .ok_or_else(|| AlgoError::Ledger {
                message: "overflow computing totals".to_string(),
            })?;
        count.reward_units += account.micro_algos / crate::rewards::REWARD_UNITS;
    }
    for count in [&out.online, &out.offline, &out.not_participating] {
        check_storable("total", count.money)?;
    }
    Ok(out)
}

/// go's `database/sql` refuses a `uint64` with the high bit set.
fn check_storable(what: &str, value: u64) -> Result<(), AlgoError> {
    if value > i64::MAX as u64 {
        return Err(AlgoError::Ledger {
            message: format!(
                "genesis {what} {value}: uint64 values with high bit set are not supported"
            ),
        });
    }
    Ok(())
}

/// A key, unless it is go's zero value.
fn nonzero<const N: usize>(key: [u8; N]) -> Option<[u8; N]> {
    (key != [0; N]).then_some(key)
}

/// Populate any `LedgerStore` backend from parsed genesis data.
///
/// Sets fee_sink, rewards_pool, genesis_id, protocol, genesis_hash,
/// and all account allocations. Can be used with both in-memory
/// `LedgerState` and SQLite backends.
///
/// The genesis hash is computed via [`genesis_hash`] —
/// `SHA512/256("GE" || canonical_encode_genesis(genesis))` — and
/// matches Go's `Genesis.Hash()` byte-for-byte for every shipped
/// network (mainnet / testnet / devnet / betanet — see the
/// `genesis_hash_matches_go_for_*` tests below).
pub fn populate_store<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    genesis: &GenesisJson,
) -> Result<(), AlgoError> {
    let start = genesis_accounts(genesis)?;

    store.set_fee_sink(start.fee_sink);
    store.set_rewards_pool(start.rewards_pool);
    store.set_genesis_id(format!("{}-{}", genesis.network, genesis.id));
    store.set_genesis_hash(genesis_hash(genesis));
    store.set_protocol(genesis.proto.clone());
    for (addr, account) in start.accounts {
        store.set_account(&addr, account);
    }

    Ok(())
}

/// The text of a genesis.json in the form of [`raw_text`], which keeps every
/// byte of it: go reads the file as bytes and serves them at `/genesis`.
pub fn read_genesis_text(path: &Path) -> std::io::Result<String> {
    Ok(raw_text::encode(&std::fs::read(path)?).into_owned())
}

/// Read a genesis.json (`text` as of [`read_genesis_text`]) as go does:
/// `protocol.DecodeJSON` into a `bookkeeping.Genesis`. A field that go does not
/// know is refused, one that is missing is its zero value.
pub fn parse_genesis_json(text: &str) -> Result<GenesisJson, go_codec_json::Error> {
    let g = go_codec_json::decode_file(&raw_text::decode(text), &GENESIS)?;
    let alloc = g["alloc"].as_array().map_or(&[][..], Vec::as_slice);
    Ok(GenesisJson {
        network: text_of(&g["network"]),
        id: text_of(&g["id"]),
        proto: text_of(&g["proto"]),
        alloc: alloc
            .iter()
            .map(|a| {
                let state = &a["state"];
                GenesisAllocation {
                    addr: text_of(&a["addr"]),
                    comment: text_of(&a["comment"]),
                    state: GenesisAccountState {
                        onl: state["onl"].as_u64().unwrap_or_default() as u8,
                        algo: state["algo"].as_u64().unwrap_or_default(),
                        vote: key_of(&state["vote"]),
                        stprf: key_of(&state["stprf"]),
                        sel: key_of(&state["sel"]),
                        vote_fst: state["voteFst"].as_u64().unwrap_or_default(),
                        vote_lst: state["voteLst"].as_u64().unwrap_or_default(),
                        vote_kd: state["voteKD"].as_u64().unwrap_or_default(),
                    },
                }
            })
            .collect(),
        fees: text_of(&g["fees"]),
        rwd: text_of(&g["rwd"]),
        timestamp: g["timestamp"].as_i64().unwrap_or_default(),
        comment: text_of(&g["comment"]),
        devmode: g["devmode"].as_bool().unwrap_or_default(),
    })
}

/// A decoded `string`.
fn text_of(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// A decoded `[N]byte`, which is shown as the base64 of its `N` bytes.
fn key_of<const N: usize>(v: &Value) -> [u8; N] {
    BASE64
        .decode(v.as_str().unwrap_or_default().as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or([0; N])
}

// ===========================================================================
// G7: Canonical msgpack encoding + genesis hash
// ===========================================================================
//
// Mirrors Go's `Genesis.ToBeHashed`:
//   ../go-algorand/data/bookkeeping/genesis.go:167-169
//     return protocol.Genesis ("GE"), protocol.Encode(&genesis)
//   crypto.HashObj  → sha512.Sum512_256(HashID || msgpack(obj))
//
// Genesis is encoded by Go's `go-codec` library with
// `omitempty,omitemptyarray` on the struct, except for
// `GenesisAllocation` which is encoded WITHOUT omitempty
// ("we forgot to specify omitempty" comment in genesis.go:156).
// The reference implementation uses canonical msgpack (sorted keys).

/// HashID domain separator for genesis.
/// Go: `protocol/hash.go:46` → `Genesis HashID = "GE"`.
const HASH_DOMAIN_GENESIS: &[u8] = b"GE";

/// Canonically encode a `GenesisJson` into msgpack matching Go's
/// `protocol.Encode(&Genesis)` output. Keys are sorted
/// lexicographically; omitempty/omitemptyarray rules track Go's
/// codec tags exactly. The result is what gets hashed for
/// [`genesis_hash`].
pub fn canonical_encode_genesis(genesis: &GenesisJson) -> Vec<u8> {
    let mut fields: Vec<(&'static str, Vec<u8>)> = Vec::new();

    // "alloc" — never omitted in practice (Go's `omitemptyarray` skips
    // empty but every real genesis ships allocations).
    if !genesis.alloc.is_empty() {
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, genesis.alloc.len() as u32).unwrap();
        for a in &genesis.alloc {
            buf.extend_from_slice(&encode_allocation(a));
        }
        fields.push(("alloc", buf));
    }

    // "comment" — omitempty string.
    if !genesis.comment.is_empty() {
        fields.push(("comment", encode_str(&genesis.comment)));
    }

    // "devmode" — omitempty bool (skip when false).
    if genesis.devmode {
        let mut buf = Vec::new();
        rmp::encode::write_bool(&mut buf, true).unwrap();
        fields.push(("devmode", buf));
    }

    // "fees", "id", "network", "proto", "rwd" — omitempty strings.
    if !genesis.fees.is_empty() {
        fields.push(("fees", encode_str(&genesis.fees)));
    }
    if !genesis.id.is_empty() {
        fields.push(("id", encode_str(&genesis.id)));
    }
    if !genesis.network.is_empty() {
        fields.push(("network", encode_str(&genesis.network)));
    }
    if !genesis.proto.is_empty() {
        fields.push(("proto", encode_str(&genesis.proto)));
    }
    if !genesis.rwd.is_empty() {
        fields.push(("rwd", encode_str(&genesis.rwd)));
    }

    // "timestamp" — omitempty i64 (skip when 0).
    if genesis.timestamp != 0 {
        let mut buf = Vec::new();
        encode_i64(&mut buf, genesis.timestamp);
        fields.push(("timestamp", buf));
    }

    // Sort by key — go-codec emits canonical maps with byte-sorted keys.
    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut out = Vec::new();
    rmp::encode::write_map_len(&mut out, fields.len() as u32).unwrap();
    for (k, v) in fields {
        rmp::encode::write_str(&mut out, k).unwrap();
        out.extend_from_slice(&v);
    }
    out
}

/// SHA512/256("GE" || canonical_encode_genesis(genesis)). Matches
/// Go's `Genesis.Hash()` byte-for-byte for every shipped network
/// (mainnet / testnet / devnet / betanet — verified by the tests
/// below).
pub fn genesis_hash(genesis: &GenesisJson) -> [u8; 32] {
    let mut hasher = Sha512_256::new();
    hasher.update(HASH_DOMAIN_GENESIS);
    hasher.update(canonical_encode_genesis(genesis));
    hasher.finalize().into()
}

/// Build the round-0 **genesis block** from parsed genesis data, porting
/// go-algorand's `bookkeeping.MakeGenesisBlock`
/// (`data/bookkeeping/genesis.go:218`). The genesis block has no transactions;
/// it exists so the ledger has a tip header to chain block 1 from (the
/// transaction pool's evaluator reads `block_hdr(latest)`), and so
/// `/v2/blocks/0` serves.
///
/// Faithful for the consequential header fields (round, protocol, seed =
/// genesis hash, rewards state, genesis hash/id, timestamp). Two go gating
/// consensus params are version-gated via [`algo_types::ConsensusParams`]
/// (`data/bookkeeping/genesis.go`'s `MakeGenesisBlock`), so a genesis built
/// under an older protocol reproduces go's canonical pre-fix behavior:
/// - `InitialRewardsRateCalculation` (v26+) → the rewards rate subtracts
///   `MinBalance` from the rewards-pool balance before dividing; before v26,
///   the whole pool balance is divided directly.
/// - `AppForbidLowResources` (v38+) → `TxnCounter` starts at 1000, so the
///   first created asset/app gets id 1001 like a real network; before v38,
///   it starts at 0 (first id 1).
///
/// `txn_commitment` is set to go's real empty-*non-nil*-payset commitment
/// (see [`GENESIS_EMPTY_PAYSET_COMMITMENT`]), matching
/// `bookkeeping.Payset{}.CommitGenesis()` in `../go-algorand`.
pub fn make_genesis_block(genesis: &GenesisJson) -> Result<algo_types::Block, AlgoError> {
    let GenesisAddresses {
        fee_sink,
        rewards_pool,
        ..
    } = genesis_addresses(genesis)?;
    let params =
        algo_types::consensus::consensus_params_for_version(&genesis.proto).ok_or_else(|| {
            AlgoError::Ledger {
                message: format!("unsupported protocol {}", genesis.proto),
            }
        })?;
    let gh = genesis_hash(genesis);
    let genesis_id = format!("{}-{}", genesis.network, genesis.id);

    // Rewards rate: go's MakeGenesisBlock divides the rewards-pool balance by
    // the refresh interval, subtracting MinBalance first under
    // InitialRewardsRateCalculation (v26+).
    let refresh = params.rewards_rate_refresh_interval;
    let rewards_pool_balance = genesis
        .alloc
        .iter()
        .find(|a| a.addr == genesis.rwd)
        .map(|a| a.state.algo)
        .unwrap_or(0);
    let initial_rewards = if params.initial_rewards_rate_calculation {
        rewards_pool_balance.saturating_sub(params.min_balance)
    } else {
        rewards_pool_balance
    };
    let rewards_rate = initial_rewards.checked_div(refresh).unwrap_or_default();

    Ok(algo_types::Block {
        round: algo_types::Round(0),
        branch: [0u8; 32],
        seed: gh, // committee.Seed(genesisHash)
        timestamp: genesis.timestamp,
        genesis_id,
        genesis_hash: if params.support_genesis_hash {
            gh
        } else {
            [0u8; 32]
        },
        fee_sink,
        rewards_pool,
        rewards_level: 0,
        rewards_rate,
        rewards_residue: 0,
        rewards_recalculation_round: algo_types::Round(refresh),
        current_protocol: genesis.proto.clone(),
        // AppForbidLowResources (v38+): bump TxnCounter so the first
        // created asset/app gets id 1001, not id 1 (see doc comment).
        txn_counter: if params.app_forbid_low_resources {
            1000
        } else {
            0
        },
        txn_commitment: GENESIS_EMPTY_PAYSET_COMMITMENT,
        ..Default::default()
    })
}

/// go's real commitment to an empty *non-nil* payset at genesis:
/// `SHA512_256("PF" ++ msgpack([]))` == `bookkeeping.Payset{}.CommitGenesis()`
/// (`../go-algorand/data/transactions/payset.go` @ v4.6.0-stable). The
/// genesis block is the only block that commits to an empty-but-non-nil
/// payset — every other empty block commits to the nil-payset digest
/// instead (go's `commit(genesis bool)` treats the two paysets
/// differently only at genesis). Verified against go's own test fixture
/// `emptyFlatPaysetHash` in `payset_test.go`.
const GENESIS_EMPTY_PAYSET_COMMITMENT: [u8; 32] = [
    0x27, 0x78, 0x62, 0xb1, 0xb2, 0xd2, 0xd1, 0x27, 0x9b, 0xb5, 0xa1, 0x9d, 0x0d, 0x87, 0x51, 0x8f,
    0xe7, 0x15, 0x00, 0xf1, 0x26, 0xb8, 0xba, 0x33, 0x67, 0x75, 0xbd, 0x34, 0x9a, 0x1e, 0x7b, 0x73,
];

/// Encode a single `GenesisAllocation` as a msgpack map.
///
/// IMPORTANT: addr, comment, and state are ALWAYS emitted — Go's
/// `genesis.go:155-164` notes "we forgot to specify omitempty"
/// for this type. So even an empty `comment` lands as a 0-length
/// string in the msgpack output (which matters because mainnet has
/// allocations with `"comment": ""`).
fn encode_allocation(a: &GenesisAllocation) -> Vec<u8> {
    let mut out = Vec::new();
    rmp::encode::write_map_len(&mut out, 3).unwrap();

    rmp::encode::write_str(&mut out, "addr").unwrap();
    out.extend_from_slice(&encode_str(&a.addr));

    rmp::encode::write_str(&mut out, "comment").unwrap();
    out.extend_from_slice(&encode_str(&a.comment));

    rmp::encode::write_str(&mut out, "state").unwrap();
    out.extend_from_slice(&encode_account_state(&a.state));

    out
}

/// Encode a `GenesisAccountState` as a canonical msgpack map.
/// `GenesisAccountData` in Go has the standard
/// `omitempty,omitemptyarray` semantics — every field skips when
/// zero-valued.
///
/// Go field order (canonical, sorted): algo, onl, sel, stprf, vote,
/// voteFst, voteKD, voteLst.
fn encode_account_state(s: &GenesisAccountState) -> Vec<u8> {
    let mut fields: Vec<(&'static str, Vec<u8>)> = Vec::new();

    for (name, n) in [
        ("algo", s.algo),
        ("onl", u64::from(s.onl)),
        ("voteFst", s.vote_fst),
        ("voteKD", s.vote_kd),
        ("voteLst", s.vote_lst),
    ] {
        if n != 0 {
            let mut buf = Vec::new();
            rmp::encode::write_uint(&mut buf, n).unwrap();
            fields.push((name, buf));
        }
    }
    for (name, key) in [
        ("sel", &s.sel[..]),
        ("stprf", &s.stprf[..]),
        ("vote", &s.vote[..]),
    ] {
        if key.iter().any(|&b| b != 0) {
            fields.push((name, encode_bin(key)));
        }
    }

    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut out = Vec::new();
    rmp::encode::write_map_len(&mut out, fields.len() as u32).unwrap();
    for (k, v) in fields {
        rmp::encode::write_str(&mut out, k).unwrap();
        out.extend_from_slice(&v);
    }
    out
}

/// A go string, any bytes, `s` in the form of [`raw_text`].
fn encode_str(s: &str) -> Vec<u8> {
    let bytes = raw_text::decode(s);
    let mut buf = Vec::new();
    rmp::encode::write_str_len(&mut buf, bytes.len() as u32).unwrap();
    buf.extend_from_slice(&bytes);
    buf
}

fn encode_bin(b: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp::encode::write_bin(&mut buf, b).unwrap();
    buf
}

/// Encode a signed i64 using msgpack's positive-fixint / uint / int
/// rules, matching go-codec's "shortest signed" output. Positive
/// values go through the unsigned path because that's how Go's
/// reflective encoder writes non-negative ints with omitempty (a
/// positive Timestamp lands as a uint, not an int).
fn encode_i64(buf: &mut Vec<u8>, v: i64) {
    if v >= 0 {
        rmp::encode::write_uint(buf, v as u64).unwrap();
    } else {
        rmp::encode::write_sint(buf, v).unwrap();
    }
}

/// Seed the SQLite ledger's `accounttotals` table from a parsed genesis.
///
/// PLAN-32 / TASK-95 — a brand-new ledger has no `accounttotals` row at
/// all until something writes one, so `Certificate::authenticate`'s
/// `circulation()` lookup would return 0 and verification would fail at
/// genesis. This sums allocation `algo` amounts by online/offline/
/// not-participating status and writes the round-0 baseline row.
///
/// As of issue #523, `apply_block` incrementally maintains this row on
/// every subsequent block (`SqliteLedger::set_account`/`remove_account`
/// accumulate a per-block delta, flushed in `commit_block` — mirrors
/// go-algorand's `roundCowState.CalculateTotals`, `ledger/eval/cow.go`),
/// so this seed only needs to be correct at round 0; it is no longer the
/// sole source of truth for a long-running node. `catchpoint::importer`
/// remains the authoritative writer for a catchpoint-imported ledger
/// (which skips genesis entirely).
pub fn seed_account_totals_from_genesis(
    ledger: &mut crate::sqlite::SqliteLedger,
    genesis: &GenesisJson,
) -> Result<(), AlgoError> {
    let start = genesis_accounts(genesis)?;
    ledger.put_account_totals_seed(
        start.online.money,
        start.online.reward_units,
        start.offline.money,
        start.offline.reward_units,
        start.not_participating.money,
        start.not_participating.reward_units,
    )?;
    // Issue #523: `populate_store` above ran through `LedgerStore::set_account`
    // for every allocation, which (as of #523's fix) accumulates a
    // per-block `accounttotals` delta reflecting those same writes. The
    // seed row just written already sums genesis allocations directly and
    // is authoritative — flushing the accumulated delta on top at the next
    // `commit_block` would double-count the whole genesis supply. Discard
    // it now that the seed has superseded it.
    ledger.discard_pending_account_totals_delta();
    Ok(())
}

impl LedgerState {
    /// Load ledger state from a genesis.json file on disk.
    pub fn from_genesis(path: &Path) -> Result<LedgerState, AlgoError> {
        let json_str = read_genesis_text(path).map_err(|e| AlgoError::Ledger {
            message: format!("failed to read genesis file {}: {e}", path.display()),
        })?;
        Self::from_genesis_json(&json_str)
    }

    /// Parse a genesis JSON string and build the initial ledger state.
    ///
    /// Populates accounts from allocations, sets fee_sink, rewards_pool,
    /// genesis_id, and protocol version.
    pub fn from_genesis_json(json_str: &str) -> Result<LedgerState, AlgoError> {
        let genesis = parse_genesis_json(json_str).map_err(|e| AlgoError::Ledger {
            message: format!("failed to parse genesis JSON: {e}"),
        })?;
        let mut state = LedgerState::new();
        populate_store(&mut state, &genesis)?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE32_NOPAD;
    use std::path::PathBuf;

    /// Locate a go-algorand genesis fixture relative to this workspace.
    /// Returns `None` when the sibling `../go-algorand` checkout isn't
    /// present (CI may run without it; the test then skips rather
    /// than fails). CLAUDE.md documents the layout: go-algorand is
    /// pinned at `../go-algorand`.
    fn go_algorand_genesis_path(network: &str) -> Option<PathBuf> {
        let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
        let p = PathBuf::from(manifest)
            .join("../../../../go-algorand/installer/genesis")
            .join(network)
            .join("genesis.json");
        p.exists().then_some(p)
    }

    fn b32_digest(d: &[u8; 32]) -> String {
        BASE32_NOPAD.encode(d)
    }

    const SAMPLE_GENESIS: &str = r#"{
        "network": "testnet",
        "id": "v1.0",
        "proto": "https://github.com/algorandfoundation/specs/tree/44fa607d6051730f5264526bf3c108d51f0eadb6",
        "alloc": [
            {
                "addr": "7777777777777777777777777777777777777777777777777774MSJUVU",
                "comment": "FeeSink",
                "state": { "algo": 100000 }
            },
            {
                "addr": "AUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUC7CN5SGQ",
                "comment": "RewardsPool",
                "state": { "algo": 5000000000 }
            }
        ],
        "fees": "7777777777777777777777777777777777777777777777777774MSJUVU",
        "rwd": "AUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUC7CN5SGQ"
    }"#;

    #[test]
    fn test_parse_genesis_json() {
        let state = LedgerState::from_genesis_json(SAMPLE_GENESIS).unwrap();
        assert_eq!(state.genesis_id, "testnet-v1.0"); // "testnet" + "-" + "v1.0"
        assert!(!state.fee_sink.is_zero());
        assert!(!state.rewards_pool.is_zero());
        assert_eq!(state.accounts.len(), 2);
        // G7: populate_store now computes the genesis hash; it must
        // be non-zero and stable across two invocations with the
        // same input.
        assert_ne!(state.genesis_hash, [0u8; 32]);
        let second = LedgerState::from_genesis_json(SAMPLE_GENESIS).unwrap();
        assert_eq!(state.genesis_hash, second.genesis_hash);
    }

    #[test]
    fn test_parse_genesis_with_online_account() {
        let json = r#"{
            "network": "devnet",
            "id": "v1.0",
            "proto": "test-proto",
            "alloc": [
                {
                    "addr": "7777777777777777777777777777777777777777777777777774MSJUVU",
                    "comment": "Online validator",
                    "state": {
                        "algo": 1000000,
                        "onl": 1,
                        "voteFst": 1,
                        "voteLst": 3000000,
                        "voteKD": 10000
                    }
                }
            ],
            "fees": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
            "rwd": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU"
        }"#;

        let state = LedgerState::from_genesis_json(json).unwrap();
        let addr = Address::from_algorand_string(
            "7777777777777777777777777777777777777777777777777774MSJUVU",
        )
        .unwrap();
        let account = state.get_account(&addr).unwrap();
        // The allocation address is distinct from the fee sink / rewards
        // pool placeholder above, so `effective_genesis_status` doesn't force
        // it to NotParticipating — the declared `"onl": 1` applies as-is.
        assert_eq!(account.status, AccountStatus::Online);
        assert_eq!(account.micro_algos, 1_000_000);
        assert_eq!(account.vote_first_valid, 1);
        assert_eq!(account.vote_last_valid, 3_000_000);
        assert_eq!(account.vote_key_dilution, 10_000);
    }

    /// Live-verified against go-algorand v4.6.0-stable (issue #129): the fee
    /// sink is always reported `NotParticipating`, even when the genesis
    /// file's own `"onl"` field for it says `0` (Offline) -- but the
    /// **rewards pool** honors its declared status like any other account.
    /// Directly asserted on `populate_store`'s output (the account status
    /// `/v2/accounts/{address}` reports) here; the corresponding
    /// `/v2/ledger/supply` effect is covered by
    /// `seed_account_totals_from_genesis_sums_by_status` and the
    /// dedicated `seed_account_totals_excludes_fee_sink_only` test below.
    ///
    /// See [`effective_genesis_status`]'s doc comment for why an earlier
    /// version of this test (and the code it covers) also forced the
    /// rewards pool to `NotParticipating`: that claim came from a
    /// zero-balance rewards pool, which made "Offline" and
    /// "NotParticipating" observationally identical. This test now uses a
    /// nonzero rewards-pool balance specifically so the two are
    /// distinguishable, matching the live-verified go-algorand v4.6.0-stable
    /// behavior (issue #449).
    #[test]
    fn fee_sink_forced_not_participating_rewards_pool_honors_declared_status() {
        // `force_non_participating_fee_sink` (issue #1279) only forces the
        // fee sink from v15 onward, so this test -- which pins the
        // v4.6.0-stable live-verified behavior -- must use a real,
        // known-to-algod-rust v15+ protocol string rather than an opaque
        // placeholder.
        let json = format!(
            r#"{{
            "network": "devnet",
            "id": "v1.0",
            "proto": "{}",
            "alloc": [
                {{
                    "addr": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
                    "comment": "FeeSink",
                    "state": {{ "algo": 100000, "onl": 0 }}
                }},
                {{
                    "addr": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM",
                    "comment": "RewardsPool",
                    "state": {{ "algo": 125000000000000, "onl": 0 }}
                }}
            ],
            "fees": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
            "rwd": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM"
        }}"#,
            algo_types::CONSENSUS_V42
        );
        let json = json.as_str();

        let state = LedgerState::from_genesis_json(json).unwrap();
        let fee_sink_addr = Address::from_algorand_string(
            "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
        )
        .unwrap();
        let rewards_pool_addr = Address::from_algorand_string(
            "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM",
        )
        .unwrap();
        assert_eq!(
            state.get_account(&fee_sink_addr).unwrap().status,
            AccountStatus::NotParticipating,
            "fee sink must be NotParticipating regardless of the genesis file's onl:0"
        );
        assert_eq!(
            state.get_account(&rewards_pool_addr).unwrap().status,
            AccountStatus::Offline,
            "rewards pool must honor the genesis file's declared onl:0 (Offline), not be force-overridden"
        );
    }

    /// Issue #1279: before v15 (`ForceNonParticipatingFeeSink` activates at
    /// v15, `config/consensus.go:1031`), go-algorand honors the genesis
    /// file's own declared status for the fee sink like any other account
    /// -- it is NOT force-overridden to `NotParticipating`. Uses the same
    /// scenario as `fee_sink_forced_not_participating_rewards_pool_honors_declared_status`
    /// above but with a real pre-v15 protocol string, to prove the two
    /// behaviors are correctly version-gated rather than one silently
    /// masking the other.
    #[test]
    fn fee_sink_honors_declared_status_before_v15() {
        let json = format!(
            r#"{{
            "network": "devnet",
            "id": "v1.0",
            "proto": "{}",
            "alloc": [
                {{
                    "addr": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
                    "comment": "FeeSink",
                    "state": {{ "algo": 100000, "onl": 0 }}
                }},
                {{
                    "addr": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM",
                    "comment": "RewardsPool",
                    "state": {{ "algo": 125000000000000, "onl": 0 }}
                }}
            ],
            "fees": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
            "rwd": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM"
        }}"#,
            algo_types::consensus::CONSENSUS_V14
        );
        let state = LedgerState::from_genesis_json(&json).unwrap();
        let fee_sink_addr = Address::from_algorand_string(
            "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
        )
        .unwrap();
        assert_eq!(
            state.get_account(&fee_sink_addr).unwrap().status,
            AccountStatus::Offline,
            "before v15, the fee sink must honor the genesis file's declared onl:0 (Offline), \
             not be force-overridden to NotParticipating"
        );
    }

    /// The `/v2/ledger/supply` companion to the test above: a fee sink
    /// funded in genesis must not count toward `total-money`
    /// (`participating_money` / go's `AccountTotals.Participating()`,
    /// `Online.Money + Offline.Money`) even though its own `"onl"` field
    /// says Offline — matching the `total-money` mismatch found live
    /// against go-algorand (issue #129). The rewards pool, by contrast,
    /// *does* count (issue #449 -- see `effective_genesis_status`'s doc
    /// comment).
    #[test]
    fn seed_account_totals_excludes_fee_sink_only() {
        // See the comment in `fee_sink_forced_not_participating_rewards_pool_honors_declared_status`
        // above: a real v15+ protocol string is required for
        // `force_non_participating_fee_sink` (issue #1279) to apply.
        let json = format!(
            r#"{{
            "network": "devnet",
            "id": "v1.0",
            "proto": "{}",
            "alloc": [
                {{
                    "addr": "AIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBMXPWWNQ",
                    "comment": "dev account",
                    "state": {{ "algo": 1000, "onl": 0 }}
                }},
                {{
                    "addr": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
                    "comment": "FeeSink",
                    "state": {{ "algo": 100000, "onl": 0 }}
                }},
                {{
                    "addr": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM",
                    "comment": "RewardsPool",
                    "state": {{ "algo": 500, "onl": 0 }}
                }}
            ],
            "fees": "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU",
            "rwd": "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM"
        }}"#,
            algo_types::CONSENSUS_V42
        );
        let genesis = parse_genesis_json(&json).unwrap();
        let mut ledger = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        // The 1000-microAlgo dev account and the 500-microAlgo rewards pool
        // (both Offline) are participating; the fee sink's 100000 is
        // excluded.
        assert_eq!(ledger.participating_money().unwrap(), 1500);
    }

    #[test]
    fn test_invalid_genesis_json() {
        let result = LedgerState::from_genesis_json("not valid json");
        assert!(result.is_err());
    }

    #[test]
    fn seed_account_totals_from_genesis_sums_by_status() {
        // PLAN-32 / TASK-95: regression test for the harness-style genesis
        // seeder — 2 online + 1 offline + 1 not-participating allocation
        // should land as three distinct totals in accounttotals.
        let json = r#"{
            "network": "phase6net",
            "id": "v1",
            "proto": "future",
            "alloc": [
                {"addr": "AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI",
                 "comment": "online-1",
                 "state": {"algo": 33, "onl": 1}},
                {"addr": "AIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBMXPWWNQ",
                 "comment": "online-2",
                 "state": {"algo": 33, "onl": 1}},
                {"addr": "AMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMB5DBBASI",
                 "comment": "offline",
                 "state": {"algo": 33, "onl": 0}},
                {"addr": "AQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCABXO5EU",
                 "comment": "notpart",
                 "state": {"algo": 1, "onl": 2}}
            ],
            "fees": "7777777777777777777777777777777777777777777777777774MSJUVU",
            "rwd":  "7777777777777777777777777777777777777777777777777774MSJUVU"
        }"#;
        let genesis = parse_genesis_json(json).unwrap();
        let mut ledger = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        // Total online = 33 + 33 = 66; online_stake reads that column.
        assert_eq!(ledger.online_stake().unwrap(), 66);
    }

    #[test]
    fn seed_account_totals_from_genesis_seeds_reward_units() {
        // TASK-276: per-status reward units = sum of per-account
        // floor(microAlgos / RewardUnit). total_reward_units() returns
        // online + offline (NotParticipating excluded), feeding the rewards
        // advance. The per-account floor is why 2.5 RU contributes 2, not the
        // status total / RewardUnit.
        let ru = algo_types::consensus::consensus_params_for_version("future")
            .unwrap()
            .reward_unit;
        assert!(ru > 0);
        let json = format!(
            r#"{{
            "network": "phase6net",
            "id": "v1",
            "proto": "future",
            "alloc": [
                {{"addr": "AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI",
                 "comment": "online-5ru", "state": {{"algo": {}, "onl": 1}}}},
                {{"addr": "AIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBMXPWWNQ",
                 "comment": "online-2ru", "state": {{"algo": {}, "onl": 1}}}},
                {{"addr": "AMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMB5DBBASI",
                 "comment": "offline-3ru", "state": {{"algo": {}, "onl": 0}}}},
                {{"addr": "AQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCABXO5EU",
                 "comment": "notpart-9ru", "state": {{"algo": {}, "onl": 2}}}}
            ],
            "fees": "7777777777777777777777777777777777777777777777777774MSJUVU",
            "rwd":  "7777777777777777777777777777777777777777777777777774MSJUVU"
        }}"#,
            5 * ru,
            2 * ru + ru / 2, // floors to 2 reward units
            3 * ru,
            9 * ru,
        );
        let genesis = parse_genesis_json(&json).unwrap();
        let mut ledger = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        // online (5 + 2) + offline (3) = 10; not-participating (9) excluded.
        assert_eq!(ledger.total_reward_units().unwrap(), 10);
    }

    /// go's `TestGenesis_Balances`: which addresses a genesis file may have.
    #[test]
    fn genesis_balances_are_refused_as_in_go() {
        let addr = |n: u8| {
            let mut a = [0u8; 32];
            a[0] = n;
            Address(a).to_algorand_string()
        };
        let good = addr(100);
        let one = (addr(1), 1000);
        let two = (addr(2), 2000);
        let bad = ("El Toro Loco".to_string(), 1234);
        type Case<'a> = (
            &'a str,
            Vec<&'a (String, u64)>,
            &'a str,
            &'a str,
            Option<&'a str>,
        );
        let cases: [Case; 6] = [
            ("basic test", vec![&one], &good, &good, None),
            ("two test", vec![&one, &two], &good, &good, None),
            (
                "bad fee sink",
                vec![&one, &two],
                "",
                &good,
                Some("cannot parse fee sink addr"),
            ),
            (
                "bad rewards pool",
                vec![&one, &two],
                &good,
                "",
                Some("cannot parse rewards pool addr"),
            ),
            (
                "bad genesis addr",
                vec![&bad],
                &good,
                &good,
                Some("cannot parse genesis addr"),
            ),
            (
                "repeat address",
                vec![&one, &one],
                &good,
                &good,
                Some("repeated allocation to"),
            ),
        ];
        for (name, alloc, fees, rwd, want_err) in cases {
            let genesis = parse_genesis_json(
                &serde_json::json!({
                    "network": "n", "id": "v",
                    "proto": algo_types::consensus::CONSENSUS_V41,
                    "alloc": alloc.iter().map(|(addr, algo)| serde_json::json!({
                        "addr": addr, "comment": "", "state": {"algo": algo},
                    })).collect::<Vec<_>>(),
                    "fees": fees, "rwd": rwd,
                })
                .to_string(),
            )
            .unwrap();
            let mut state = LedgerState::new();
            let mut sqlite = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
            let results = [
                populate_store(&mut state, &genesis),
                seed_account_totals_from_genesis(&mut sqlite, &genesis),
                make_genesis_block(&genesis).map(|_| ()),
            ];
            let Some(want_err) = want_err else {
                for r in results {
                    r.unwrap_or_else(|e| panic!("{name}: {e}"));
                }
                // and the fee sink, which nothing is allocated to
                assert_eq!(state.accounts.len(), alloc.len() + 1, "{name}");
                for (addr, algo) in alloc {
                    let addr = Address::from_algorand_string(addr).unwrap();
                    assert_eq!(state.accounts[&addr].micro_algos, *algo, "{name}");
                }
                let good = Address::from_algorand_string(&good).unwrap();
                assert_eq!((state.fee_sink, state.rewards_pool), (good, good), "{name}");
                continue;
            };
            for r in results {
                let e = r.expect_err(name).to_string();
                assert!(e.contains(want_err), "{name}: {e}");
            }
            // A refused file leaves nothing behind.
            assert!(state.accounts.is_empty(), "{name}");
            assert!(!sqlite.has_account_totals().unwrap(), "{name}");
        }
    }

    #[test]
    fn has_account_totals_distinguishes_zero_online_from_unseeded() {
        // A network with zero online stake (everyone offline) is still
        // "seeded" once the accounttotals row has been written. The
        // relay bootstrap must not re-seed every restart for such
        // networks. Regression from Codex round-2 MEDIUM finding.
        let genesis = parse_genesis_json(
            r#"{"network":"n","id":"v","proto":"p","alloc":[
                {"addr":"7777777777777777777777777777777777777777777777777774MSJUVU",
                 "state":{"algo":100,"onl":0}}
            ],"fees":"7777777777777777777777777777777777777777777777777774MSJUVU",
              "rwd":"7777777777777777777777777777777777777777777777777774MSJUVU"}"#,
        )
        .unwrap();
        let mut ledger = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        assert!(
            !ledger.has_account_totals().unwrap(),
            "fresh ledger has no row"
        );
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        assert!(
            ledger.has_account_totals().unwrap(),
            "post-seed: accounttotals row present even with online==0"
        );
        assert_eq!(ledger.online_stake().unwrap(), 0);
    }

    #[test]
    fn seed_account_totals_is_idempotent() {
        // Calling twice should not double-count — INSERT OR REPLACE.
        let genesis = parse_genesis_json(
            r#"{"network":"n","id":"v","proto":"p","alloc":[
                {"addr":"7777777777777777777777777777777777777777777777777774MSJUVU",
                 "state":{"algo":10,"onl":1}}
            ],"fees":"AIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBMXPWWNQ",
              "rwd":"AIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBMXPWWNQ"}"#,
        )
        .unwrap();
        let mut ledger = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        seed_account_totals_from_genesis(&mut ledger, &genesis).unwrap();
        assert_eq!(ledger.online_stake().unwrap(), 10);
    }

    // -----------------------------------------------------------------
    // G7: genesis hash parity with Go
    // -----------------------------------------------------------------

    /// Pin the four shipped networks' expected hashes from
    /// `../go-algorand/installer/genesis/<net>/genesis.json.hash`.
    /// If these strings ever change, either Go shipped a new genesis
    /// (compare against the pinned `v4.6.0-stable` tree) or Rust is
    /// silently breaking hash parity.
    #[test]
    fn genesis_hash_matches_go_for_mainnet() {
        check_network_hash(
            "mainnet",
            // ../go-algorand/installer/genesis/mainnet/genesis.json.hash
            "YBQ4JWH4DW655UWXMBF6IVUOH5WQIGMHVQ333ZFWEC22WOJERLPQ",
        );
    }

    #[test]
    fn genesis_hash_matches_go_for_testnet() {
        check_network_hash(
            "testnet",
            // ../go-algorand/installer/genesis/testnet/genesis.json.hash
            read_pinned_hash("testnet").as_str(),
        );
    }

    #[test]
    fn genesis_hash_matches_go_for_devnet() {
        check_network_hash("devnet", read_pinned_hash("devnet").as_str());
    }

    #[test]
    fn genesis_hash_matches_go_for_betanet() {
        check_network_hash("betanet", read_pinned_hash("betanet").as_str());
    }

    /// Read the base32 hash string from
    /// `../go-algorand/installer/genesis/<net>/genesis.json.hash`,
    /// returning an empty string if the file is unavailable (the
    /// caller's `check_network_hash` then skips with a warning).
    fn read_pinned_hash(network: &str) -> String {
        let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let p = PathBuf::from(manifest)
            .join("../../../../go-algorand/installer/genesis")
            .join(network)
            .join("genesis.json.hash");
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    fn check_network_hash(network: &str, expected_b32: &str) {
        let Some(path) = go_algorand_genesis_path(network) else {
            eprintln!(
                "skipping genesis hash test for {network}: \
                 ../go-algorand/installer/genesis/{network}/genesis.json not found"
            );
            return;
        };
        if expected_b32.is_empty() {
            eprintln!(
                "skipping genesis hash test for {network}: \
                 genesis.json.hash sibling file is missing"
            );
            return;
        }

        let json = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let genesis =
            parse_genesis_json(&json).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        let h = genesis_hash(&genesis);
        let got_b32 = b32_digest(&h);

        assert_eq!(
            got_b32, expected_b32,
            "{network}: Rust genesis_hash differs from Go's pinned hash.\n  \
             expected: {expected_b32}\n  \
             got:      {got_b32}"
        );
    }

    #[test]
    fn canonical_encode_genesis_emits_sorted_keys_and_omits_empty() {
        // Sanity-check the canonical-encoding contract independent of
        // any pinned hash: a genesis with timestamp=0, comment="",
        // devmode=false must omit those fields, and the remaining keys
        // must appear in lexicographic order in the msgpack output.
        let genesis = GenesisJson {
            network: "n".to_string(),
            id: "v".to_string(),
            proto: "p".to_string(),
            alloc: vec![],
            fees: "7777777777777777777777777777777777777777777777777774MSJUVU".to_string(),
            rwd: "7777777777777777777777777777777777777777777777777774MSJUVU".to_string(),
            timestamp: 0,
            comment: String::new(),
            devmode: false,
        };
        let bytes = canonical_encode_genesis(&genesis);

        // The keys present should be exactly: fees, id, network, proto, rwd.
        // (alloc is empty → omitted; timestamp=0 → omitted; comment empty
        // and devmode false → omitted.)
        let s = String::from_utf8_lossy(&bytes);
        for key in ["fees", "id", "network", "proto", "rwd"] {
            assert!(s.contains(key), "missing expected key `{key}`");
        }
        for key in ["alloc", "comment", "devmode", "timestamp"] {
            assert!(!s.contains(key), "key `{key}` should be omitted");
        }

        // Map header byte for a 5-entry map is fixmap(5) = 0x85.
        assert_eq!(bytes[0], 0x85);
    }

    #[test]
    fn canonical_encode_genesis_devmode_and_comment_round_trip() {
        // A genesis with devmode=true + comment="dev" + timestamp=42
        // must include all three in the canonical output. The
        // resulting hash is internally consistent — encoding the same
        // genesis twice yields the same bytes.
        let genesis = GenesisJson {
            network: "devnet".to_string(),
            id: "v1".to_string(),
            proto: "p".to_string(),
            alloc: vec![],
            fees: "7777777777777777777777777777777777777777777777777774MSJUVU".to_string(),
            rwd: "7777777777777777777777777777777777777777777777777774MSJUVU".to_string(),
            timestamp: 42,
            comment: "dev".to_string(),
            devmode: true,
        };
        let a = canonical_encode_genesis(&genesis);
        let b = canonical_encode_genesis(&genesis);
        assert_eq!(a, b, "canonical encoding must be deterministic");

        let s = String::from_utf8_lossy(&a);
        assert!(s.contains("comment"));
        assert!(s.contains("devmode"));
        assert!(s.contains("timestamp"));
    }
}

#[cfg(test)]
mod genesis_block_tests {
    use super::*;

    fn test_genesis() -> GenesisJson {
        let fees = Address([0xFE; 32]).to_algorand_string();
        let rwd = Address([0xFD; 32]).to_algorand_string();
        let json = format!(
            r#"{{"id":"v1","network":"localnet","proto":"future","fees":"{fees}","rwd":"{rwd}","timestamp":0,"alloc":[{{"addr":"{rwd}","comment":"RewardsPool","state":{{"algo":1000000000000,"onl":0}}}}]}}"#
        );
        parse_genesis_json(&json).unwrap()
    }

    #[test]
    fn make_genesis_block_rejects_unknown_protocol_gracefully() {
        // Regression test for issue #676: a well-formed but unrecognized
        // future consensus-version string (e.g. a not-yet-modeled upstream
        // named version, such as a hypothetical `fnetN` before it was added
        // to `consensus_params_for_version`) must produce a proper
        // `AlgoError`, never a panic, at genesis load.
        let fees = Address([0xFE; 32]).to_algorand_string();
        let rwd = Address([0xFD; 32]).to_algorand_string();
        let json = format!(
            r#"{{"id":"v1","network":"localnet","proto":"future-vNEXT-unrecognized","fees":"{fees}","rwd":"{rwd}","timestamp":0,"alloc":[{{"addr":"{rwd}","comment":"RewardsPool","state":{{"algo":1000000000000,"onl":0}}}}]}}"#
        );
        let g = parse_genesis_json(&json).unwrap();
        let result = make_genesis_block(&g);
        assert!(result.is_err(), "unknown protocol must error, not panic");
    }

    #[test]
    fn genesis_block_round_trips_through_codec() {
        let g = test_genesis();
        let blk = make_genesis_block(&g).unwrap();
        assert_eq!(blk.round, algo_types::Round(0));
        assert_eq!(blk.seed, genesis_hash(&g));
        assert_eq!(blk.current_protocol, "future");
        assert_eq!(blk.txn_counter, 1000);
        // Full block must round-trip through the codec the REST layer uses.
        let encoded = algo_codec::encode_block(&blk).expect("encode");
        let decoded = algo_codec::decode_block(&encoded).expect("decode full block");
        assert_eq!(decoded.round, blk.round);
        // Header must round-trip too (what get_block_header decodes).
        let hdr = algo_codec::canonical_encode_block_header_from_block(&blk);
        let dh = algo_types::BlockHeader::decode_from_reader(&mut hdr.as_slice())
            .expect("decode header");
        assert_eq!(dh.round, algo_types::Round(0));
    }

    /// Build a genesis JSON pinned to `proto` (a `CONSENSUS_V*` version
    /// string) instead of `"future"`, so version-gated genesis behavior
    /// (`InitialRewardsRateCalculation`, `AppForbidLowResources`) can be
    /// tested on both sides of their real activation boundary.
    fn test_genesis_for_proto(proto: &str) -> GenesisJson {
        let fees = Address([0xFE; 32]).to_algorand_string();
        let rwd = Address([0xFD; 32]).to_algorand_string();
        let json = format!(
            r#"{{"id":"v1","network":"localnet","proto":"{proto}","fees":"{fees}","rwd":"{rwd}","timestamp":0,"alloc":[{{"addr":"{rwd}","comment":"RewardsPool","state":{{"algo":1000000000000,"onl":0}}}}]}}"#
        );
        parse_genesis_json(&json).unwrap()
    }

    #[test]
    fn app_forbid_low_resources_txn_counter_activation_boundary() {
        // v37 (pre-fix): TxnCounter starts at 0, so the first created
        // asset/app would get id 1.
        let g37 = test_genesis_for_proto(algo_types::consensus::CONSENSUS_V37);
        let blk37 = make_genesis_block(&g37).unwrap();
        assert_eq!(
            blk37.txn_counter, 0,
            "pre-v38 genesis must not bump TxnCounter"
        );

        // v38 (post-fix): TxnCounter starts at 1000, so the first created
        // asset/app gets id 1001.
        let g38 = test_genesis_for_proto(algo_types::consensus::CONSENSUS_V38);
        let blk38 = make_genesis_block(&g38).unwrap();
        assert_eq!(
            blk38.txn_counter, 1000,
            "v38+ genesis must bump TxnCounter to 1000"
        );
    }

    #[test]
    fn initial_rewards_rate_calculation_activation_boundary() {
        let pool_balance = 1_000_000_000_000u64;

        // v25 (pre-fix): rate = poolBalance / refreshInterval (no MinBalance
        // subtraction).
        let g25 = test_genesis_for_proto(algo_types::consensus::CONSENSUS_V25);
        let params25 = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V25,
        )
        .unwrap();
        let blk25 = make_genesis_block(&g25).unwrap();
        let expected25 = pool_balance / params25.rewards_rate_refresh_interval;
        assert_eq!(
            blk25.rewards_rate, expected25,
            "pre-v26 genesis must not subtract MinBalance from the rewards rate"
        );

        // v26 (post-fix): rate = (poolBalance - MinBalance) / refreshInterval.
        let g26 = test_genesis_for_proto(algo_types::consensus::CONSENSUS_V26);
        let params26 = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V26,
        )
        .unwrap();
        let blk26 = make_genesis_block(&g26).unwrap();
        let expected26 =
            (pool_balance - params26.min_balance) / params26.rewards_rate_refresh_interval;
        assert_eq!(
            blk26.rewards_rate, expected26,
            "v26+ genesis must subtract MinBalance from the rewards rate"
        );
        assert_ne!(
            expected25, expected26,
            "sanity: the two formulas must actually differ for this test to be meaningful"
        );
    }
}
