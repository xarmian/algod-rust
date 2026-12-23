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

// Issues #2042 / #2051: no `from_utf8_unchecked` remains in production code
// (guarded by algo-codec's `no_from_utf8_unchecked_in_production_code`).
#![deny(unsafe_code)]

mod account;
mod address;
mod block;
pub mod canonical;
pub mod consensus;
mod digest;
pub mod genesis_restore;
pub mod go_base32;
pub mod go_base64;
mod go_eval_delta;
pub mod go_multiaddr;
mod go_print_table;
pub mod go_strconv;
pub mod go_url;
mod header;
pub(crate) mod msgp_schema;
pub mod networks;
pub mod pq;
pub mod raw_text;
pub(crate) mod rmp_decode;
mod round;
pub mod serde_bytes_array;
pub mod signed_txn_size;
pub mod sp_prover;
mod transaction;
pub mod txtail;

pub use account::{
    AccountData, AccountStatus, AppLocalState, AppParams, AssetHolding, AssetParamsRecord,
    TealValue,
};
pub use address::Address;
pub use block::{Block, BlockResponse};
pub use consensus::{
    consensus_params_for_version, ConsensusParams, CONSENSUS_CURRENT_VERSION, CONSENSUS_FUTURE,
    CONSENSUS_V41, CONSENSUS_V42, CONSENSUS_V43, KNOWN_PROTOCOL_VERSIONS,
};
pub use digest::Digest;
pub use header::BlockHeader;
pub use networks::{resolve_genesis_hash, Network, ResolveGenesisError, UnknownNetwork};
pub use pq::{
    canonical_address_salt, salted_address, AddressSalt, SKsigDelegatedProgram, SaltedKeySig,
    SIG_SCHEME_ED25519, SIG_SCHEME_FALCON1024, SIG_SCHEME_FALCON512, SIG_SCHEME_LOGIC_SIG,
    SIG_SCHEME_MLDSA44, SIG_SCHEME_MLDSA65, SIG_SCHEME_MLDSA87,
};
pub use rmp_decode::{check_block_msgpack_depth, check_msgpack_depth, msgpack_value_len};
/// go-msgp-compatible byte readers (`ReadBytesBytes` / `ReadExactBytes`) for
/// wire decoders in other crates (issue #2063); see `docs/BYTES_DECODE_PARITY.md`.
pub mod go_msgp {
    pub use crate::rmp_decode::{
        bounds, check_go_bytes_bound, decode_session, ls_max_signature_size,
        max_sig_scheme_public_key_size, max_sig_scheme_signature_size, no_matching_field_error,
        read_address_go_compat, read_bool, read_bounded_string, read_bytes_go_compat,
        read_fixed_array_into, read_fixed_bytes_go_compat, read_fixed_bytes_into_go_compat,
        read_go_array_header, read_key_bytes, read_map_len, read_slice_into, read_str_bytes,
        read_string, read_u32, read_u64, read_u8_val, skip_value, struct_keys, struct_keys_with,
        DecodeSession, StructKeys, ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE,
        ENCODED_MAX_ACCOUNTS, ENCODED_MAX_APPLICATION_ARGS, ENCODED_MAX_BOXES,
        ENCODED_MAX_FOREIGN_APPS, ENCODED_MAX_FOREIGN_ASSETS, EVAL_MAX_ARGS,
        FALCON1024_MAX_SIGNATURE_SIZE, FALCON1024_PUBLIC_KEY_SIZE, FALCON512_MAX_SIGNATURE_SIZE,
        FALCON512_PUBLIC_KEY_SIZE, MAX_GENESIS_ID_LEN, MAX_HASH_DIGEST_SIZE,
        MAX_LOGIC_SIG_ARG_SIZE, MAX_LOGIC_SIG_MAX_SIZE, MAX_MULTISIG, MAX_PROOF_PATH_LEN,
        MAX_REVEALS, MAX_VOTE_THRESHOLD, MLDSA44_PUBLIC_KEY_SIZE, MLDSA44_SIGNATURE_SIZE,
        MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SIGNATURE_SIZE, MLDSA87_PUBLIC_KEY_SIZE,
        MLDSA87_SIGNATURE_SIZE, SHA256_SIZE, SUMHASH_DIGEST_SIZE, TX_TYPE_MAX_LEN,
    };
}
pub use rmp_decode::{
    strict_unknown_fields, strict_unknown_fields_scan, without_msgp_checks,
    StrictUnknownFieldsGuard, UnknownFieldError,
};
pub use round::Round;
pub use transaction::{
    with_zero_header_fields_omitted, AssetParams, BoxRef, FalconVerifier, HashFactory,
    HeartbeatProof, HeartbeatTxnFields, HoldingRef, LocalsRef, LogicSig, MerkleProof,
    MerkleSignature, MerkleSignatureVerifier, MultisigSig, MultisigSubsig, Participant,
    ResourceRef, Reveal, SigSlotCommit, SignedTransaction, StateProofBody, StateProofMessage,
    StateSchema, Transaction, TxnType,
};
pub use txtail::{TxTailRound, TxTailRoundLease};
