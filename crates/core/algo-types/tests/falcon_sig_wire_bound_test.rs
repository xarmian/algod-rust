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

//! A Falcon signature on the wire is bounded to `Falcon1024MaxSignatureSize`
//! (1423) bytes exactly as go's generated decoder does (`crypto/msgp_gen.go`,
//! `msgp.ErrOverflow`), so `algo-falcon`'s convert/salt-version functions
//! never see a longer signature from a decoded block or state proof. This is
//! what makes the length checks in `algo-falcon` unreachable-for-consensus
//! (issue: Falcon trailing-bytes audit).

use algo_types::MerkleSignature;

/// `{"sig": bin(n), "vkey": {"k": 0x01}}` as msgpack (go v5.1.2 requires a
/// non-zero `vkey`, #2801).
fn merkle_sig_with_sig_len(n: usize) -> Vec<u8> {
    let mut v = vec![0x82, 0xa3, b's', b'i', b'g', 0xc5];
    v.extend_from_slice(&(n as u16).to_be_bytes());
    v.extend(std::iter::repeat_n(0xab, n));
    v.extend_from_slice(b"\xa4vkey\x81\xa1k\xc4\x01\x01");
    v
}

#[test]
fn merkle_signature_sig_bound_is_1423() {
    for n in [0usize, 1, 2, 713, 1422, 1423] {
        let s = MerkleSignature::decode_from_bytes(&merkle_sig_with_sig_len(n))
            .unwrap_or_else(|e| panic!("len {n} must decode: {e}"));
        assert_eq!(s.signature.len(), n);
    }
    for n in [1424usize, 1425, 2000, 3074, 65535] {
        assert!(
            MerkleSignature::decode_from_bytes(&merkle_sig_with_sig_len(n)).is_err(),
            "len {n} must be rejected at decode like go's ErrOverflow"
        );
    }
}
