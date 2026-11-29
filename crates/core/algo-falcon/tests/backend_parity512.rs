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

//! Falcon-512 (det512) cross-backend bit-parity (issue #2633): the pure-Rust
//! port and the vendored C (falcon v0.2.0 `deterministic512.c`) are fed the
//! same seeds, messages, mutated signatures, mutated keys and random bytes,
//! and the entire observable result (accept/reject and the numeric
//! `FALCON_ERR_*` code, keys, signatures, CT form, salt version) must be
//! identical. The Falcon-1024 twin is `backend_parity.rs`.
//!
//! Sizes are small for a debug-profile CI run; scale with
//! `FALCON_PARITY512_SEEDS` (default 6) and `FALCON_PARITY512_MUTATIONS`
//! (default 3000). Deterministic (fixed xorshift seeds).

#![cfg(feature = "c-backend")]

use algo_falcon::{
    falcon512_convert_compressed_to_ct_with, falcon512_keygen_with, falcon512_salt_version_with,
    falcon512_sign_with, falcon512_verify_code_with, FalconBackend, FALCON_DET512_PUBKEY_SIZE,
    FALCON_DET512_SIG_COMPRESSED_MAXSIZE,
};
use sha2::{Digest, Sha256};

const R: FalconBackend = FalconBackend::Rust;
const C: FalconBackend = FalconBackend::C;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn seed_for(i: usize) -> Vec<u8> {
    Sha256::digest(format!("algod-rust falcon512 backend parity seed {i}").as_bytes()).to_vec()
}

fn msg_for(len: usize, salt: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31).wrapping_add(salt)) as u8)
        .collect()
}

/// Keys, signatures, CT forms and salt versions are identical for many seeds
/// and message lengths, and every signature verifies on both backends.
#[test]
fn falcon512_keygen_sign_ct_salt_verify_identical() {
    let n = env_usize("FALCON_PARITY512_SEEDS", 6);
    for i in 0..n {
        let seed = seed_for(i);
        let (pk_r, sk_r) = falcon512_keygen_with(R, &seed).unwrap();
        let (pk_c, sk_c) = falcon512_keygen_with(C, &seed).unwrap();
        assert_eq!(pk_r, pk_c, "seed {i}: public key");
        assert_eq!(sk_r, sk_c, "seed {i}: private key");
        for len in [0usize, 1, 32, 135, 136, 137, 1000, 4096] {
            let msg = msg_for(len, i);
            let sig_r = falcon512_sign_with(R, &sk_r, &msg).unwrap();
            let sig_c = falcon512_sign_with(C, &sk_c, &msg).unwrap();
            assert_eq!(sig_r, sig_c, "seed {i} len {len}: signature");
            assert_eq!(
                falcon512_convert_compressed_to_ct_with(R, &sig_r),
                falcon512_convert_compressed_to_ct_with(C, &sig_c),
                "seed {i} len {len}: CT form"
            );
            assert_eq!(
                falcon512_salt_version_with(R, &sig_r),
                falcon512_salt_version_with(C, &sig_c),
                "seed {i} len {len}: salt version"
            );
            for backend in [R, C] {
                assert_eq!(
                    falcon512_verify_code_with(backend, &pk_r, &sig_r, &msg),
                    Ok(0),
                    "seed {i} len {len}: {backend} must verify"
                );
            }
        }
    }
}

/// Seeds of any length derive the same keys.
#[test]
fn falcon512_keygen_identical_for_every_seed_length() {
    let mut rng = Rng(0x512C_E5ED_0000_0001);
    for len in [0usize, 1, 2, 16, 31, 32, 33, 48, 64, 135, 136, 137, 200] {
        let seed = rng.bytes(len);
        assert_eq!(
            falcon512_keygen_with(R, &seed),
            falcon512_keygen_with(C, &seed),
            "seed length {len}"
        );
    }
}

/// Mutated and garbage (public key, signature, message) triples get the same
/// verdict and the same error code, and mutated signatures convert and report
/// their salt version identically (including the error cases).
#[test]
fn falcon512_verify_convert_salt_identical_on_mutations() {
    let mut rng = Rng(0x512D_E7E5_0000_0002);
    let mut base = Vec::new();
    for i in 0..3 {
        let (pk, sk) = falcon512_keygen_with(R, &seed_for(100 + i)).unwrap();
        for len in [0usize, 5, 200] {
            let msg = msg_for(len, i);
            let sig = falcon512_sign_with(R, &sk, &msg).unwrap();
            base.push((pk.clone(), sig, msg));
        }
    }
    let n = env_usize("FALCON_PARITY512_MUTATIONS", 3000);
    for case in 0..n {
        let (pk, sig, msg) = &base[rng.below(base.len())];
        let (mut pk, mut sig, mut msg) = (pk.clone(), sig.clone(), msg.clone());
        let desc = match rng.below(10) {
            0 => {
                let i = rng.below(sig.len());
                sig[i] ^= 1 << rng.below(8);
                format!("sig bit flip at {i}")
            }
            1 => {
                let i = rng.below(sig.len());
                sig[i] = rng.byte();
                format!("sig byte set at {i}")
            }
            2 => {
                let k = rng.below(sig.len() + 1);
                sig.truncate(k);
                format!("sig truncated to {k}")
            }
            3 => {
                let extra = 1 + rng.below(40);
                sig.extend(rng.bytes(extra));
                format!("sig extended by {extra}")
            }
            4 => {
                sig[0] = rng.byte();
                format!("sig header {:#x}", sig[0])
            }
            5 => {
                sig[1] = rng.byte();
                "sig salt-version byte".to_string()
            }
            6 => {
                let k = 2 + rng.below(FALCON_DET512_SIG_COMPRESSED_MAXSIZE - 1);
                sig = rng.bytes(k);
                sig[0] = 0xB9;
                format!("random body, length {k}")
            }
            7 => {
                let i = rng.below(pk.len());
                pk[i] ^= 1 << rng.below(8);
                format!("pk bit flip at {i}")
            }
            8 => {
                pk = rng.bytes(FALCON_DET512_PUBKEY_SIZE);
                pk[0] = if rng.below(2) == 0 { 0x09 } else { rng.byte() };
                "random pk".to_string()
            }
            _ => {
                msg.push(rng.byte());
                "message extended".to_string()
            }
        };
        assert_eq!(
            falcon512_verify_code_with(R, &pk, &sig, &msg),
            falcon512_verify_code_with(C, &pk, &sig, &msg),
            "case {case} ({desc}): verify"
        );
        assert_eq!(
            falcon512_convert_compressed_to_ct_with(R, &sig),
            falcon512_convert_compressed_to_ct_with(C, &sig),
            "case {case} ({desc}): CT conversion"
        );
        assert_eq!(
            falcon512_salt_version_with(R, &sig),
            falcon512_salt_version_with(C, &sig),
            "case {case} ({desc}): salt version"
        );
    }
}
