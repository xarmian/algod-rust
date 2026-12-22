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

//! go's `merklesignature.KeysBuilder` (`crypto/merklesignature/keysBuilder.go`):
//! the ephemeral Falcon-1024 keys, generated on twice as many threads as there
//! are CPUs.

use std::thread;

use algo_falcon::{falcon_keygen, FALCON_SEED_SIZE};
use rand::Rng;

use crate::merklesig::{FalconSigner, MerkleSignatureError};

pub(crate) fn keys_builder(num_keys: u64) -> Result<Vec<FalconSigner>, MerkleSignatureError> {
    let mut keys = Vec::new();
    keys.resize_with(num_keys as usize, FalconSigner::default);
    let cpus = thread::available_parallelism().map_or(1, |n| n.get());
    thread::scope(|scope| {
        let workers: Vec<_> = keys
            .chunks_mut(keys_per_worker(num_keys, cpus))
            .map(|chunk| scope.spawn(move || chunk.iter_mut().try_for_each(generate)))
            .collect();
        workers
            .into_iter()
            .try_for_each(|w| w.join().expect("the key generation does not panic"))
    })?;
    Ok(keys)
}

fn generate(key: &mut FalconSigner) -> Result<(), MerkleSignatureError> {
    let mut seed = [0u8; FALCON_SEED_SIZE];
    rand::rng().fill_bytes(&mut seed);
    let (pk, sk) =
        falcon_keygen(&seed).map_err(|e| MerkleSignatureError::FalconError(e.to_string()))?;
    key.pk.copy_from_slice(&pk);
    key.sk.copy_from_slice(&sk);
    Ok(())
}

/// go's `calculateRanges`.
fn keys_per_worker(num_keys: u64, cpus: usize) -> usize {
    (num_keys as usize / (2 * cpus)).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// go `TestBuilderSanity`, `TestBuilderFitsToCPUs`, `TestBuilderOneKey` and
    /// `TestBuilderZeroKeys` (`crypto/merklesignature/keysBuilder_test.go`).
    #[test]
    fn builder_makes_every_key() {
        for n in [0, 1, 5] {
            let keys = keys_builder(n).unwrap();
            assert_eq!(keys.len() as u64, n);
            for key in &keys {
                let sig = algo_falcon::falcon_sign(&key.sk, &[0]).unwrap();
                assert!(algo_falcon::falcon_verify(&key.pk, &sig, &[0]).unwrap());
            }
        }
        for (n, cpus, want) in [(0, 4, 1), (7, 4, 1), (8, 4, 1), (16, 4, 2), (1000, 8, 62)] {
            assert_eq!(keys_per_worker(n, cpus), want);
        }
    }
}
