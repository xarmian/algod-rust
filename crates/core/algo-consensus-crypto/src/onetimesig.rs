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

//! One-time signature (OTS) key generation, signing, and forward-secure deletion.
//!
//! Implements a two-level ed25519 ephemeral key tree matching go-algorand's
//! `crypto/onetimesig.go`. The three-level structure is:
//!
//! 1. **Master key** — long-lived ed25519 signing key
//! 2. **Batch subkeys** — ephemeral keys for a range of rounds, each signed by master
//! 3. **Offset subkeys** — ephemeral keys for individual rounds within a batch,
//!    each signed by the corresponding batch subkey
//!
//! # Forward Security
//!
//! After signing, [`OneTimeSignatureSecrets::delete_before`] erases ephemeral keys
//! for past rounds so that a key compromise cannot forge old signatures.
//!
//! # Domain Separation
//!
//! - `"OT1"` — batch subkey signing (`OneTimeSignatureSubkeyBatchID`)
//! - `"OT2"` — offset subkey signing (`OneTimeSignatureSubkeyOffsetID`)
//!
//! These match go-algorand's `protocol.OneTimeSigKey1` / `OneTimeSigKey2`.

use algo_types::go_msgp::{
    no_matching_field_error, read_fixed_bytes_into_go_compat, read_slice_into, read_u64,
    struct_keys_with,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::{Rng, RngExt};
use zeroize::Zeroize;

// ── Domain separation prefixes ─────────────────────────────────────────────

/// Generate a random ed25519 signing key using the thread-local RNG.
fn random_signing_key() -> SigningKey {
    let seed: [u8; 32] = rand::rng().random();
    SigningKey::from_bytes(&seed)
}

/// Generate a random ed25519 signing key from the supplied RNG.
///
/// Mirrors go-algorand's `ed25519GenerateKeyRNG(rng crypto.RNG)`: a 32-byte
/// seed is drawn from `rng` and expanded by ed25519 to (pk, sk).
fn random_signing_key_with_rng<R: Rng>(rng: &mut R) -> SigningKey {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// Domain separation prefix for batch subkey signing (Go: `protocol.OneTimeSigKey1 = "OT1"`).
const OT1_PREFIX: &[u8] = b"OT1";

/// Domain separation prefix for offset subkey signing (Go: `protocol.OneTimeSigKey2 = "OT2"`).
const OT2_PREFIX: &[u8] = b"OT2";

// ── ID types for domain-separated signing ──────────────────────────────────

/// Identifies a batch subkey for signing by the master key.
///
/// Encoded as msgpack with fields `"batch"` (uint64) and `"pk"` (bin32),
/// in alphabetical order (matching Go's `codec:""` non-omitempty encoding).
#[derive(Debug, Clone)]
pub struct OneTimeSignatureSubkeyBatchID {
    /// The batch number.
    pub batch: u64,
    /// The ed25519 public key of the batch subkey.
    pub public_key: [u8; 32],
}

/// Identifies an offset subkey for signing by the batch key.
///
/// Encoded as msgpack with fields `"batch"` (uint64), `"off"` (uint64),
/// and `"pk"` (bin32), in alphabetical order.
#[derive(Debug, Clone)]
pub struct OneTimeSignatureSubkeyOffsetID {
    /// The batch number.
    pub batch: u64,
    /// The offset within the batch.
    pub offset: u64,
    /// The ed25519 public key of the offset subkey.
    pub public_key: [u8; 32],
}

// ── Canonical msgpack encoding ─────────────────────────────────────────────
//
// These must produce byte-identical output to Go's msgp-generated code.
// The Go structs use `codec:""` (non-omitempty), so ALL fields are always encoded.
// Fields are sorted alphabetically by their codec tag names.

/// Encode a `OneTimeSignatureSubkeyBatchID` in canonical msgpack format.
///
/// ```text
/// fixmap(2)
///   fixstr("batch") -> uint64(batch)
///   fixstr("pk")    -> bin(pk_bytes)
/// ```
fn encode_batch_id(pk: &[u8; 32], batch: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(50);
    // fixmap(2) + fixstr("batch")
    buf.extend_from_slice(&[0x82, 0xa5, b'b', b'a', b't', b'c', b'h']);
    // uint64 batch (rmp compact encoding)
    rmp::encode::write_uint(&mut buf, batch).unwrap();
    // fixstr("pk")
    buf.extend_from_slice(&[0xa2, b'p', b'k']);
    // bin(pk_bytes) — 32 bytes
    rmp::encode::write_bin(&mut buf, pk).unwrap();
    buf
}

/// Encode a `OneTimeSignatureSubkeyOffsetID` in canonical msgpack format.
///
/// ```text
/// fixmap(3)
///   fixstr("batch")  -> uint64(batch)
///   fixstr("off")    -> uint64(offset)
///   fixstr("pk")     -> bin(pk_bytes)
/// ```
fn encode_offset_id(pk: &[u8; 32], batch: u64, offset: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(60);
    // fixmap(3) + fixstr("batch")
    buf.extend_from_slice(&[0x83, 0xa5, b'b', b'a', b't', b'c', b'h']);
    // uint64 batch
    rmp::encode::write_uint(&mut buf, batch).unwrap();
    // fixstr("off")
    buf.extend_from_slice(&[0xa3, b'o', b'f', b'f']);
    // uint64 offset
    rmp::encode::write_uint(&mut buf, offset).unwrap();
    // fixstr("pk")
    buf.extend_from_slice(&[0xa2, b'p', b'k']);
    // bin(pk_bytes) — 32 bytes
    rmp::encode::write_bin(&mut buf, pk).unwrap();
    buf
}

/// Build the domain-separated message for a BatchID: `"OT1" || encode(BatchID)`.
fn batch_id_message(pk: &[u8; 32], batch: u64) -> Vec<u8> {
    let encoded = encode_batch_id(pk, batch);
    let mut msg = Vec::with_capacity(OT1_PREFIX.len() + encoded.len());
    msg.extend_from_slice(OT1_PREFIX);
    msg.extend_from_slice(&encoded);
    msg
}

/// Build the domain-separated message for an OffsetID: `"OT2" || encode(OffsetID)`.
fn offset_id_message(pk: &[u8; 32], batch: u64, offset: u64) -> Vec<u8> {
    let encoded = encode_offset_id(pk, batch, offset);
    let mut msg = Vec::with_capacity(OT2_PREFIX.len() + encoded.len());
    msg.extend_from_slice(OT2_PREFIX);
    msg.extend_from_slice(&encoded);
    msg
}

// ── OneTimeSignature output ────────────────────────────────────────────────

/// A one-time signature produced by the two-level ephemeral key tree.
///
/// Matches Go's `OneTimeSignature` struct exactly. All fields are always
/// serialized (no omitempty), including `pk_sig_old` which is always zero
/// for new-style signatures but must be present for encoding conformance.
///
/// Verification chain:
/// 1. `pk2_sig`: master key signs `"OT1" || encode(BatchID{pk2, batch})`
/// 2. `pk1_sig`: `pk2` signs `"OT2" || encode(OffsetID{pk, batch, offset})`
/// 3. `sig`: `pk` signs the actual message
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OneTimeSignature {
    /// Signature of the message under the offset (ephemeral) key `pk`.
    /// Go: `Sig ed25519Signature`, codec:"s"
    #[serde(with = "serde_bytes")]
    pub sig: [u8; 64],
    /// Public key of the offset (ephemeral) key that signed the message.
    /// Go: `PK ed25519PublicKey`, codec:"p"
    pub pk: [u8; 32],
    /// Old-style signature, always zero for new keys but always serialized.
    /// Go: `PKSigOld ed25519Signature`, codec:"ps"
    #[serde(with = "serde_bytes")]
    pub pk_sig_old: [u8; 64],
    /// Public key of the batch subkey.
    /// Go: `PK2 ed25519PublicKey`, codec:"p2"
    pub pk2: [u8; 32],
    /// Signature of `OffsetID(pk, batch, offset)` under `pk2`.
    /// Go: `PK1Sig ed25519Signature`, codec:"p1s"
    #[serde(with = "serde_bytes")]
    pub pk1_sig: [u8; 64],
    /// Signature of `BatchID(pk2, batch)` under the master key.
    /// Go: `PK2Sig ed25519Signature`, codec:"p2s"
    #[serde(with = "serde_bytes")]
    pub pk2_sig: [u8; 64],
}

// ── Internal ephemeral subkey ──────────────────────────────────────────────

/// An ephemeral subkey with its signing key and the signatures authenticating it.
///
/// Matches Go's `ephemeralSubkey` struct exactly:
/// ```go
/// type ephemeralSubkey struct {
///     _struct  struct{}           `codec:""`
///     PK       ed25519PublicKey   // codec:"PK"  - [32]byte
///     SK       ed25519PrivateKey  // codec:"SK"  - [64]byte (seed || public)
///     PKSigOld ed25519Signature  // codec:"PKSig" - [64]byte, always zero for new keys
///     PKSigNew ed25519Signature  // codec:"sig2"  - [64]byte, new auth signature
/// }
/// ```
///
/// All 4 fields are always serialized (no omitempty) because of `codec:""`.
#[derive(Clone)]
struct EphemeralSubkey {
    /// Ed25519 public key. Go: `PK ed25519PublicKey`, codec:"PK"
    pk: [u8; 32],
    /// Ed25519 private key in Go's 64-byte format: `seed(32) || public_key(32)`.
    /// Go: `SK ed25519PrivateKey`, codec:"SK"
    sk: [u8; 64],
    /// Old-style auth signature, always zero for new keys but always serialized.
    /// Go: `PKSigOld ed25519Signature`, codec:"PKSig"
    pk_sig_old: [u8; 64],
    /// New-style auth signature (domain-separated).
    /// Go: `PKSigNew ed25519Signature`, codec:"sig2"
    pk_sig_new: [u8; 64],
}

impl EphemeralSubkey {
    fn zero() -> Self {
        EphemeralSubkey {
            pk: [0u8; 32],
            sk: [0u8; 64],
            pk_sig_old: [0u8; 64],
            pk_sig_new: [0u8; 64],
        }
    }

    /// Reconstruct an `ed25519_dalek::SigningKey` from the first 32 bytes (seed) of `sk`.
    fn signing_key(&self) -> SigningKey {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&self.sk[..32]);
        SigningKey::from_bytes(&seed)
    }

    /// Construct an `EphemeralSubkey` from an `ed25519_dalek::SigningKey`,
    /// expanding it to Go's 64-byte `seed || public` format.
    fn from_signing_key(key: &SigningKey, pk_sig_new: [u8; 64]) -> Self {
        let pk = key.verifying_key().to_bytes();
        let mut sk = [0u8; 64];
        sk[..32].copy_from_slice(key.to_bytes().as_ref());
        sk[32..].copy_from_slice(&pk);
        EphemeralSubkey {
            pk,
            sk,
            pk_sig_old: [0u8; 64],
            pk_sig_new,
        }
    }
}

impl Drop for EphemeralSubkey {
    fn drop(&mut self) {
        self.pk.zeroize();
        self.sk.zeroize();
        self.pk_sig_old.zeroize();
        self.pk_sig_new.zeroize();
    }
}

// ── OneTimeSignatureSecrets ────────────────────────────────────────────────

/// Master key + ephemeral key tree for producing one-time signatures.
///
/// Corresponds to Go's `OneTimeSignatureSecrets` / `OneTimeSignatureSecretsPersistent`.
///
/// The key tree has two levels:
/// - **Batch subkeys** cover a contiguous range of batch indices.
///   Each is signed by the master key with domain `"OT1"`.
/// - **Offset subkeys** are generated on demand when a batch is "expanded"
///   (either during signing or during `delete_before`). Each is signed by
///   the batch subkey with domain `"OT2"`.
pub struct OneTimeSignatureSecrets {
    /// The master signing key.
    master: SigningKey,

    /// Batch subkeys, indexed as `batches[i]` = subkey for batch `first_batch + i`.
    batches: Vec<EphemeralSubkey>,
    /// The first batch index covered by `batches`.
    first_batch: u64,

    /// Offset subkeys for a partially-consumed batch.
    ///
    /// When `delete_before` advances past some offsets in a batch, the remaining
    /// offset subkeys are stored here. The batch they belong to is `first_batch - 1`.
    offsets: Vec<EphemeralSubkey>,
    /// The first offset index in `offsets`.
    first_offset: u64,
    /// Public key of the batch subkey that signed the offset subkeys.
    offsets_pk2: [u8; 32],
    /// Master's signature on `BatchID(offsets_pk2, first_batch - 1)`.
    offsets_pk2_sig: [u8; 64],

    /// When deserialized from msgpack, the master private key is not available.
    /// This field stores the master public key (verifier) so that `verifier()`
    /// returns the correct value even after deserialization.
    restored_verifier: Option<[u8; 32]>,

    /// `true` when this struct was deserialized from msgpack. The `master`
    /// field contains a zeroed `SigningKey` and MUST NOT be used for signing.
    /// Any future code path that would use `master` to sign (e.g., generating
    /// new batch subkeys) must check this flag and error/panic.
    is_restored: bool,
}

impl Drop for OneTimeSignatureSecrets {
    fn drop(&mut self) {
        // `self.master` (SigningKey) implements `ZeroizeOnDrop` (via the
        // `zeroize` feature of ed25519-dalek) and is automatically zeroized
        // when this struct is dropped.
        // Batch and offset `EphemeralSubkey` vecs are zeroized via their own `Drop` impls
        // when each element is dropped. Explicitly clear to ensure they run now.
        self.batches.clear();
        self.offsets.clear();
        self.offsets_pk2.zeroize();
        self.offsets_pk2_sig.zeroize();
        if let Some(ref mut v) = self.restored_verifier {
            v.zeroize();
        }
    }
}

impl OneTimeSignatureSecrets {
    /// Generate a new OTS key tree covering batches `[start_batch, start_batch + num_batches)`.
    ///
    /// This creates a fresh master ed25519 keypair and pre-generates all batch subkeys.
    /// Offset subkeys are generated lazily during `sign` or `delete_before`.
    ///
    /// Matches go-algorand's
    /// `crypto.GenerateOneTimeSignatureSecrets(startBatch, numBatches)`
    /// (`crypto/onetimesig.go:282`), which delegates to `…RNG(…, SystemRNG)`.
    pub fn generate(start_batch: u64, num_batches: u64) -> Self {
        let master = random_signing_key();
        Self::generate_with_master(master, start_batch, num_batches)
    }

    /// Generate a new OTS key tree drawing all randomness from `rng`.
    ///
    /// Mirrors go-algorand's
    /// `crypto.GenerateOneTimeSignatureSecretsRNG(startBatch, numBatches, rng)`
    /// (`crypto/onetimesig.go:253`). All ed25519 seeds — master and every
    /// batch subkey — are drawn from `rng` in the same order as Go:
    /// first the master seed, then `num_batches` batch seeds.
    ///
    /// Note: byte-for-byte parity with a Go `crypto.PRNG`-seeded run requires
    /// matching Go's HMAC-DRBG; this entry point lets callers feed any
    /// `Rng`, which is sufficient for deterministic-Rust testing and for
    /// `FillDBWithParticipationKeys` to inject randomness.
    pub fn generate_with_rng<R: Rng>(start_batch: u64, num_batches: u64, rng: &mut R) -> Self {
        let master = random_signing_key_with_rng(rng);
        let mut batches = Vec::with_capacity(num_batches as usize);

        for i in 0..num_batches {
            let batch_key = random_signing_key_with_rng(rng);
            let batch_num = start_batch + i;
            let batch_pk = batch_key.verifying_key().to_bytes();

            // Master signs BatchID(batch_pk, batch_num)
            let msg = batch_id_message(&batch_pk, batch_num);
            let sig = master.sign(&msg);

            batches.push(EphemeralSubkey::from_signing_key(
                &batch_key,
                sig.to_bytes(),
            ));
        }

        OneTimeSignatureSecrets {
            master,
            batches,
            first_batch: start_batch,
            offsets: Vec::new(),
            first_offset: 0,
            offsets_pk2: [0u8; 32],
            offsets_pk2_sig: [0u8; 64],
            restored_verifier: None,
            is_restored: false,
        }
    }

    /// Generate from a specific master key (useful for deterministic testing).
    pub fn generate_with_master(master: SigningKey, start_batch: u64, num_batches: u64) -> Self {
        let mut batches = Vec::with_capacity(num_batches as usize);

        for i in 0..num_batches {
            let batch_key = random_signing_key();
            let batch_num = start_batch + i;
            let batch_pk = batch_key.verifying_key().to_bytes();

            // Master signs BatchID(batch_pk, batch_num)
            let msg = batch_id_message(&batch_pk, batch_num);
            let sig = master.sign(&msg);

            batches.push(EphemeralSubkey::from_signing_key(
                &batch_key,
                sig.to_bytes(),
            ));
        }

        OneTimeSignatureSecrets {
            master,
            batches,
            first_batch: start_batch,
            offsets: Vec::new(),
            first_offset: 0,
            offsets_pk2: [0u8; 32],
            offsets_pk2_sig: [0u8; 64],
            restored_verifier: None,
            is_restored: false,
        }
    }

    /// Return the master public key (the `OneTimeSignatureVerifier`).
    ///
    /// If this struct was deserialized from msgpack, the restored verifier
    /// (which was explicitly stored in the persistent format) is returned.
    /// Otherwise, we derive it from the master signing key.
    pub fn verifier(&self) -> [u8; 32] {
        if let Some(v) = self.restored_verifier {
            v
        } else {
            self.master.verifying_key().to_bytes()
        }
    }

    /// Sign a message for a given round.
    ///
    /// The round is decomposed into `batch = round / key_dilution` and
    /// `offset = round % key_dilution`.
    ///
    /// # Panics
    ///
    /// Panics if `key_dilution` is zero, or if the requested round's batch
    /// is not available (already deleted or never generated).
    pub fn sign(&self, msg: &[u8], round: u64, key_dilution: u64) -> OneTimeSignature {
        self.try_sign(msg, round, key_dilution).unwrap_or_else(|| {
            panic!(
                "batch {} out of range [first_batch={}, len={}]",
                round / key_dilution,
                self.first_batch,
                self.batches.len()
            )
        })
    }

    /// [`Self::sign`], or `None` if the round's key was deleted or never
    /// generated, where go's `Sign` logs and returns an empty signature.
    ///
    /// # Panics
    ///
    /// Panics if `key_dilution` is zero.
    pub fn try_sign(&self, msg: &[u8], round: u64, key_dilution: u64) -> Option<OneTimeSignature> {
        assert!(key_dilution > 0, "key_dilution must be > 0");

        let batch = round / key_dilution;
        let offset = round % key_dilution;

        // Case 1: Check if we have pre-expanded offset subkeys for this batch.
        // This happens after delete_before has expanded a batch into offsets.
        // The offsets belong to batch `first_batch - 1`.
        if !self.offsets.is_empty()
            && batch + 1 == self.first_batch
            && offset >= self.first_offset
            && offset - self.first_offset < self.offsets.len() as u64
        {
            let off_idx = (offset - self.first_offset) as usize;
            let offset_subkey = &self.offsets[off_idx];

            let signing_key = offset_subkey.signing_key();
            let sig = signing_key.sign(msg);

            return Some(OneTimeSignature {
                sig: sig.to_bytes(),
                pk: offset_subkey.pk,
                pk_sig_old: [0u8; 64],
                pk2: self.offsets_pk2,
                pk1_sig: offset_subkey.pk_sig_new,
                pk2_sig: self.offsets_pk2_sig,
            });
        }

        // Case 2: Use a batch subkey directly.
        // Generate a fresh offset subkey on the fly (matching Go's behavior).
        if batch < self.first_batch || batch - self.first_batch >= self.batches.len() as u64 {
            return None;
        }

        let batch_idx = (batch - self.first_batch) as usize;
        let batch_subkey = &self.batches[batch_idx];

        // Generate a fresh ephemeral key for this specific offset.
        let offset_key = random_signing_key();
        let offset_pk = offset_key.verifying_key().to_bytes();

        // Offset key signs the message.
        let sig = offset_key.sign(msg);

        // Batch key signs OffsetID(offset_pk, batch, offset).
        let batch_signing_key = batch_subkey.signing_key();
        let offset_msg = offset_id_message(&offset_pk, batch, offset);
        let pk1_sig = batch_signing_key.sign(&offset_msg);

        Some(OneTimeSignature {
            sig: sig.to_bytes(),
            pk: offset_pk,
            pk_sig_old: [0u8; 64],
            pk2: batch_subkey.pk,
            pk1_sig: pk1_sig.to_bytes(),
            pk2_sig: batch_subkey.pk_sig_new,
        })
    }

    /// Delete all ephemeral keys for rounds before `round`, providing forward security.
    ///
    /// After this call, it is impossible to sign messages for any round < `round`.
    ///
    /// This mirrors Go's `DeleteBeforeFineGrained`:
    /// 1. If advancing within the same batch's offset subkeys, trim offsets.
    /// 2. If advancing to a new batch, delete old batches and expand the
    ///    next batch into per-offset subkeys (deleting the batch key itself).
    pub fn delete_before(&mut self, round: u64, key_dilution: u64) {
        assert!(key_dilution > 0, "key_dilution must be > 0");

        let current_batch = round / key_dilution;
        let current_offset = round % key_dilution;

        // Case 1: Advancing within the offset subkeys of the current partial batch.
        // Offsets belong to batch `first_batch - 1`.
        if current_batch + 1 == self.first_batch {
            if current_offset > self.first_offset {
                let jump = std::cmp::min(
                    (current_offset - self.first_offset) as usize,
                    self.offsets.len(),
                );
                self.first_offset += jump as u64;
                self.offsets = self.offsets.split_off(jump);
            }
            return;
        }

        // Case 2: Trying to forget something earlier — nothing to do.
        if current_batch + 1 < self.first_batch {
            return;
        }

        // Case 3: Moving forward to a new batch.

        // 3a. Delete existing offset subkeys (they belong to an old batch).
        self.offsets.clear();

        // 3b. Delete whole batches we're jumping over.
        let jump = current_batch - self.first_batch;
        if jump > self.batches.len() as u64 {
            // Ran out of batches entirely.
            if !self.batches.is_empty() {
                self.first_batch = current_batch;
                self.batches.clear();
            }
            return;
        }
        self.first_batch += jump;
        self.batches = self.batches.split_off(jump as usize);

        // 3c. Expand the next batch into per-offset subkeys.
        if self.batches.is_empty() {
            return;
        }

        let batch_subkey = &self.batches[0];
        self.offsets_pk2 = batch_subkey.pk;
        self.offsets_pk2_sig = batch_subkey.pk_sig_new;

        let batch_signing_key = batch_subkey.signing_key();
        self.first_offset = current_offset;
        let mut new_offsets = Vec::with_capacity((key_dilution - current_offset) as usize);
        for off in current_offset..key_dilution {
            let offset_key = random_signing_key();
            let offset_pk = offset_key.verifying_key().to_bytes();

            // Batch key signs OffsetID(offset_pk, current_batch, off).
            let offset_msg = offset_id_message(&offset_pk, current_batch, off);
            let pk1_sig = batch_signing_key.sign(&offset_msg);

            new_offsets.push(EphemeralSubkey::from_signing_key(
                &offset_key,
                pk1_sig.to_bytes(),
            ));
        }
        self.offsets = new_offsets;

        // 3d. Delete the batch subkey we just expanded (it's at index 0).
        self.first_batch += 1;
        self.batches = self.batches.split_off(1);
    }

    /// Return the first batch index still available.
    pub fn first_batch(&self) -> u64 {
        self.first_batch
    }

    /// Return the number of remaining batch subkeys.
    pub fn num_batches(&self) -> usize {
        self.batches.len()
    }

    /// Return the number of remaining offset subkeys.
    pub fn num_offsets(&self) -> usize {
        self.offsets.len()
    }

    /// Return the first offset index in the offset subkeys.
    pub fn first_offset(&self) -> u64 {
        self.first_offset
    }

    /// Returns `true` if this struct was deserialized from msgpack.
    ///
    /// When restored, the master private key is NOT available. The struct
    /// can still sign using pre-existing batch/offset subkeys, but cannot
    /// generate new batch subkeys (which would require the master key).
    pub fn is_restored(&self) -> bool {
        self.is_restored
    }
}

/// Identifies a specific position in the two-level ephemeral key tree.
///
/// Matches Go's `crypto.OneTimeSignatureIdentifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OneTimeSignatureIdentifier {
    /// The batch (most-significant) part.
    pub batch: u64,
    /// The offset (least-significant) part within the batch.
    pub offset: u64,
}

/// Compute the `OneTimeSignatureIdentifier` for a given round and key dilution.
///
/// Matches Go's `basics.OneTimeIDForRound`.
///
/// # Panics
///
/// Panics if `key_dilution` is zero.
pub fn one_time_id_for_round(round: u64, key_dilution: u64) -> OneTimeSignatureIdentifier {
    assert!(key_dilution > 0, "key_dilution must be > 0");
    OneTimeSignatureIdentifier {
        batch: round / key_dilution,
        offset: round % key_dilution,
    }
}

/// Verify a `OneTimeSignature` against a master public key (verifier).
///
/// This performs the same three-level verification as
/// `algo_validate::signature::verify_heartbeat_proof`, but operates on
/// our `OneTimeSignature` type and takes `batch`/`offset` directly.
///
/// Verification chain:
/// 1. `pk2_sig`: `verifier` signs `"OT1" || encode(BatchID{pk2, batch})`
/// 2. `pk1_sig`: `pk2` signs `"OT2" || encode(OffsetID{pk, batch, offset})`
/// 3. `sig`: `pk` signs `msg`
pub fn verify_one_time_signature(
    sig: &OneTimeSignature,
    verifier: &[u8; 32],
    batch: u64,
    offset: u64,
    msg: &[u8],
) -> bool {
    // 1. Verify pk2_sig: verifier signs BatchID(pk2, batch)
    let vk_master = match VerifyingKey::from_bytes(verifier) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let batch_msg = batch_id_message(&sig.pk2, batch);
    // Use non-strict verify to match Go's behavior (ed25519 without cofactor check).
    if vk_master
        .verify(
            &batch_msg,
            &ed25519_dalek::Signature::from_bytes(&sig.pk2_sig),
        )
        .is_err()
    {
        return false;
    }

    // 2. Verify pk1_sig: pk2 signs OffsetID(pk, batch, offset)
    let vk_batch = match VerifyingKey::from_bytes(&sig.pk2) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let offset_msg = offset_id_message(&sig.pk, batch, offset);
    if vk_batch
        .verify(
            &offset_msg,
            &ed25519_dalek::Signature::from_bytes(&sig.pk1_sig),
        )
        .is_err()
    {
        return false;
    }

    // 3. Verify sig: pk signs msg
    let vk_offset = match VerifyingKey::from_bytes(&sig.pk) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    vk_offset
        .verify(msg, &ed25519_dalek::Signature::from_bytes(&sig.sig))
        .is_ok()
}

// ── Canonical msgpack serialization ────────────────────────────────────────
//
// These functions encode/decode `OneTimeSignatureSecrets` in the same format
// as Go's `OneTimeSignatureSecretsPersistent` (msgp-generated code).
//
// Key points from Go's generated MarshalMsg:
// - `ephemeralSubkey` uses `codec:""` (non-omitempty): all 4 fields always present
// - `OneTimeSignatureSecretsPersistent` uses `codec:",omitempty,omitemptyarray"`
// - The embedded `OneTimeSignatureVerifier` gets the key `"OneTimeSignatureVerifier"`
// - Only the master PUBLIC key is serialized (no private key)

/// Helper: write a msgpack fixstr.
fn write_fixstr(buf: &mut Vec<u8>, s: &str) {
    assert!(s.len() <= 31, "fixstr supports up to 31 bytes");
    buf.push(0xa0 | s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
}

/// Encode an `EphemeralSubkey` in Go's canonical msgpack format.
///
/// NON-omitempty: all 4 fields always serialized, even when zero.
/// Keys sorted alphabetically: `"PK"`, `"PKSig"`, `"SK"`, `"sig2"`.
///
/// ```text
/// fixmap(4)
///   fixstr("PK")    -> bin(32 bytes)
///   fixstr("PKSig") -> bin(64 bytes)
///   fixstr("SK")    -> bin(64 bytes)
///   fixstr("sig2")  -> bin(64 bytes)
/// ```
fn encode_ephemeral_subkey(subkey: &EphemeralSubkey) -> Vec<u8> {
    let mut buf = Vec::with_capacity(240);
    // fixmap(4)
    buf.push(0x84);
    // "PK" -> bin(32)
    write_fixstr(&mut buf, "PK");
    rmp::encode::write_bin(&mut buf, &subkey.pk).unwrap();
    // "PKSig" -> bin(64)
    write_fixstr(&mut buf, "PKSig");
    rmp::encode::write_bin(&mut buf, &subkey.pk_sig_old).unwrap();
    // "SK" -> bin(64)
    write_fixstr(&mut buf, "SK");
    rmp::encode::write_bin(&mut buf, &subkey.sk).unwrap();
    // "sig2" -> bin(64)
    write_fixstr(&mut buf, "sig2");
    rmp::encode::write_bin(&mut buf, &subkey.pk_sig_new).unwrap();
    buf
}

/// Decode an `EphemeralSubkey` into `s` as go's generated `UnmarshalMsg` does:
/// a field that is not there keeps its value.
fn decode_ephemeral_subkey(rd: &mut &[u8], s: &mut EphemeralSubkey) -> algo_error::Result<()> {
    let mut keys = struct_keys_with(rd, s, EphemeralSubkey::zero, "crypto.ephemeralSubkey")?;
    while let Some(key) = keys.next(rd)? {
        match key {
            b"PK" => read_fixed_bytes_into_go_compat(rd, &mut s.pk)?,
            b"SK" => read_fixed_bytes_into_go_compat(rd, &mut s.sk)?,
            b"PKSig" => read_fixed_bytes_into_go_compat(rd, &mut s.pk_sig_old)?,
            b"sig2" => read_fixed_bytes_into_go_compat(rd, &mut s.pk_sig_new)?,
            other => return Err(no_matching_field_error(other)),
        }
    }
    Ok(())
}

/// Decode a `[]ephemeralSubkey` (`allocbound=-`).
fn decode_subkeys(rd: &mut &[u8], v: &mut Vec<EphemeralSubkey>) -> algo_error::Result<()> {
    let bound = usize::MAX;
    read_slice_into(rd, v, bound, EphemeralSubkey::zero, decode_ephemeral_subkey)?;
    Ok(())
}

impl OneTimeSignatureSecrets {
    /// Encode to canonical msgpack matching Go's `OneTimeSignatureSecretsPersistent`.
    ///
    /// Only the master PUBLIC key (verifier) is serialized — the master private
    /// key is NOT included, matching Go's persistence format.
    ///
    /// Fields (omitempty, sorted alphabetically by codec tag):
    /// - `"First"` → first_batch (u64)
    /// - `"OneTimeSignatureVerifier"` → verifier ([32]byte)
    /// - `"Sub"` → batches array
    /// - `"firstoff"` → first_offset (u64)
    /// - `"offkeys"` → offsets array
    /// - `"offpk2"` → offsets_pk2 ([32]byte)
    /// - `"offpk2sig"` → offsets_pk2_sig ([64]byte)
    pub fn to_msgpack(&self) -> Vec<u8> {
        // Collect non-empty fields in alphabetical order by codec tag.
        // Go's generated code uses omitempty: skip zero u64, empty arrays, zero byte arrays.
        let mut fields: Vec<(&str, Vec<u8>)> = Vec::new();

        // "First" -> first_batch
        if self.first_batch != 0 {
            let mut buf = Vec::new();
            rmp::encode::write_uint(&mut buf, self.first_batch).unwrap();
            fields.push(("First", buf));
        }

        // "OneTimeSignatureVerifier" -> verifier (master public key)
        let verifier = self.verifier();
        if verifier.iter().any(|&b| b != 0) {
            let mut buf = Vec::new();
            rmp::encode::write_bin(&mut buf, &verifier).unwrap();
            fields.push(("OneTimeSignatureVerifier", buf));
        }

        // "Sub" -> batches array
        if !self.batches.is_empty() {
            let mut buf = Vec::new();
            rmp::encode::write_array_len(&mut buf, self.batches.len() as u32).unwrap();
            for subkey in &self.batches {
                buf.extend_from_slice(&encode_ephemeral_subkey(subkey));
            }
            fields.push(("Sub", buf));
        }

        // "firstoff" -> first_offset
        if self.first_offset != 0 {
            let mut buf = Vec::new();
            rmp::encode::write_uint(&mut buf, self.first_offset).unwrap();
            fields.push(("firstoff", buf));
        }

        // "offkeys" -> offsets array
        if !self.offsets.is_empty() {
            let mut buf = Vec::new();
            rmp::encode::write_array_len(&mut buf, self.offsets.len() as u32).unwrap();
            for subkey in &self.offsets {
                buf.extend_from_slice(&encode_ephemeral_subkey(subkey));
            }
            fields.push(("offkeys", buf));
        }

        // "offpk2" -> offsets_pk2
        if self.offsets_pk2.iter().any(|&b| b != 0) {
            let mut buf = Vec::new();
            rmp::encode::write_bin(&mut buf, &self.offsets_pk2).unwrap();
            fields.push(("offpk2", buf));
        }

        // "offpk2sig" -> offsets_pk2_sig
        if self.offsets_pk2_sig.iter().any(|&b| b != 0) {
            let mut buf = Vec::new();
            rmp::encode::write_bin(&mut buf, &self.offsets_pk2_sig).unwrap();
            fields.push(("offpk2sig", buf));
        }

        // Fields are already in alphabetical order, but sort to be safe.
        fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut out = Vec::new();
        // Use fixmap if <= 15 entries (always true here, max 7 fields)
        out.push(0x80 | fields.len() as u8);
        for (key, val) in &fields {
            write_fixstr(&mut out, key);
            out.extend_from_slice(val);
        }
        out
    }

    /// The zero `OneTimeSignatureSecretsPersistent`. The master private key is
    /// not persisted: `master` is a dummy and `verifier()` answers from
    /// `restored_verifier`. Such secrets sign with their batch and offset
    /// subkeys but cannot make new batches.
    fn restored_zero() -> Self {
        OneTimeSignatureSecrets {
            master: SigningKey::from_bytes(&[0u8; 32]),
            batches: Vec::new(),
            first_batch: 0,
            offsets: Vec::new(),
            first_offset: 0,
            offsets_pk2: [0u8; 32],
            offsets_pk2_sig: [0u8; 64],
            restored_verifier: Some([0u8; 32]),
            is_restored: true,
        }
    }

    /// Decode a `OneTimeSignatureSecretsPersistent` as go's generated
    /// `UnmarshalMsg` does. Bytes after the value are ignored.
    pub fn from_msgpack(data: &[u8]) -> Result<Self, String> {
        let (secrets, _) = crate::msgp::decode("OTS", data, Self::restored_zero(), |rd, s| {
            let go_type = "crypto.OneTimeSignatureSecretsPersistent";
            let mut keys = struct_keys_with(rd, s, Self::restored_zero, go_type)?;
            while let Some(key) = keys.next(rd)? {
                match key {
                    b"OneTimeSignatureVerifier" => read_fixed_bytes_into_go_compat(
                        rd,
                        s.restored_verifier.get_or_insert([0u8; 32]),
                    )?,
                    b"First" => s.first_batch = read_u64(rd)?,
                    b"Sub" => decode_subkeys(rd, &mut s.batches)?,
                    b"firstoff" => s.first_offset = read_u64(rd)?,
                    b"offkeys" => decode_subkeys(rd, &mut s.offsets)?,
                    b"offpk2" => read_fixed_bytes_into_go_compat(rd, &mut s.offsets_pk2)?,
                    b"offpk2sig" => read_fixed_bytes_into_go_compat(rd, &mut s.offsets_pk2_sig)?,
                    other => return Err(no_matching_field_error(other)),
                }
            }
            Ok(())
        })?;
        Ok(secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Basic: generate keys, sign a message, verify.
    #[test]
    fn sign_and_verify_basic() {
        let start_batch = 0;
        let num_batches = 10;
        let key_dilution = 100;
        let secrets = OneTimeSignatureSecrets::generate(start_batch, num_batches);
        let verifier = secrets.verifier();

        let msg = b"hello, algorand";
        let round = 42u64; // batch=0, offset=42
        let sig = secrets.sign(msg, round, key_dilution);

        let batch = round / key_dilution;
        let offset = round % key_dilution;
        assert!(verify_one_time_signature(
            &sig, &verifier, batch, offset, msg
        ));
    }

    /// Sign at batch boundaries (offset = 0).
    #[test]
    fn sign_at_batch_boundary() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        for batch_idx in 0..5u64 {
            let round = batch_idx * key_dilution;
            let sig = secrets.sign(b"boundary test", round, key_dilution);
            assert!(verify_one_time_signature(
                &sig,
                &verifier,
                batch_idx,
                0,
                b"boundary test"
            ));
        }
    }

    /// Sign at various offsets within a batch.
    #[test]
    fn sign_multiple_offsets() {
        let secrets = OneTimeSignatureSecrets::generate(0, 3);
        let verifier = secrets.verifier();
        let key_dilution = 5;

        for offset in 0..5u64 {
            let round = offset; // batch 0
            let msg = format!("offset {offset}");
            let sig = secrets.sign(msg.as_bytes(), round, key_dilution);
            assert!(verify_one_time_signature(
                &sig,
                &verifier,
                0,
                offset,
                msg.as_bytes()
            ));
        }
    }

    /// Sign across multiple batches.
    #[test]
    fn sign_multiple_batches() {
        let secrets = OneTimeSignatureSecrets::generate(5, 10);
        let verifier = secrets.verifier();
        let key_dilution = 100;

        for batch in 5..15u64 {
            let round = batch * key_dilution + 7; // offset 7 in each batch
            let sig = secrets.sign(b"multi-batch", round, key_dilution);
            assert!(verify_one_time_signature(
                &sig,
                &verifier,
                batch,
                7,
                b"multi-batch"
            ));
        }
    }

    /// Verification fails with wrong verifier (wrong master key).
    #[test]
    fn verify_fails_wrong_verifier() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let key_dilution = 10;

        let sig = secrets.sign(b"test", 3, key_dilution);

        let wrong_master = random_signing_key();
        let wrong_verifier = wrong_master.verifying_key().to_bytes();
        assert!(!verify_one_time_signature(
            &sig,
            &wrong_verifier,
            0,
            3,
            b"test"
        ));
    }

    /// Verification fails with wrong message.
    #[test]
    fn verify_fails_wrong_message() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        let sig = secrets.sign(b"correct", 3, key_dilution);
        assert!(!verify_one_time_signature(&sig, &verifier, 0, 3, b"wrong"));
    }

    /// Verification fails with wrong batch/offset.
    #[test]
    fn verify_fails_wrong_batch_offset() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        let sig = secrets.sign(b"test", 3, key_dilution); // batch=0, offset=3

        // Wrong batch
        assert!(!verify_one_time_signature(&sig, &verifier, 1, 3, b"test"));
        // Wrong offset
        assert!(!verify_one_time_signature(&sig, &verifier, 0, 4, b"test"));
    }

    /// Forward-secure deletion: delete_before removes old keys.
    #[test]
    fn delete_before_removes_old_batch_keys() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        // Sign in batch 0 (round 5) — should work
        let sig_r5 = secrets.sign(b"round5", 5, key_dilution);
        assert!(verify_one_time_signature(
            &sig_r5, &verifier, 0, 5, b"round5"
        ));

        // Delete everything before round 20 (batch 2, offset 0)
        secrets.delete_before(20, key_dilution);

        // Batch 0 and 1 should be gone
        assert_eq!(secrets.first_batch(), 3); // first_batch advanced past the expanded batch

        // Signing in batch 2 should still work (via offset subkeys)
        let sig_r25 = secrets.sign(b"round25", 25, key_dilution);
        assert!(verify_one_time_signature(
            &sig_r25, &verifier, 2, 5, b"round25"
        ));

        // Signing in batch 3 should work (batch subkey still exists)
        let sig_r30 = secrets.sign(b"round30", 30, key_dilution);
        assert!(verify_one_time_signature(
            &sig_r30, &verifier, 3, 0, b"round30"
        ));
    }

    /// Forward-secure deletion within a batch (offset trimming).
    #[test]
    fn delete_before_trims_offsets() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        // Expand batch 0 into offset subkeys by deleting before round 0
        // (batch 0, offset 0 — this should expand batch 0)
        secrets.delete_before(0, key_dilution);

        // Now we should have offset subkeys for batch 0 (offsets 0..9)
        assert_eq!(secrets.num_offsets(), 10);
        assert_eq!(secrets.first_offset(), 0);

        // Sign at offset 3 (round 3) using expanded offsets
        let sig_r3 = secrets.sign(b"r3", 3, key_dilution);
        assert!(verify_one_time_signature(&sig_r3, &verifier, 0, 3, b"r3"));

        // Delete before round 5 — should trim offsets 0..4
        secrets.delete_before(5, key_dilution);
        assert_eq!(secrets.first_offset(), 5);
        assert_eq!(secrets.num_offsets(), 5); // offsets 5..9 remain

        // Sign at offset 7 (round 7) should still work
        let sig_r7 = secrets.sign(b"r7", 7, key_dilution);
        assert!(verify_one_time_signature(&sig_r7, &verifier, 0, 7, b"r7"));
    }

    /// Delete before a round in the past is a no-op.
    #[test]
    fn delete_before_past_is_noop() {
        let mut secrets = OneTimeSignatureSecrets::generate(5, 5);
        let key_dilution = 10;

        secrets.delete_before(30, key_dilution); // advance to batch 3
        let batches_before = secrets.num_batches();

        secrets.delete_before(20, key_dilution); // try to go backwards
        assert_eq!(secrets.num_batches(), batches_before); // unchanged
    }

    /// Delete beyond all available batches clears everything.
    #[test]
    fn delete_before_beyond_all_batches() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 3);
        let key_dilution = 10;

        secrets.delete_before(100, key_dilution); // batch 10, way beyond 0..2
        assert_eq!(secrets.num_batches(), 0);
        assert_eq!(secrets.num_offsets(), 0);
    }

    /// Verify domain separation strings match the expected values.
    #[test]
    fn domain_separation_strings() {
        assert_eq!(OT1_PREFIX, b"OT1");
        assert_eq!(OT2_PREFIX, b"OT2");
    }

    /// Verify encode_batch_id produces correct canonical msgpack.
    #[test]
    fn encode_batch_id_format() {
        let pk = [0xAA; 32];
        let batch = 42u64;
        let encoded = encode_batch_id(&pk, batch);

        // Should start with fixmap(2)
        assert_eq!(encoded[0], 0x82);
        // fixstr("batch") = 0xa5 'b' 'a' 't' 'c' 'h'
        assert_eq!(&encoded[1..7], &[0xa5, b'b', b'a', b't', b'c', b'h']);
        // After batch value, fixstr("pk") = 0xa2 'p' 'k'
        // Then bin(32 bytes)
        assert!(encoded.len() > 10);
    }

    /// Verify encode_offset_id produces correct canonical msgpack.
    #[test]
    fn encode_offset_id_format() {
        let pk = [0xBB; 32];
        let batch = 10u64;
        let offset = 3u64;
        let encoded = encode_offset_id(&pk, batch, offset);

        // Should start with fixmap(3)
        assert_eq!(encoded[0], 0x83);
        // fixstr("batch") follows
        assert_eq!(&encoded[1..7], &[0xa5, b'b', b'a', b't', b'c', b'h']);
    }

    /// Ports go's `TestRandomizedEncodingOneTimeSignatureSubkeyOffsetID`
    /// (`protocol.RunEncodingTest`'s randomized `MarshalMsg`->
    /// `UnmarshalMsg` round trip). `encode_offset_id` has no production
    /// decoder — `OffsetID` is write-only in this codebase, built once to
    /// feed the `"OT2"`-prefixed signed message and never decoded back out
    /// anywhere real (go's own generated `UnmarshalMsg` exists only
    /// because msgp codegen produces it unconditionally, not because
    /// go-algorand ever calls it either). This test implements a minimal
    /// msgpack decoder *scoped to the test itself* — matching the same
    /// `rmp::decode` idiom `light_block_header.rs`/`vrf.rs` already use
    /// for their own randomized-round-trip tests — purely to verify the
    /// encoder round-trips correctly across many random inputs; it adds
    /// no production API surface.
    #[test]
    fn encode_offset_id_randomized_round_trip() {
        fn decode_offset_id(bytes: &[u8]) -> ([u8; 32], u64, u64) {
            let mut rd = bytes;
            let len = rmp::decode::read_map_len(&mut rd).expect("map len");
            assert_eq!(len, 3, "OffsetID always encodes exactly 3 fields");

            let mut batch = None;
            let mut offset = None;
            let mut pk = None;
            for _ in 0..3 {
                let key_len = rmp::decode::read_str_len(&mut rd).expect("key len") as usize;
                let mut key_buf = vec![0u8; key_len];
                std::io::Read::read_exact(&mut rd, &mut key_buf).expect("key bytes");
                match key_buf.as_slice() {
                    b"batch" => {
                        batch = Some(rmp::decode::read_int::<u64, _>(&mut rd).expect("batch"))
                    }
                    b"off" => {
                        offset = Some(rmp::decode::read_int::<u64, _>(&mut rd).expect("offset"))
                    }
                    b"pk" => {
                        let bin_len = rmp::decode::read_bin_len(&mut rd).expect("bin len");
                        assert_eq!(bin_len, 32, "pk field must be exactly 32 bytes");
                        let mut buf = [0u8; 32];
                        std::io::Read::read_exact(&mut rd, &mut buf).expect("pk bytes");
                        pk = Some(buf);
                    }
                    other => panic!("unexpected OffsetID field key: {other:?}"),
                }
            }
            (
                pk.expect("pk field present"),
                batch.expect("batch field present"),
                offset.expect("off field present"),
            )
        }

        let mut rng = rand::rng();
        for _ in 0..200 {
            let mut pk = [0u8; 32];
            rng.fill(&mut pk);
            let batch: u64 = rng.random();
            let offset: u64 = rng.random();

            let encoded = encode_offset_id(&pk, batch, offset);
            let (decoded_pk, decoded_batch, decoded_offset) = decode_offset_id(&encoded);
            assert_eq!(decoded_pk, pk);
            assert_eq!(decoded_batch, batch);
            assert_eq!(decoded_offset, offset);
        }
    }

    /// Start batch is nonzero.
    #[test]
    fn nonzero_start_batch() {
        let start_batch = 100;
        let secrets = OneTimeSignatureSecrets::generate(start_batch, 5);
        let verifier = secrets.verifier();
        let key_dilution = 50;

        // Round 5007 -> batch 100, offset 7
        let round = start_batch * key_dilution + 7;
        let sig = secrets.sign(b"test", round, key_dilution);
        assert!(verify_one_time_signature(&sig, &verifier, 100, 7, b"test"));
    }

    /// Panic on zero key_dilution in sign.
    #[test]
    #[should_panic(expected = "key_dilution must be > 0")]
    fn sign_panics_on_zero_key_dilution() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        secrets.sign(b"test", 0, 0);
    }

    /// go's `OneTimeSignatureVerifier.Verify` (`crypto/onetimesig.go`) through
    /// libsodium: a key that is no curve point fails at whichever level it is.
    #[test]
    fn a_key_off_the_curve_does_not_verify() {
        let bad = (0u8..)
            .map(|b| [b; 32])
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        let mut signing = [7; 32];
        let master = SigningKey::from_bytes(&signing);
        signing[0] = 8;
        let batch_key = SigningKey::from_bytes(&signing);
        let mut sig = OneTimeSignature {
            pk2: bad,
            pk2_sig: master.sign(&batch_id_message(&bad, 1)).to_bytes(),
            ..OneTimeSignatureSecrets::generate(0, 1).sign(b"m", 0, 1)
        };
        let verifier = master.verifying_key().to_bytes();
        assert!(!verify_one_time_signature(&sig, &bad, 1, 2, b"m"));
        assert!(!verify_one_time_signature(&sig, &verifier, 1, 2, b"m"));

        sig.pk2 = batch_key.verifying_key().to_bytes();
        sig.pk2_sig = master.sign(&batch_id_message(&sig.pk2, 1)).to_bytes();
        sig.pk = bad;
        sig.pk1_sig = batch_key.sign(&offset_id_message(&bad, 1, 2)).to_bytes();
        assert!(!verify_one_time_signature(&sig, &verifier, 1, 2, b"m"));
    }

    /// go's `DeleteBeforeFineGrained` (`crypto/onetimesig.go`) once every
    /// batch is gone.
    #[test]
    fn delete_before_without_batches_left() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 2);
        secrets.delete_before(20, 10);
        assert_eq!((secrets.first_batch(), secrets.num_batches()), (2, 0));
        secrets.delete_before(50, 10);
        assert_eq!((secrets.first_batch(), secrets.num_batches()), (2, 0));
    }

    /// Panic on zero key_dilution in delete_before.
    #[test]
    #[should_panic(expected = "key_dilution must be > 0")]
    fn delete_before_panics_on_zero_key_dilution() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 5);
        secrets.delete_before(0, 0);
    }

    /// Panic when signing for a batch that was never generated.
    #[test]
    #[should_panic(expected = "out of range")]
    fn sign_panics_out_of_range() {
        let secrets = OneTimeSignatureSecrets::generate(0, 3);
        // batch 5 was never generated
        secrets.sign(b"test", 50, 10);
    }

    /// After deleting, signing old rounds panics.
    #[test]
    #[should_panic(expected = "out of range")]
    fn sign_after_delete_panics() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 5);
        let key_dilution = 10;

        secrets.delete_before(30, key_dilution); // delete batches 0, 1, 2

        // Try to sign in batch 0 (deleted) - but batch 3 is the first now,
        // and batch 0 would be out of range on the low end.
        // Round 5 -> batch 0, offset 5 -> out of range
        secrets.sign(b"test", 5, key_dilution);
    }

    /// Large key_dilution (single offset per batch effectively).
    #[test]
    fn large_key_dilution() {
        let secrets = OneTimeSignatureSecrets::generate(0, 3);
        let verifier = secrets.verifier();
        let key_dilution = 1_000_000;

        // Round 500 -> batch 0, offset 500
        let sig = secrets.sign(b"large kd", 500, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            0,
            500,
            b"large kd"
        ));
    }

    /// key_dilution = 1 means every round is its own batch.
    #[test]
    fn key_dilution_one() {
        let secrets = OneTimeSignatureSecrets::generate(0, 10);
        let verifier = secrets.verifier();
        let key_dilution = 1;

        for round in 0..10u64 {
            let sig = secrets.sign(b"kd1", round, key_dilution);
            // batch = round, offset = 0
            assert!(verify_one_time_signature(&sig, &verifier, round, 0, b"kd1"));
        }
    }

    /// Comprehensive delete_before + sign workflow (Go's typical usage pattern).
    #[test]
    fn delete_and_sign_workflow() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 10);
        let verifier = secrets.verifier();
        let key_dilution = 4;

        // Sign round 0 (batch 0, offset 0)
        let sig0 = secrets.sign(b"r0", 0, key_dilution);
        assert!(verify_one_time_signature(&sig0, &verifier, 0, 0, b"r0"));

        // Advance to round 2 (batch 0, offset 2) — expands batch 0 into offsets
        secrets.delete_before(2, key_dilution);
        assert_eq!(secrets.first_offset(), 2);

        // Sign round 2 and 3 from expanded offsets
        let sig2 = secrets.sign(b"r2", 2, key_dilution);
        assert!(verify_one_time_signature(&sig2, &verifier, 0, 2, b"r2"));

        let sig3 = secrets.sign(b"r3", 3, key_dilution);
        assert!(verify_one_time_signature(&sig3, &verifier, 0, 3, b"r3"));

        // Advance to round 5 (batch 1, offset 1) — expands batch 1
        secrets.delete_before(5, key_dilution);

        let sig5 = secrets.sign(b"r5", 5, key_dilution);
        assert!(verify_one_time_signature(&sig5, &verifier, 1, 1, b"r5"));

        // Jump to round 36 (batch 9, offset 0)
        let sig36 = secrets.sign(b"r36", 36, key_dilution);
        assert!(verify_one_time_signature(&sig36, &verifier, 9, 0, b"r36"));
    }

    /// Empty message signing works.
    #[test]
    fn sign_empty_message() {
        let secrets = OneTimeSignatureSecrets::generate(0, 1);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        let sig = secrets.sign(b"", 0, key_dilution);
        assert!(verify_one_time_signature(&sig, &verifier, 0, 0, b""));
    }

    /// Two different messages produce different signatures.
    #[test]
    fn different_messages_different_sigs() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let key_dilution = 10;

        let sig1 = secrets.sign(b"message1", 5, key_dilution);
        let sig2 = secrets.sign(b"message2", 5, key_dilution);

        // The sigs differ (different messages). When signing from an unexpanded
        // batch, Go generates a fresh random offset key per call, so pk will
        // also differ between calls for the same batch/offset.
        assert_ne!(sig1.sig, sig2.sig);
    }

    /// Verify that the 64-byte SK format is `seed(32) || public_key(32)`,
    /// matching Go's `ed25519PrivateKey` layout.
    #[test]
    fn ephemeral_subkey_sk_64byte_format() {
        let key = random_signing_key();
        let pk = key.verifying_key().to_bytes();
        let subkey = EphemeralSubkey::from_signing_key(&key, [0xAA; 64]);

        // First 32 bytes of sk should be the seed
        assert_eq!(&subkey.sk[..32], key.to_bytes().as_ref());
        // Last 32 bytes of sk should be the public key
        assert_eq!(&subkey.sk[32..], &pk);
        // pk field should match
        assert_eq!(subkey.pk, pk);
        // pk_sig_old should be zero
        assert_eq!(subkey.pk_sig_old, [0u8; 64]);
        // pk_sig_new should be what we passed in
        assert_eq!(subkey.pk_sig_new, [0xAA; 64]);
    }

    /// Verify that `from_signing_key` -> `signing_key()` roundtrips correctly.
    #[test]
    fn ephemeral_subkey_from_signing_key_roundtrip() {
        let original_key = random_signing_key();
        let sig_bytes = [0x42; 64];
        let subkey = EphemeralSubkey::from_signing_key(&original_key, sig_bytes);

        // Reconstruct the signing key from the stored 64-byte sk
        let recovered_key = subkey.signing_key();

        // The recovered key should produce the same public key
        assert_eq!(
            recovered_key.verifying_key().to_bytes(),
            original_key.verifying_key().to_bytes()
        );

        // The recovered key should produce valid signatures
        let msg = b"roundtrip test";
        let sig = recovered_key.sign(msg);
        let vk = recovered_key.verifying_key();
        assert!(vk.verify(msg, &sig).is_ok());

        // The recovered key's seed bytes should match the original
        assert_eq!(recovered_key.to_bytes(), original_key.to_bytes());
    }

    /// Verify that `OneTimeSignature.pk_sig_old` is always zero.
    #[test]
    fn one_time_signature_pk_sig_old_is_zero() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let key_dilution = 10;

        // Sign from unexpanded batch
        let sig1 = secrets.sign(b"test1", 5, key_dilution);
        assert_eq!(sig1.pk_sig_old, [0u8; 64]);

        // Sign from expanded offsets
        let mut secrets2 = OneTimeSignatureSecrets::generate(0, 5);
        secrets2.delete_before(0, key_dilution);
        let sig2 = secrets2.sign(b"test2", 3, key_dilution);
        assert_eq!(sig2.pk_sig_old, [0u8; 64]);
    }

    // ── Serialization tests ────────────────────────────────────────────────

    /// Encode → decode roundtrip preserves all fields.
    #[test]
    fn msgpack_roundtrip_basic() {
        let secrets = OneTimeSignatureSecrets::generate(5, 3);
        let verifier_before = secrets.verifier();
        let first_batch_before = secrets.first_batch();
        let num_batches_before = secrets.num_batches();

        let encoded = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded).unwrap();

        assert_eq!(restored.verifier(), verifier_before);
        assert_eq!(restored.first_batch(), first_batch_before);
        assert_eq!(restored.num_batches(), num_batches_before);
        assert_eq!(restored.num_offsets(), 0);
        assert_eq!(restored.first_offset(), 0);
    }

    /// After encode → decode, sign() produces valid signatures that verify() accepts.
    #[test]
    fn msgpack_roundtrip_sign_and_verify() {
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();
        let key_dilution = 10;

        let encoded = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded).unwrap();

        // Sign using restored secrets (from batch subkeys)
        let sig = restored.sign(b"roundtrip msg", 15, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            1,
            5,
            b"roundtrip msg"
        ));
    }

    /// After encode → decode, verifier() returns the correct master public key.
    #[test]
    fn msgpack_roundtrip_verifier() {
        let secrets = OneTimeSignatureSecrets::generate(0, 3);
        let original_verifier = secrets.verifier();

        let encoded = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded).unwrap();

        assert_eq!(restored.verifier(), original_verifier);
    }

    /// After delete_before → encode → decode, the trimmed state is preserved.
    #[test]
    fn msgpack_roundtrip_after_delete_before() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 10);
        let verifier = secrets.verifier();
        let key_dilution = 4;

        // Expand batch 0 into offsets, advance to offset 2
        secrets.delete_before(2, key_dilution);

        let first_batch_before = secrets.first_batch();
        let num_batches_before = secrets.num_batches();
        let num_offsets_before = secrets.num_offsets();
        let first_offset_before = secrets.first_offset();

        let encoded = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded).unwrap();

        assert_eq!(restored.verifier(), verifier);
        assert_eq!(restored.first_batch(), first_batch_before);
        assert_eq!(restored.num_batches(), num_batches_before);
        assert_eq!(restored.num_offsets(), num_offsets_before);
        assert_eq!(restored.first_offset(), first_offset_before);

        // Sign from restored offset subkeys (batch 0, offset 2)
        let sig = restored.sign(b"after delete", 2, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            0,
            2,
            b"after delete"
        ));

        // Sign from restored batch subkeys (batch 2)
        let sig2 = restored.sign(b"batch key", 8, key_dilution);
        assert!(verify_one_time_signature(
            &sig2,
            &verifier,
            2,
            0,
            b"batch key"
        ));
    }

    /// Encoded format has correct msgpack structure (map lengths, key ordering).
    #[test]
    fn encode_ephemeral_subkey_correct_structure() {
        let subkey = EphemeralSubkey {
            pk: [0xAA; 32],
            sk: [0xBB; 64],
            pk_sig_old: [0xCC; 64],
            pk_sig_new: [0xDD; 64],
        };
        let encoded = encode_ephemeral_subkey(&subkey);

        // fixmap(4)
        assert_eq!(encoded[0], 0x84);

        // Verify key ordering by finding each key in sequence
        let mut pos = 1;
        // Key 1: "PK" (0xa2, 'P', 'K')
        assert_eq!(&encoded[pos..pos + 3], &[0xa2, b'P', b'K']);
        pos += 3;
        // bin8(32) = 0xc4, 0x20
        assert_eq!(&encoded[pos..pos + 2], &[0xc4, 32]);
        pos += 2 + 32;

        // Key 2: "PKSig" (0xa5, 'P', 'K', 'S', 'i', 'g')
        assert_eq!(
            &encoded[pos..pos + 6],
            &[0xa5, b'P', b'K', b'S', b'i', b'g']
        );
        pos += 6;
        // bin8(64) = 0xc4, 0x40
        assert_eq!(&encoded[pos..pos + 2], &[0xc4, 64]);
        pos += 2 + 64;

        // Key 3: "SK" (0xa2, 'S', 'K')
        assert_eq!(&encoded[pos..pos + 3], &[0xa2, b'S', b'K']);
        pos += 3;
        assert_eq!(&encoded[pos..pos + 2], &[0xc4, 64]);
        pos += 2 + 64;

        // Key 4: "sig2" (0xa4, 's', 'i', 'g', '2')
        assert_eq!(&encoded[pos..pos + 5], &[0xa4, b's', b'i', b'g', b'2']);
        pos += 5;
        assert_eq!(&encoded[pos..pos + 2], &[0xc4, 64]);
        pos += 2 + 64;

        assert_eq!(pos, encoded.len(), "should have consumed all bytes");
    }

    /// Empty secrets (no batches, no offsets) encode to a minimal map.
    #[test]
    fn msgpack_empty_secrets() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 1);
        let key_dilution = 10;

        // Delete everything
        secrets.delete_before(100, key_dilution);
        assert_eq!(secrets.num_batches(), 0);
        assert_eq!(secrets.num_offsets(), 0);

        let encoded = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded).unwrap();

        assert_eq!(restored.verifier(), secrets.verifier());
        assert_eq!(restored.num_batches(), 0);
        assert_eq!(restored.num_offsets(), 0);
    }

    /// Double roundtrip: encode → decode → encode produces identical bytes.
    #[test]
    fn msgpack_double_roundtrip_deterministic() {
        let secrets = OneTimeSignatureSecrets::generate(3, 5);

        let encoded1 = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded1).unwrap();
        let encoded2 = restored.to_msgpack();

        assert_eq!(
            encoded1, encoded2,
            "double roundtrip should be deterministic"
        );
    }

    /// Double roundtrip with offsets: encode → decode → encode produces identical bytes.
    #[test]
    fn msgpack_double_roundtrip_with_offsets() {
        let mut secrets = OneTimeSignatureSecrets::generate(0, 5);
        let key_dilution = 4;

        // Create some offset subkeys
        secrets.delete_before(2, key_dilution);

        let encoded1 = secrets.to_msgpack();
        let restored = OneTimeSignatureSecrets::from_msgpack(&encoded1).unwrap();
        let encoded2 = restored.to_msgpack();

        assert_eq!(
            encoded1, encoded2,
            "double roundtrip with offsets should be deterministic"
        );
    }

    // ── delete_before on restored secrets ────────────────────────────────

    /// Serialize secrets to msgpack, deserialize, run `delete_before` on the
    /// restored copy, and verify signing still works for remaining keys.
    #[test]
    fn delete_before_on_restored_secrets() {
        let key_dilution = 4u64;
        let secrets = OneTimeSignatureSecrets::generate(0, 5);
        let verifier = secrets.verifier();

        // Serialize and deserialize (round-trip through msgpack).
        let blob = secrets.to_msgpack();
        let mut restored = OneTimeSignatureSecrets::from_msgpack(&blob).unwrap();
        assert!(restored.is_restored());

        // Delete keys before round 8 (batch 2, offset 0).
        restored.delete_before(8, key_dilution);

        // Should be able to sign round 8 (batch 2, offset 0).
        let sig = restored.sign(b"restored signing", 8, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            2,
            0,
            b"restored signing"
        ));

        // Should also be able to sign round 9 (batch 2, offset 1).
        let sig = restored.sign(b"restored signing 2", 9, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            2,
            1,
            b"restored signing 2"
        ));

        // Re-serialize after delete_before and restore again.
        let blob2 = restored.to_msgpack();
        let restored2 = OneTimeSignatureSecrets::from_msgpack(&blob2).unwrap();

        // Should still be able to sign round 10 (batch 2, offset 2).
        let sig = restored2.sign(b"double restored", 10, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            2,
            2,
            b"double restored"
        ));
    }
}
