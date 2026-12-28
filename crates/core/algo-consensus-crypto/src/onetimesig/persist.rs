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

//! Row-oriented persistent storage of [`OneTimeSignatureSecrets`]: one row per
//! ephemeral subkey plus a header with the fixed fields and the row counts
//! (go `crypto/onetimesigpersist.go`).

use super::*;
use zeroize::Zeroizing;

/// One ephemeral subkey as a row: its absolute batch number (batch subkeys)
/// or offset (offset subkeys), and its msgpack encoding (go `KeyedSubkey`).
pub struct KeyedSubkey {
    pub index: u64,
    pub key: Zeroizing<Vec<u8>>,
}

/// The stored description of a row-oriented key (go
/// `OneTimeSignatureSecretsHeader`). Batch rows cover
/// `[first_batch, first_batch + batch_count)`, offset rows
/// `[first_offset, first_offset + offset_count)` of batch `first_batch - 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VotingHeader {
    pub verifier: [u8; 32],
    pub first_batch: u64,
    pub batch_count: u64,
    pub first_offset: u64,
    pub offset_count: u64,
    pub offsets_pk2: [u8; 32],
    pub offsets_pk2_sig: [u8; 64],
}

impl Default for VotingHeader {
    fn default() -> Self {
        VotingHeader {
            verifier: [0; 32],
            first_batch: 0,
            batch_count: 0,
            first_offset: 0,
            offset_count: 0,
            offsets_pk2: [0; 32],
            offsets_pk2_sig: [0; 64],
        }
    }
}

impl VotingHeader {
    /// No subkeys left.
    pub fn exhausted(&self) -> bool {
        self.batch_count == 0 && self.offset_count == 0
    }

    /// go `protocol.Encode`: a map in key order without the zero fields.
    pub fn to_msgpack(&self) -> Vec<u8> {
        let mut fields = 0u8;
        let mut body = Vec::new();
        let mut uint = |body: &mut Vec<u8>, key: &str, v: u64| {
            if v != 0 {
                write_fixstr(body, key);
                rmp::encode::write_uint(body, v).expect("writing to a Vec");
                fields += 1;
            }
        };
        uint(&mut body, "fb", self.first_batch);
        uint(&mut body, "fo", self.first_offset);
        uint(&mut body, "nb", self.batch_count);
        uint(&mut body, "no", self.offset_count);
        for (key, bytes) in [
            ("pk", &self.verifier[..]),
            ("pk2", &self.offsets_pk2[..]),
            ("pk2sig", &self.offsets_pk2_sig[..]),
        ] {
            if bytes.iter().any(|&b| b != 0) {
                write_fixstr(&mut body, key);
                rmp::encode::write_bin(&mut body, bytes).expect("writing to a Vec");
                fields += 1;
            }
        }
        let mut out = vec![0x80 | fields];
        out.extend_from_slice(&body);
        out
    }

    /// Decode as go's generated `UnmarshalMsg` does.
    pub fn from_msgpack(data: &[u8]) -> Result<Self, String> {
        const GO_TYPE: &str = "crypto.OneTimeSignatureSecretsHeader";
        let (header, _) = crate::msgp::decode(data, Self::default(), |rd, h| {
            let mut keys = struct_keys_with(rd, h, Self::default, GO_TYPE)?;
            while let Some(key) = keys.next(rd)? {
                match key {
                    b"pk" => read_fixed_bytes_into_go_compat(rd, &mut h.verifier)?,
                    b"fb" => h.first_batch = read_u64(rd)?,
                    b"nb" => h.batch_count = read_u64(rd)?,
                    b"fo" => h.first_offset = read_u64(rd)?,
                    b"no" => h.offset_count = read_u64(rd)?,
                    b"pk2" => read_fixed_bytes_into_go_compat(rd, &mut h.offsets_pk2)?,
                    b"pk2sig" => read_fixed_bytes_into_go_compat(rd, &mut h.offsets_pk2_sig)?,
                    other => return Err(no_matching_field_error(other)),
                }
            }
            Ok(())
        })?;
        Ok(header)
    }
}

fn encode_rows(first: u64, keys: &[EphemeralSubkey]) -> Vec<KeyedSubkey> {
    keys.iter()
        .zip(first..)
        .map(|(key, index)| KeyedSubkey {
            index,
            key: Zeroizing::new(encode_ephemeral_subkey(key)),
        })
        .collect()
}

/// The inverse of `encode_rows`: the rows must be contiguous from `first`.
fn decode_rows(
    what: &str,
    first: u64,
    rows: &[KeyedSubkey],
) -> Result<Vec<EphemeralSubkey>, String> {
    let mut keys = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let want = first.wrapping_add(i as u64);
        if row.index != want {
            return Err(format!(
                "OneTimeSignatureSecretsFromRows: {what} row {i} has index {}, expected {want}",
                row.index
            ));
        }
        let (key, _) = crate::msgp::decode(&row.key, EphemeralSubkey::zero(), |rd, k| {
            decode_ephemeral_subkey(rd, k)
        })
        .map_err(|e| {
            format!(
                "OneTimeSignatureSecretsFromRows: {what} row {i} (index {}) failed to decode: {e}",
                row.index
            )
        })?;
        keys.push(key);
    }
    Ok(keys)
}

impl OneTimeSignatureSecrets {
    /// The header describing these secrets.
    pub fn header(&self) -> VotingHeader {
        VotingHeader {
            verifier: self.verifier(),
            first_batch: self.first_batch,
            batch_count: self.batches.len() as u64,
            first_offset: self.first_offset,
            offset_count: self.offsets.len() as u64,
            offsets_pk2: self.offsets_pk2,
            offsets_pk2_sig: self.offsets_pk2_sig,
        }
    }

    /// The batch subkeys as rows, indexed from `first_batch`.
    pub fn encoded_batches(&self) -> Vec<KeyedSubkey> {
        encode_rows(self.first_batch, &self.batches)
    }

    /// The offset subkeys as rows, indexed from `first_offset`.
    pub fn encoded_offsets(&self) -> Vec<KeyedSubkey> {
        encode_rows(self.first_offset, &self.offsets)
    }

    /// Reassemble secrets from a header and its rows in index order
    /// (go `OneTimeSignatureSecretsFromRows`).
    pub fn from_rows(
        header: &VotingHeader,
        batches: &[KeyedSubkey],
        offsets: &[KeyedSubkey],
    ) -> Result<Self, String> {
        for (what, got, want) in [
            ("batch", batches.len(), header.batch_count),
            ("offset", offsets.len(), header.offset_count),
        ] {
            if got as u64 != want {
                return Err(format!(
                    "OneTimeSignatureSecretsFromRows: {got} {what} subkey rows, header expects \
                     {want}: missing or extra rows"
                ));
            }
        }
        if header.offset_count > 0 && header.first_batch == 0 {
            return Err(
                "OneTimeSignatureSecretsFromRows: offset subkeys present but no batch has been \
                 expanded (FirstBatch is 0)"
                    .to_string(),
            );
        }
        let mut secrets = Self::restored_zero();
        secrets.restored_verifier = Some(header.verifier);
        secrets.first_batch = header.first_batch;
        secrets.first_offset = header.first_offset;
        secrets.offsets_pk2 = header.offsets_pk2;
        secrets.offsets_pk2_sig = header.offsets_pk2_sig;
        secrets.batches = decode_rows("batch", header.first_batch, batches)?;
        secrets.offsets = decode_rows("offset", header.first_offset, offsets)?;
        Ok(secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DILUTION: u64 = 8;

    fn reassemble(s: &OneTimeSignatureSecrets) -> OneTimeSignatureSecrets {
        let header = VotingHeader::from_msgpack(&s.header().to_msgpack()).unwrap();
        assert_eq!(header, s.header());
        OneTimeSignatureSecrets::from_rows(&header, &s.encoded_batches(), &s.encoded_offsets())
            .unwrap()
    }

    fn rows(keys: &[KeyedSubkey]) -> Vec<KeyedSubkey> {
        keys.iter()
            .map(|k| KeyedSubkey {
                index: k.index,
                key: k.key.clone(),
            })
            .collect()
    }

    /// go `TestHeaderRoundTrip`: a key through its life, reassembled from the
    /// header and rows at every step and still signing.
    #[test]
    fn header_and_rows_round_trip_through_a_keys_life() {
        let mut s = OneTimeSignatureSecrets::generate(0, 6);
        let verifier = s.verifier();
        let header = s.header();
        assert_eq!((header.batch_count, header.offset_count), (6, 0));
        assert!(!header.exhausted());
        assert_eq!(reassemble(&s).to_msgpack(), s.to_msgpack());

        for round in (0..4 * DILUTION).step_by(3) {
            let (batch, offset) = (round / DILUTION, round % DILUTION);
            s.delete_before(round, DILUTION);
            let header = s.header();
            assert_eq!(header.first_batch - 1, batch, "round {round}");

            let restored = reassemble(&s);
            assert_eq!(restored.verifier(), verifier);
            let signature = restored.sign(b"message", round, DILUTION);
            assert!(
                verify_one_time_signature(&signature, &verifier, batch, offset, b"message"),
                "round {round}"
            );
            assert_eq!(restored.to_msgpack(), s.to_msgpack());
        }

        s.delete_before(50 * DILUTION, DILUTION);
        let header = s.header();
        assert!(header.exhausted());
        let mut restored = reassemble(&s);
        assert_eq!((restored.num_batches(), restored.num_offsets()), (0, 0));
        // A later deletion does not move an exhausted key's first batch.
        restored.delete_before(200 * DILUTION, DILUTION);
        assert_eq!(restored.first_batch(), header.first_batch);
    }

    /// go `TestFromRowsValidation`.
    #[test]
    fn rows_that_disagree_with_the_header_are_refused() {
        let mut s = OneTimeSignatureSecrets::generate(0, 10);
        s.delete_before(2 * 16 + 3, 16);
        let header = s.header();
        let (batches, offsets) = (s.encoded_batches(), s.encoded_offsets());
        assert!(!batches.is_empty() && !offsets.is_empty());
        let error = |header: &VotingHeader, b: &[KeyedSubkey], o: &[KeyedSubkey]| {
            OneTimeSignatureSecrets::from_rows(header, b, o)
                .err()
                .expect("refused")
        };
        assert!(OneTimeSignatureSecrets::from_rows(&header, &batches, &offsets).is_ok());

        assert!(error(&header, &batches[1..], &offsets).contains("missing or extra rows"));
        assert!(error(&header, &batches, &offsets[..offsets.len() - 1])
            .contains("missing or extra rows"));

        let mut gapped = rows(&batches);
        gapped[1].index += 1;
        assert!(error(&header, &gapped, &offsets).contains("batch row"));

        let mut shifted = rows(&offsets);
        shifted.iter_mut().for_each(|row| row.index += 1);
        assert!(error(&header, &batches, &shifted).contains("offset row"));

        let mut corrupt = rows(&batches);
        corrupt[0].key = Zeroizing::new(vec![0xff, 0x00, 0x01]);
        assert!(error(&header, &corrupt, &offsets).contains("failed to decode"));

        let no_batch = VotingHeader {
            first_batch: 0,
            ..header
        };
        assert!(error(&no_batch, &batches, &offsets).contains("FirstBatch is 0"));
    }
}
