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

//! `account.StateProofKeys`, the body of `POST /v2/participation/{id}`.

use algo_codec::go_codec_json::{Field, Ty};
use algo_codec::go_codec_msgpack::{Decoder, GoVal};
use algo_consensus_crypto::merklesig::{
    FalconSigner, FALCON_DET1024_PRIVKEY_SIZE, FALCON_DET1024_PUBKEY_SIZE,
};

/// go `account.StateProofKeys`: `[]merklesignature.KeyRoundPair`.
const STATE_PROOF_KEYS: Ty = Ty::Slice(
    &Ty::Struct(&[
        Field("rnd", Ty::U64),
        Field(
            "key",
            Ty::Ptr(&Ty::Struct(&[
                Field("pk", Ty::ByteArray(FALCON_DET1024_PUBKEY_SIZE)),
                Field("sk", Ty::ByteArray(FALCON_DET1024_PRIVKEY_SIZE)),
            ])),
        ),
    ]),
    "account.StateProofKeys",
);

/// go's `account.StateProofKeys`: each round with its key, `None` where go is
/// left with a nil pointer.
pub type StateProofKeys = Vec<(u64, Option<FalconSigner>)>;

/// Decode state proof keys as go's `AppendKeys` handler does: go-codec's
/// reflection decoder (`protocol.NewDecoder(body).Decode(&keys)`), not the
/// generated `UnmarshalMsg`. What follows the value is not looked at. A key is
/// `None` where go is left with a nil pointer; the error is go's text.
pub fn decode_state_proof_keys(body: &[u8]) -> Result<StateProofKeys, String> {
    let keys = Decoder::new(body)
        .decode(&STATE_PROOF_KEYS)
        .map_err(|e| String::from_utf8_lossy(&e.to_bytes()).into_owned())?;
    let GoVal::Slice(pairs) = keys else {
        unreachable!("a slice type");
    };
    Ok(pairs.elems().iter().map(pair).collect())
}

fn pair(v: &GoVal) -> (u64, Option<FalconSigner>) {
    let GoVal::Struct(fields) = v else {
        unreachable!("a struct type");
    };
    let [GoVal::Uint(round), GoVal::Ptr(key)] = &fields[..] else {
        unreachable!("the fields of a KeyRoundPair");
    };
    (*round, key.as_deref().map(signer))
}

fn signer(v: &GoVal) -> FalconSigner {
    let GoVal::Struct(fields) = v else {
        unreachable!("a struct type");
    };
    let [GoVal::Array(pk), GoVal::Array(sk)] = &fields[..] else {
        unreachable!("the fields of a Falcon1024Signer");
    };
    let mut signer = FalconSigner::default();
    signer.pk.copy_from_slice(pk);
    signer.sk.copy_from_slice(sk);
    signer
}
