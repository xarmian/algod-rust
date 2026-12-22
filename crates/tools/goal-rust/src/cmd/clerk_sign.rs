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

//! The LogicSig and multisig helpers of `cmd/goal/clerk.go` that `clerk send`,
//! `clerk sign`, `clerk tealsign` and `clerk multisig` share.

use algo_consensus_crypto::multisig::{multisig_addr_gen, multisig_preimage_from_pks};
use algo_types::{raw_text, Address, LogicSig, MultisigSig};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha512_256};

use crate::go_std;

/// Domain-separation prefix for the LogicSig program hash. Matches Go's
/// `protocol.Program` (`protocol/hash.go`) and `logic.Program.ToBeHashed`
/// (`data/transactions/logic/program.go:28`).
const PROGRAM_PREFIX: &[u8] = b"Program";

/// Domain-separation prefix for `tealsign`'s signed payload. Matches Go's
/// `protocol.ProgramData` (`protocol/hash.go:63`) used by `logic.Msg.ToBeHashed`
/// (`data/transactions/logic/crypto.go:163-165`).
pub const PROGRAM_DATA_PREFIX: &[u8] = b"ProgData";

/// Maximum number of LogicSig arguments. Matches Go's `transactions.EvalMaxArgs`
/// (`data/transactions/transaction.go`).
pub const EVAL_MAX_ARGS: usize = 255;

/// Compute the contract-account address for a program: the SHA-512/256 digest
/// of `"Program" || program`. Mirrors `logic.HashProgram`
/// (`data/transactions/logic/program.go:45`) wrapped as a `basics.Address`.
pub fn program_address(program: &[u8]) -> Address {
    Address(hash_program(program))
}

/// go v5.1's `saltedProgramAuthorizer`: the salt and address a program
/// authorizes from under the `ls` scheme, whose salt makes it an address no
/// Ed25519 key can ever claim.
pub fn salted_program_authorizer(
    program: &[u8],
) -> Result<(algo_types::AddressSalt, Address), String> {
    algo_types::canonical_address_salt(algo_types::SIG_SCHEME_LOGIC_SIG, program).ok_or_else(|| {
        "Could not derive salted address for program: no canonical salt exists for this public key and scheme"
            .to_string()
    })
}

/// go v5.1's `programAuthorizer`: the address a program authorizes from, in
/// whichever of its two forms was asked for.
pub fn program_authorizer(program: &[u8], salted: bool) -> Result<Address, String> {
    if salted {
        salted_program_authorizer(program).map(|(_, addr)| addr)
    } else {
        Ok(program_address(program))
    }
}

/// go v5.1's `authorizeWithProgram`: attach a program and its arguments to
/// `stx`. A program has two account addresses, so which form to use is settled
/// in this order: `--salted` if given, otherwise whichever address the
/// transaction's authorizer already matches, otherwise the legacy program hash,
/// so that uses predating the salted form keep the address they had. The
/// authorizer has to be settled before the program is attached.
pub fn authorize_with_program(
    stx: &mut algo_types::SignedTransaction,
    lsig: algo_types::LogicSig,
    salted: bool,
) -> Result<(), String> {
    let (salt, addr) = salted_program_authorizer(&lsig.logic)?;
    let authorizer = stx.auth_addr.unwrap_or(stx.txn.sender);
    let salted = salted || authorizer == addr;
    if !salted {
        stx.pqsig = None;
        stx.lsig = Some(lsig);
        return Ok(());
    }
    if authorizer != addr {
        return Err(format!(
            "program authorizes {addr}, but the transaction is authorized by {authorizer}"
        ));
    }
    let args: Vec<Option<Vec<u8>>> = lsig
        .args
        .as_ref()
        .map(|a| a.iter().map(|e| e.as_ref().map(|b| b.to_vec())).collect())
        .unwrap_or_default();
    stx.lsig = None;
    stx.pqsig = Some(algo_types::SaltedKeySig {
        scheme: algo_types::SIG_SCHEME_LOGIC_SIG,
        salt,
        public_key: lsig.logic.clone(),
        signature: serde_bytes::ByteBuf::from(algo_codec::encode_logic_sig_args(&args)),
    });
    Ok(())
}

/// `logic.HashProgram(program)` — the raw 32-byte digest of `"Program" ||
/// program`.
pub fn hash_program(program: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512_256::new();
    hasher.update(PROGRAM_PREFIX);
    hasher.update(program);
    hasher.finalize().into()
}

/// go's `getB64Args` (clerk.go) as a LogicSig holds them: none for none.
pub fn parse_arg_b64(args: &[String]) -> Result<Option<Vec<Option<ByteBuf>>>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    args.iter()
        .enumerate()
        .map(|(i, arg)| {
            go_std::base64_decode(arg)
                .map(|bytes| Some(ByteBuf::from(bytes)))
                .map_err(|e| format!("arg[{i}] decode error: {e}"))
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// go's `lsigFromArgs` (clerk.go): the LogicSig in `file`, its arguments those
/// of `--argb64`. `None` when it has no program, go's "no LogicSig".
///
/// go's `protocol.Decode` is the strict msgp-generated decoder (unknown keys,
/// the required `v`/`thr`/`subsig` of a multisig...), its error go's text with
/// msgp's context path (`... at Subsigs/0 at Msig`, #2404).
pub fn lsig_from_file(file: &str, arg_b64: &[String]) -> Result<Option<LogicSig>, String> {
    let bytes = go_std::read_file(file).map_err(|e| format!("{file}: read failed, {e}"))?;
    let go = algo_codec::decode_logicsig_go(&bytes)
        .map_err(|e| format!("{file}: decode failed, {}", raw_text::encode(&e.text())))?;
    let args = parse_arg_b64(arg_b64)?;
    if go.logic_nil {
        return Ok(None);
    }
    Ok(Some(LogicSig {
        args,
        ..go.into_logicsig()
    }))
}

/// The result of parsing `--msig-params`: the blank multisig preimage to attach
/// to the transaction plus the derived multisig address (the AuthAddr for a
/// rekeyed sender).
#[derive(Debug)]
pub struct MsigPreimage {
    /// The `MultisigSig` with public keys populated and all sigs blank.
    pub msig: MultisigSig,
    /// The 1-version multisig address derived from `(threshold, pks)`.
    pub address: Address,
}

/// Parse `--msig-params`, `"<threshold> <addr1> <addr2> ..."`, as go's `sendCmd`
/// does (clerk.go).
pub fn parse_msig_params(params: &str) -> Result<MsigPreimage, String> {
    let parse_error = |e: &str| format!("Multisig information parsing error: {e}");
    let params: Vec<&str> = params.split(' ').collect();
    let [threshold, addrs @ ..] = params.as_slice() else {
        unreachable!("split gives at least one part")
    };
    if addrs.len() < 2 {
        return Err(parse_error(
            "Not enough arguments to create the multisig address.\n\
             Please make sure to specify the threshold and at least 2 addresses\n",
        ));
    }
    // go's `strconv.ParseUint(params[0], 10, 8)` takes digits only, no `+`
    let threshold = Some(threshold)
        .filter(|t| t.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|t| t.parse::<u8>().ok())
        .filter(|t| *t != 0)
        .ok_or_else(|| {
            parse_error("Failed to parse the threshold. Make sure it's a number between 1 and 255")
        })?;
    let pks = addrs
        .iter()
        .map(|addr| {
            go_std::unmarshal_address(addr)
                .map(|a| a.0)
                .map_err(|e| format!("Cannot decode address: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let address = multisig_addr_gen(1, threshold, &pks).map_err(|e| parse_error(&e.to_string()))?;
    Ok(MsigPreimage {
        msig: multisig_preimage_from_pks(1, threshold, &pks),
        address,
    })
}

/// Build the domain-separated payload that `tealsign` signs: `"ProgData" ||
/// program_hash || data`. Mirrors `logic.Msg.ToBeHashed` (crypto.go:163-165)
/// wrapped by `crypto.HashRep` (the ed25519 message is signed verbatim — no
/// pre-hash — by `SignatureSecrets.Sign` → `SignBytes(HashRep(msg))`).
pub fn tealsign_payload(program_hash: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(PROGRAM_DATA_PREFIX.len() + 32 + data.len());
    payload.extend_from_slice(PROGRAM_DATA_PREFIX);
    payload.extend_from_slice(program_hash);
    payload.extend_from_slice(data);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Port of go `cmd/goal` `TestAuthorizeWithProgram` (`clerk_test.go`).
    #[test]
    fn authorize_with_program_picks_the_form_like_go() {
        use algo_types::{Address, LogicSig, SignedTransaction, SIG_SCHEME_LOGIC_SIG};
        let program = vec![0x06u8, 0x81, 0x01]; // #pragma version 6; int 1
        let lsig = LogicSig {
            logic: serde_bytes::ByteBuf::from(program.clone()),
            args: Some(vec![Some(serde_bytes::ByteBuf::from(b"arg".to_vec()))]),
            ..LogicSig::default()
        };
        let legacy_addr = program_address(&program);
        let (salted_salt, salted_addr) = salted_program_authorizer(&program).unwrap();
        assert_ne!(legacy_addr, salted_addr);
        assert!(salted_addr.is_off_ed25519_curve());
        let with_sender = |sender: Address, auth: Option<Address>| {
            let mut s = SignedTransaction::default();
            s.txn.sender = sender;
            s.auth_addr = auth;
            s
        };

        // Without the flag, a program authorizes from its hash, as it always has.
        let mut legacy = with_sender(legacy_addr, None);
        authorize_with_program(&mut legacy, lsig.clone(), false).unwrap();
        assert_eq!(legacy.lsig.as_ref(), Some(&lsig));
        assert!(legacy.pqsig.is_none());

        // The flag moves it to the salted form, which carries the args in
        // place of signature bytes.
        let mut salted = with_sender(salted_addr, None);
        authorize_with_program(&mut salted, lsig.clone(), true).unwrap();
        assert!(salted.lsig.is_none());
        let sk = salted.pqsig.clone().expect("SKsig set");
        assert_eq!(sk.scheme, SIG_SCHEME_LOGIC_SIG);
        assert_eq!(sk.salt, salted_salt);
        assert_eq!(sk.public_key.as_ref(), program.as_slice());
        let decoded = algo_codec::decode_logic_sig_args(&sk.signature).unwrap();
        assert_eq!(decoded, vec![Some(b"arg".to_vec())]);

        // A sender that is already the salted address picks that form alone.
        let mut inferred = with_sender(salted_addr, None);
        authorize_with_program(&mut inferred, lsig.clone(), false).unwrap();
        assert_eq!(inferred.pqsig, salted.pqsig);

        // Rekeying names the authorizer somewhere other than the sender, and
        // that is what the form is read from.
        let mut rekeyed = with_sender(Address([1u8; 32]), Some(salted_addr));
        authorize_with_program(&mut rekeyed, lsig.clone(), false).unwrap();
        assert_eq!(rekeyed.pqsig, salted.pqsig);

        // go's reportErrorf: --salted with an authorizer that is not the
        // salted address.
        let mut wrong = with_sender(legacy_addr, None);
        let err = authorize_with_program(&mut wrong, lsig, true).unwrap_err();
        assert_eq!(
            err,
            format!("program authorizes {salted_addr}, but the transaction is authorized by {legacy_addr}")
        );
    }

    #[test]
    fn hash_program_matches_program_prefix_digest() {
        // HashProgram(program) = SHA512/256("Program" || program).
        let program = [0x01u8, 0x20, 0x01, 0x01]; // #pragma version 1; int 1 -ish bytes
        let mut hasher = Sha512_256::new();
        hasher.update(b"Program");
        hasher.update(program);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(hash_program(&program), expected);
        assert_eq!(program_address(&program).0, expected);
    }

    #[test]
    fn tealsign_payload_layout() {
        let prog_hash = [0xABu8; 32];
        let data = [0x10u8, 0x11, 0x12];
        let payload = tealsign_payload(&prog_hash, &data);
        assert_eq!(&payload[..8], b"ProgData");
        assert_eq!(&payload[8..40], &prog_hash);
        assert_eq!(&payload[40..], &data);
    }
}
