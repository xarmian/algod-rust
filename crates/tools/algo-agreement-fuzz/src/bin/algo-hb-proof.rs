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

//! `algo-hb-proof` — sign a heartbeat proof with a go-algorand participation
//! key file (issue #2698 item 6).
//!
//! go's heartbeat service (`heartbeat/service.go` `prepareHeartbeat`) signs
//! the block seed of the heartbeat's first-valid round with the account's
//! one-time-signature key for the identifier of its last-valid round. The
//! mixed-cluster workload needs that proof to build a *valid* heartbeat
//! grouped with an application call (go v5.1.1 `AllowGroupedHeartbeats`),
//! which neither `goal` nor go's service produces. This prints, as JSON, the
//! proof plus the fields the heartbeat must carry (`HbAddress`, `HbVoteID`,
//! `HbKeyDilution`) and the accepting LogicSig its sender is; the workload
//! assembles, groups and submits the transaction.
//!
//! ```text
//! algo-hb-proof --partkey ops/mixed-cluster/netroot/Wallet1.0.30000.partkey \
//!     --last-valid 1234 --seed-b64 <block seed of the first-valid round>
//! ```
//!
//! The partkey file is opened read-only; the node holding the same key is
//! unaffected.

use std::path::PathBuf;

use algo_consensus_crypto::OneTimeSignatureSecrets;
use algo_ledger::erasable_db::ErasableDb;
use algo_ledger::heartbeat_builder::{accepting_program, accepting_sender, sign_heartbeat_proof};
use algo_ledger::participation::restore::restore_participation;
use algo_types::Address;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use clap::Parser;

#[derive(Parser, Debug)]
#[command(about = "Sign a heartbeat proof with a go-algorand participation key file (issue #2698)")]
struct Cli {
    /// go-algorand `.partkey` file (ParticipationAccount schema).
    #[arg(long)]
    partkey: PathBuf,
    /// The heartbeat's last-valid round: the proof uses its one-time identifier.
    #[arg(long)]
    last_valid: u64,
    /// Block seed of the heartbeat's first-valid round, base64 (32 bytes).
    #[arg(long)]
    seed_b64: String,
}

/// The JSON the workload reads: every byte string base64.
fn proof_json(
    address: Address,
    voting: &OneTimeSignatureSecrets,
    key_dilution: u64,
    last_valid: u64,
    seed: &[u8; 32],
) -> Result<serde_json::Value> {
    if key_dilution == 0 {
        return Err(anyhow!("participation key has key dilution 0"));
    }
    let proof = sign_heartbeat_proof(voting, last_valid, key_dilution, seed);
    Ok(serde_json::json!({
        "address": address.to_string(),
        "address_b64": B64.encode(address.0),
        "vote_id_b64": B64.encode(voting.verifier()),
        "key_dilution": key_dilution,
        "last_valid": last_valid,
        "seed_b64": B64.encode(seed),
        "proof": {
            "s": B64.encode(proof.sig),
            "p": B64.encode(proof.pk),
            "p2": B64.encode(proof.pk2),
            "p1s": B64.encode(proof.pk1_sig),
            "p2s": B64.encode(proof.pk2_sig),
        },
        "sender_b64": B64.encode(accepting_sender().0),
        "lsig_program_b64": B64.encode(accepting_program()),
    }))
}

fn parse_seed(seed_b64: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(seed_b64.trim())
        .context("--seed-b64 is not base64")?;
    raw.as_slice()
        .try_into()
        .map_err(|_| anyhow!("--seed-b64 decodes to {} bytes, want 32", raw.len()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let seed = parse_seed(&cli.seed_b64)?;
    let db = ErasableDb::open_read_only(&cli.partkey)
        .with_context(|| format!("opening partkey {}", cli.partkey.display()))?;
    let part = restore_participation(&db).context("restoring participation key")?;
    if cli.last_valid < part.first_valid.0 || cli.last_valid > part.last_valid.0 {
        return Err(anyhow!(
            "last-valid {} is outside the key's validity [{}, {}]",
            cli.last_valid,
            part.first_valid.0,
            part.last_valid.0
        ));
    }
    let out = proof_json(
        part.parent,
        &part.voting,
        part.key_dilution,
        cli.last_valid,
        &seed,
    )?;
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_consensus_crypto::{
        one_time_id_for_round, verify_one_time_signature, OneTimeSignature,
    };

    fn b64_array<const N: usize>(v: &serde_json::Value) -> [u8; N] {
        B64.decode(v.as_str().expect("string"))
            .expect("base64")
            .try_into()
            .expect("length")
    }

    fn secrets(key_dilution: u64) -> OneTimeSignatureSecrets {
        let first = one_time_id_for_round(0, key_dilution);
        let last = one_time_id_for_round(2000, key_dilution);
        OneTimeSignatureSecrets::generate(first.batch, last.batch - first.batch + 1)
    }

    fn ots_of(proof: &serde_json::Value) -> OneTimeSignature {
        OneTimeSignature {
            sig: b64_array(&proof["s"]),
            pk: b64_array(&proof["p"]),
            pk_sig_old: [0u8; 64],
            pk2: b64_array(&proof["p2"]),
            pk1_sig: b64_array(&proof["p1s"]),
            pk2_sig: b64_array(&proof["p2s"]),
        }
    }

    #[test]
    fn the_proof_verifies_against_the_vote_id_for_the_last_valid_identifier() {
        let voting = secrets(10);
        let seed = [0x5au8; 32];
        let out = proof_json(Address([7u8; 32]), &voting, 10, 1234, &seed).unwrap();
        let vote_id: [u8; 32] = b64_array(&out["vote_id_b64"]);
        assert_eq!(vote_id, voting.verifier());
        let id = one_time_id_for_round(1234, 10);
        let mut msg = b"SD".to_vec();
        msg.extend_from_slice(&seed);
        let ots = ots_of(&out["proof"]);
        assert!(verify_one_time_signature(
            &ots, &vote_id, id.batch, id.offset, &msg
        ));
        // Another round's identifier or another seed does not verify.
        let other = one_time_id_for_round(1235, 10);
        assert!(!verify_one_time_signature(
            &ots,
            &vote_id,
            other.batch,
            other.offset,
            &msg
        ));
        let mut wrong = b"SD".to_vec();
        wrong.extend_from_slice(&[0x5bu8; 32]);
        assert!(!verify_one_time_signature(
            &ots, &vote_id, id.batch, id.offset, &wrong
        ));
    }

    #[test]
    fn the_output_carries_the_heartbeat_fields_and_the_accepting_lsig() {
        let voting = secrets(10);
        let out = proof_json(Address([7u8; 32]), &voting, 10, 99, &[1u8; 32]).unwrap();
        assert_eq!(out["address"], Address([7u8; 32]).to_string());
        assert_eq!(out["key_dilution"], 10);
        assert_eq!(out["last_valid"], 99);
        let sender: [u8; 32] = b64_array(&out["sender_b64"]);
        assert_eq!(sender, accepting_sender().0);
        let program = B64
            .decode(out["lsig_program_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(program, accepting_program());
    }

    #[test]
    fn zero_key_dilution_is_refused() {
        assert!(proof_json(Address([7u8; 32]), &secrets(10), 0, 99, &[1u8; 32]).is_err());
    }

    #[test]
    fn the_seed_must_be_32_base64_bytes() {
        assert_eq!(parse_seed(&B64.encode([3u8; 32])).unwrap(), [3u8; 32]);
        assert!(parse_seed(&B64.encode([3u8; 31])).is_err());
        assert!(parse_seed("not base64!").is_err());
    }
}
