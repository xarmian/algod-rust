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

//! The node's priority scheme (go `node/netprio.go`): what
//! [`algo_network::net_prio`] needs from the ledger and the participation keys.
//!
//! Set on the WebSocket network only, as go does (`node/node.go`): neither the
//! P2P network nor a hybrid node has one.

use std::path::Path;
use std::sync::{Arc, Mutex};

use algo_agreement::{effective_key_dilution, LedgerReader};
use algo_consensus_crypto::{one_time_id_for_round, verify_one_time_signature};
use algo_ledger::participation::{Participation, ParticipationStore};
use algo_network::net_prio::{
    NetPrioResponse, NetPrioResponseSigned, NetPrioScheme, NET_PRIO_CHALLENGE_SIZE,
};
use algo_types::{Address, Round};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use tracing::warn;

/// The round whose balances a response is weighed by is this much before the
/// round whose key signs it, so that the key is not deleted meanwhile.
const VOTE_ROUND_LEAD: u64 = 2;

/// Challenges peers and answers their challenges with the stake in `ledger`.
pub struct NodePrioScheme<L> {
    ledger: L,
    /// The keys to answer with; `None` answers nothing.
    keys: Option<Mutex<ParticipationStore>>,
}

impl<L: LedgerReader> NodePrioScheme<L> {
    /// A scheme that only verifies: for a node without participation keys, or
    /// one whose `AnnounceParticipationKey` is off.
    pub fn verify_only(ledger: L) -> Self {
        Self { ledger, keys: None }
    }

    pub fn with_keys(ledger: L, keys: ParticipationStore) -> Self {
        Self {
            ledger,
            keys: Some(Mutex::new(keys)),
        }
    }

    /// go `node.ledger.LastRound()`.
    fn last_round(&self) -> Round {
        self.ledger.next_round().sub_saturate(1)
    }

    /// The key valid at `vote_round` of the account with the most stake at
    /// `latest`, and nothing if no account has any.
    fn heaviest_key(&self, latest: Round, vote_round: Round) -> Option<Participation> {
        let store = self.keys.as_ref()?.lock().ok()?;
        let records = match store.get_all() {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "reading the participation keys for a priority response failed");
                return None;
            }
        };
        let mut heaviest = None;
        let mut max_weight = 0;
        for record in records {
            if vote_round < record.first_valid || record.last_valid < vote_round {
                continue;
            }
            let Ok(account) = self.ledger.lookup_agreement(latest, &record.account) else {
                continue;
            };
            if account.micro_algos <= max_weight {
                continue;
            }
            match store.get_for_round(&record.participation_id, vote_round) {
                Ok(Some(key)) => {
                    max_weight = account.micro_algos;
                    heaviest = Some(key);
                }
                // go's `accountManager.Keys` leaves a key without secrets out
                Ok(None) => {}
                Err(error) => warn!(%error, "loading the secrets of a participation key failed"),
            }
        }
        heaviest
    }
}

impl NodePrioScheme<algo_ledger::AgreementLedgerBridge> {
    /// The scheme of a node with the participation keys at `partkey_path`.
    /// `announce` is `AnnounceParticipationKey`.
    pub fn open(
        ledger: algo_ledger::AgreementLedgerBridge,
        partkey_path: &Path,
        announce: bool,
    ) -> Arc<dyn NetPrioScheme> {
        if !announce {
            return Arc::new(Self::verify_only(ledger));
        }
        match ParticipationStore::open(partkey_path) {
            Ok(keys) => Arc::new(Self::with_keys(ledger, keys)),
            Err(error) => {
                warn!(
                    path = %partkey_path.display(), %error,
                    "cannot open the participation keys; priority challenges stay unanswered"
                );
                Arc::new(Self::verify_only(ledger))
            }
        }
    }
}

impl<L: LedgerReader + Send + Sync> NetPrioScheme for NodePrioScheme<L> {
    fn new_prio_challenge(&self) -> String {
        BASE64.encode(rand::random::<[u8; NET_PRIO_CHALLENGE_SIZE]>())
    }

    fn make_prio_response(&self, challenge: &str) -> Option<Vec<u8>> {
        let latest = self.last_round();
        let params = self.ledger.consensus_params(latest).ok()?;
        let vote_round = Round(latest.0 + VOTE_ROUND_LEAD);
        let key = self.heaviest_key(latest, vote_round)?;
        let key_dilution = effective_key_dilution(key.key_dilution, params.default_key_dilution);
        let response = NetPrioResponse {
            nonce: challenge.to_string(),
        };
        let mut signed = NetPrioResponseSigned {
            round: vote_round,
            sender: key.parent,
            ..Default::default()
        };
        // go sends the response without a signature when the key is used up
        let message = response.signed_bytes();
        match key.voting.try_sign(&message, vote_round.0, key_dilution) {
            Some(sig) => signed.sig = sig,
            None => warn!(account = %key.parent, "no voting key left for a priority response"),
        }
        signed.response = response;
        Some(signed.encode())
    }

    fn verify_prio_response(&self, challenge: &str, response: &[u8]) -> Result<Address, String> {
        let signed = NetPrioResponseSigned::decode(response).map_err(|e| e.to_string())?;
        if signed.response.nonce != challenge {
            return Err("challenge/response mismatch".to_string());
        }
        let balance_round = signed.round.sub_saturate(VOTE_ROUND_LEAD);
        let params = self
            .ledger
            .consensus_params(balance_round)
            .map_err(|e| e.to_string())?;
        let account = self
            .ledger
            .lookup_agreement(balance_round, &signed.sender)
            .map_err(|e| e.to_string())?;
        let id = one_time_id_for_round(
            signed.round.0,
            effective_key_dilution(account.vote_key_dilution, params.default_key_dilution),
        );
        let message = signed.response.signed_bytes();
        if !verify_one_time_signature(&signed.sig, &account.vote_id, id.batch, id.offset, &message)
        {
            return Err("signature verification failure".to_string());
        }
        Ok(signed.sender)
    }

    fn get_prio_weight(&self, addr: &Address) -> u64 {
        self.ledger
            .lookup_agreement(self.last_round(), addr)
            .map_or(0, |account| account.micro_algos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_agreement::stubs::StubLedger;
    use algo_agreement::OnlineAccountData;
    use algo_consensus_crypto::{OneTimeSignatureSecrets, VrfKeypair};
    use algo_types::consensus::{consensus_params_for_version, CONSENSUS_CURRENT_VERSION};
    use serde_json::Value;

    /// What go v5.1.2's node answered and accepted (`tools/net-prio-oracle`).
    fn oracle() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/net_prio/oracle.json")).unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    fn address(value: &Value) -> Address {
        Address(bytes(value).try_into().unwrap())
    }

    /// The oracle's ledger: its accounts at round 0, the latest.
    fn ledger(oracle: &Value) -> StubLedger {
        let params = consensus_params_for_version(CONSENSUS_CURRENT_VERSION).unwrap();
        let mut ledger = StubLedger::new(params, Round(1));
        // the ledger answers an unknown account with empty data
        let empty = OnlineAccountData::default();
        ledger.set_account(Round(0), Address([0; 32]), empty);
        for account in oracle["accounts"].as_array().unwrap() {
            let data = OnlineAccountData {
                micro_algos: account["micro_algos"].as_u64().unwrap(),
                vote_id: bytes(&account["vote_id"]).try_into().unwrap(),
                vote_key_dilution: account["key_dilution"].as_u64().unwrap(),
                ..Default::default()
            };
            ledger.set_account(Round(0), address(&account["addr"]), data);
        }
        ledger
    }

    fn key(account: &Value, last_valid: u64) -> Participation {
        Participation {
            parent: address(&account["addr"]),
            vrf: VrfKeypair::from_seed([account["key_dilution"].as_u64().unwrap() as u8; 32]),
            voting: OneTimeSignatureSecrets::from_msgpack(&bytes(&account["voting"])).unwrap(),
            first_valid: Round(0),
            last_valid: Round(last_valid),
            key_dilution: account["key_dilution"].as_u64().unwrap(),
            state_proof_secrets: None,
        }
    }

    fn keys<'a>(accounts: impl IntoIterator<Item = &'a Value>) -> ParticipationStore {
        let store = ParticipationStore::open_in_memory().unwrap();
        for account in accounts {
            store.insert(&key(account, 100)).unwrap();
        }
        store
    }

    /// The same keys and challenge give the bytes go sent, which go's own node
    /// accepts (the oracle's case `made`).
    #[test]
    fn the_response_is_the_one_go_makes() {
        let oracle = oracle();
        let accounts = oracle["accounts"].as_array().unwrap();
        let scheme = NodePrioScheme::with_keys(ledger(&oracle), keys(accounts));
        let challenge = oracle["challenge"].as_str().unwrap();
        let made = scheme.make_prio_response(challenge).unwrap();
        assert_eq!(hex::encode(&made), oracle["made"].as_str().unwrap());
        assert_eq!(oracle["verify"][0]["response"], oracle["made"]);
        assert_ne!(oracle["verify"][0]["addr"], "");
    }

    #[test]
    fn responses_are_judged_as_go_judges_them() {
        let oracle = oracle();
        let scheme = NodePrioScheme::verify_only(ledger(&oracle));
        let cases = oracle["verify"].as_array().unwrap();
        assert!(cases.len() >= 30);
        for case in cases {
            let name = &case["name"];
            let challenge = case["challenge"].as_str().unwrap();
            let go_error = case["err"].as_str().unwrap();
            match scheme.verify_prio_response(challenge, &bytes(&case["response"])) {
                Ok(addr) => {
                    assert_eq!(go_error, "", "{name}: go refuses it");
                    assert_eq!(addr, address(&case["addr"]), "{name}");
                    let weight = scheme.get_prio_weight(&addr);
                    assert_eq!(Some(weight), case["weight"].as_u64(), "{name}");
                }
                Err(error) => {
                    assert_ne!(go_error, "", "{name}: go accepts it, we say {error}");
                    if go_error.contains("mismatch") || go_error.contains("verification") {
                        assert_eq!(error, go_error, "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_node_answers_only_with_a_valid_key_that_has_stake() {
        let oracle = oracle();
        let accounts = oracle["accounts"].as_array().unwrap();
        let challenge = oracle["challenge"].as_str().unwrap();
        // no keys to announce (go: `AnnounceParticipationKey` off, `""`)
        assert_eq!(oracle["made_no_announce"], "");
        let silent = NodePrioScheme::verify_only(ledger(&oracle));
        assert_eq!(silent.make_prio_response(challenge), None);
        // none stored
        let none = NodePrioScheme::with_keys(ledger(&oracle), keys([]));
        assert_eq!(none.make_prio_response(challenge), None);
        // one that is not valid at round 2
        let store = ParticipationStore::open_in_memory().unwrap();
        store.insert(&key(&accounts[1], 1)).unwrap();
        let expired = NodePrioScheme::with_keys(ledger(&oracle), store);
        assert_eq!(expired.make_prio_response(challenge), None);
        // one without stake
        let mut poor = ledger(&oracle);
        let addr = address(&accounts[1]["addr"]);
        poor.set_account(Round(0), addr, OnlineAccountData::default());
        let poor = NodePrioScheme::with_keys(poor, keys([&accounts[1]]));
        assert_eq!(poor.make_prio_response(challenge), None);
    }

    /// go `TestBase64AllocboundSize`: a challenge fits the nonce's bound.
    #[test]
    fn a_new_challenge_is_random_and_answerable() {
        let oracle = oracle();
        let accounts = oracle["accounts"].as_array().unwrap();
        let scheme = NodePrioScheme::with_keys(ledger(&oracle), keys(accounts));
        let challenge = scheme.new_prio_challenge();
        assert_eq!(
            challenge.len(),
            algo_network::net_prio::NET_PRIO_CHALLENGE_SIZE_BASE64
        );
        assert_ne!(challenge, scheme.new_prio_challenge());
        let response = scheme.make_prio_response(&challenge).unwrap();
        assert_eq!(
            scheme.verify_prio_response(&challenge, &response),
            Ok(address(&accounts[1]["addr"]))
        );
    }
}
