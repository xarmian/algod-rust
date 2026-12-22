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

//! The texts of events and actions, compared with go's `String()` methods.
//!
//! `tests/fixtures/texts.jsonl` is written by go v5.1.2
//! (`tools/agreement-text-oracle`), which builds the same values in the same
//! order. Issue #2875.

use algo_agreement::events::*;
use algo_agreement::{
    Action, ActionType, Certificate, CheckpointAction, CryptoAction, EnsureAction, NetworkAction,
    NoopAction, Period, Proposal, ProposalValue, PseudonodeAction, RawVote, RezeroAction,
    StageDigestAction, Vote, CERT, NEXT, PROPOSE,
};
use algo_types::{Address, Digest, Round};

const EVENT_TYPES: [EventType; 41] = [
    EventType::None,
    EventType::VotePresent,
    EventType::PayloadPresent,
    EventType::BundlePresent,
    EventType::VoteVerified,
    EventType::PayloadVerified,
    EventType::BundleVerified,
    EventType::RoundInterruption,
    EventType::Timeout,
    EventType::FastTimeout,
    EventType::SoftThreshold,
    EventType::CertThreshold,
    EventType::NextThreshold,
    EventType::ProposalCommittable,
    EventType::ProposalAccepted,
    EventType::VoteFiltered,
    EventType::VoteMalformed,
    EventType::BundleFiltered,
    EventType::BundleMalformed,
    EventType::PayloadRejected,
    EventType::PayloadMalformed,
    EventType::PayloadPipelined,
    EventType::PayloadAccepted,
    EventType::ProposalFrozen,
    EventType::VoteAccepted,
    EventType::NewRound,
    EventType::NewPeriod,
    EventType::ReadStaging,
    EventType::ReadPinned,
    EventType::ReadLowestVote,
    EventType::VoteFilterRequest,
    EventType::VoteFilteredStep,
    EventType::NextThresholdStatusRequest,
    EventType::NextThresholdStatus,
    EventType::FreshestBundleRequest,
    EventType::FreshestBundle,
    EventType::DumpVotesRequest,
    EventType::DumpVotes,
    EventType::WrappedAction,
    EventType::CheckpointReached,
    EventType::ReadWantedPayloads,
];

const ACTION_TYPES: [ActionType; 16] = [
    ActionType::Noop,
    ActionType::Ignore,
    ActionType::Broadcast,
    ActionType::Relay,
    ActionType::Disconnect,
    ActionType::BroadcastVotes,
    ActionType::VerifyVote,
    ActionType::VerifyPayload,
    ActionType::VerifyBundle,
    ActionType::Ensure,
    ActionType::StageDigest,
    ActionType::Rezero,
    ActionType::Attest,
    ActionType::Assemble,
    ActionType::Repropose,
    ActionType::Checkpoint,
];

/// Every value of the oracle, in its order.
fn texts() -> Vec<String> {
    let mut out: Vec<String> = EVENT_TYPES.iter().map(EventType::to_string).collect();
    out.extend(ACTION_TYPES.iter().map(ActionType::to_string));

    let (round, period) = (Round(1234), Period(3));
    let sender = Address([0x42; 32]);
    let proposal = ProposalValue {
        original_period: period,
        original_proposer: sender,
        block_digest: Digest([0x11; 32]),
        encoding_digest: Digest([0x22; 32]),
    };
    let raw_vote = RawVote {
        sender,
        round,
        period,
        step: CERT,
        proposal,
    };
    let mut payload = Proposal::default();
    payload.unauthenticated_proposal.block.round = round;
    payload.unauthenticated_proposal.original_period = period;
    payload.unauthenticated_proposal.original_proposer = sender;
    let certificate = Certificate {
        round,
        period,
        step: CERT,
        proposal,
        ..Certificate::default()
    };
    let threshold = |t, step, proposal| ThresholdEvent {
        t,
        round,
        period,
        step,
        proposal,
        ..ThresholdEvent::default()
    };

    let mut event = |e: Event| out.push(e.to_string());
    event(Event::Empty(EmptyEvent));
    let mut mixed = Vec::new();
    for err in [None, Some("bad"), Some("some \"quoted\" error")] {
        let err = err.map(|e| SerializableError::new(e.to_string()));
        let message = |t| MessageEvent {
            t,
            err: err.clone(),
            ..MessageEvent::default()
        };
        let processed = |t| {
            Event::PayloadProcessed(PayloadProcessedEvent {
                t,
                proposal,
                err: err.clone(),
                ..PayloadProcessedEvent::default()
            })
        };
        let network = |t| {
            Action::Network(Box::new(NetworkAction {
                t,
                err: err.clone(),
                ..NetworkAction::default()
            }))
        };
        mixed.extend([
            Event::Message(message(EventType::VoteVerified)).to_string(),
            Event::FilterableMessage(FilterableMessageEvent {
                message_event: message(EventType::PayloadPresent),
                ..FilterableMessageEvent::default()
            })
            .to_string(),
            processed(EventType::PayloadRejected).to_string(),
            processed(EventType::PayloadAccepted).to_string(),
            Event::Filtered(FilteredEvent {
                t: EventType::BundleFiltered,
                err: err.clone(),
                ..FilteredEvent::default()
            })
            .to_string(),
            Event::Checkpoint(CheckpointEvent {
                round,
                period,
                step: CERT,
                err: err.clone(),
            })
            .to_string(),
            network(ActionType::Ignore).to_string(),
            network(ActionType::Disconnect).to_string(),
        ]);
    }
    out.extend(mixed);

    let timeout = |t| {
        Event::Timeout(TimeoutEvent {
            t,
            round,
            ..TimeoutEvent::default()
        })
    };
    let events = [
        Event::RoundInterruption(RoundInterruptionEvent {
            round,
            ..RoundInterruptionEvent::default()
        }),
        timeout(EventType::Timeout),
        timeout(EventType::FastTimeout),
        Event::NewRound(NewRoundEvent),
        Event::NewPeriod(NewPeriodEvent {
            period,
            proposal,
            ..NewPeriodEvent::default()
        }),
        Event::ReadLowest(ReadLowestEvent {
            t: EventType::ReadLowestVote,
            round,
            period,
            ..ReadLowestEvent::default()
        }),
        Event::VoteAccepted(VoteAcceptedEvent {
            vote: Vote {
                raw_vote: raw_vote.clone(),
                ..Vote::default()
            },
            proto: String::new(),
        }),
        Event::ProposalAccepted(ProposalAcceptedEvent {
            round,
            period,
            proposal,
            ..ProposalAcceptedEvent::default()
        }),
        Event::ProposalFrozen(ProposalFrozenEvent { proposal }),
        Event::Committable(CommittableEvent {
            proposal,
            ..CommittableEvent::default()
        }),
        Event::StagingValue(StagingValueEvent {
            round,
            period,
            proposal,
            ..StagingValueEvent::default()
        }),
        Event::PinnedValue(PinnedValueEvent {
            round,
            proposal,
            ..PinnedValueEvent::default()
        }),
        Event::WantedPayloads(WantedPayloadsEvent {
            round,
            original_period: period,
            original_proposer: sender,
            encoding_digests: vec![Digest([1; 32]), Digest([2; 32])],
            ..WantedPayloadsEvent::default()
        }),
        Event::Threshold(threshold(EventType::None, CERT, proposal)),
        Event::Threshold(threshold(EventType::CertThreshold, CERT, proposal)),
        Event::Threshold(threshold(
            EventType::NextThreshold,
            NEXT,
            ProposalValue::default(),
        )),
        Event::VoteFilterRequest(VoteFilterRequestEvent { raw_vote }),
        Event::FilteredStep(FilteredStepEvent {
            t: EventType::VoteFilteredStep,
        }),
        Event::NextThresholdStatusRequest(NextThresholdStatusRequestEvent),
        Event::NextThresholdStatus(NextThresholdStatusEvent {
            bottom: false,
            proposal,
        }),
        Event::FreshestBundleRequest(FreshestBundleRequestEvent),
        Event::FreshestBundle(FreshestBundleEvent {
            ok: true,
            event: threshold(EventType::SoftThreshold, CERT, proposal),
        }),
        Event::DumpVotesRequest(DumpVotesRequestEvent),
        Event::DumpVotes(DumpVotesEvent::default()),
    ];
    out.extend(events.iter().map(Event::to_string));

    let network = |t, tag: &str| NetworkAction {
        t,
        tag: tag.to_string(),
        ..NetworkAction::default()
    };
    let mut relay_payload = network(ActionType::Relay, "PP");
    relay_payload.compound_message.proposal = payload.unauthenticated_proposal.clone();
    let crypto = |t| {
        Action::Crypto(Box::new(CryptoAction {
            t,
            round,
            period,
            step: CERT,
            pinned: true,
            task_index: 9,
            ..CryptoAction::default()
        }))
    };
    let actions = [
        Action::Noop(NoopAction),
        Action::Network(Box::new(network(ActionType::Broadcast, "AV"))),
        Action::Network(Box::new(network(ActionType::Relay, "VB"))),
        Action::Network(Box::new(relay_payload)),
        Action::Network(Box::new(network(ActionType::BroadcastVotes, "AV"))),
        crypto(ActionType::VerifyVote),
        crypto(ActionType::VerifyPayload),
        crypto(ActionType::VerifyBundle),
        Action::Ensure(Box::new(EnsureAction {
            payload,
            certificate: certificate.clone(),
            vote_validated_at: Default::default(),
            dynamic_filter_timeout: Default::default(),
        })),
        Action::StageDigest(Box::new(StageDigestAction { certificate })),
        Action::Rezero(RezeroAction { round }),
        Action::Pseudonode(PseudonodeAction {
            t: ActionType::Attest,
            round,
            period,
            step: CERT,
            proposal,
        }),
        Action::Pseudonode(PseudonodeAction {
            t: ActionType::Assemble,
            round: Round(7),
            period: Period(0),
            step: PROPOSE,
            proposal: ProposalValue::default(),
        }),
        Action::Checkpoint(CheckpointAction {
            round,
            period,
            step: CERT,
            err: None,
        }),
    ];
    out.extend(actions.iter().map(Action::to_string));
    out
}

#[test]
fn event_and_action_texts_match_go() {
    #[derive(serde::Deserialize)]
    struct Row {
        name: String,
        text: String,
    }
    let rows: Vec<Row> = include_str!("fixtures/texts.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("fixture row"))
        .collect();
    let texts = texts();
    assert_eq!(texts.len(), rows.len());
    let differ: Vec<String> = rows
        .iter()
        .zip(&texts)
        .filter(|(go, rust)| go.text != **rust)
        .map(|(go, rust)| format!("{}: go {:?}, rust {rust:?}", go.name, go.text))
        .collect();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
