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

//! Replays the random runs `tools/player-oracle` sent through go's player and
//! root router, and compares the player's state and every action, with its
//! content, after each event. Issue #2875.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use algo_agreement::codec::{decode_compound_message, encode_bundle, encode_vote};
use algo_agreement::test_support::setup_p;
use algo_agreement::*;
use algo_types::{consensus_params_for_version, Address, Round};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest as _, Sha512_256};

#[derive(Deserialize, Clone)]
struct GoVote {
    s: u8,
    r: u64,
    p: u64,
    st: u64,
    v: i64,
    w: u64,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct GoStep {
    op: String,
    vote: Option<GoVote>,
    votes: Vec<GoVote>,
    equi: Vec<GoVote>,
    prop: usize,
    tail: Option<usize>,
    task: u64,
    at: u64,
    round: u64,
    rand: u64,
    fail: String,
    ver: String,
    state: String,
    acts: Vec<String>,
}

#[derive(Deserialize)]
struct GoRun {
    start: [u64; 3],
    ver: String,
    steps: Vec<GoStep>,
}

struct Proposals {
    all: Vec<UnauthenticatedProposal>,
    index: HashMap<ProposalValue, usize>,
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(&Sha512_256::digest(bytes)[..6])
}

fn address(s: u8) -> Address {
    Address([17u8.wrapping_mul(s) + 1; 32])
}

impl Proposals {
    fn name(&self, v: &ProposalValue) -> String {
        match self.index.get(v) {
            _ if *v == BOTTOM => "-".into(),
            Some(i) => i.to_string(),
            None => "?".into(),
        }
    }

    fn vote(&self, v: &GoVote) -> Vote {
        let start = u64::from(v.s) * 31 + v.r * 7 + v.p * 3 + v.st;
        let mut cred = Vote::default().cred;
        cred.weight = v.w;
        cred.domain_separation_enabled = true;
        cred.vrf_out.0[..4].copy_from_slice(&[v.s, v.r as u8, v.p as u8, v.st as u8]);
        cred.hashable.raw_out = std::array::from_fn(|i| (start + i as u64) as u8);
        cred.hashable.member = address(v.s);
        Vote {
            raw_vote: RawVote {
                sender: address(v.s),
                round: Round(v.r),
                period: Period(v.p),
                step: Step(v.st),
                proposal: usize::try_from(v.v).map_or(BOTTOM, |i| self.all[i].value()),
            },
            cred,
            ..Vote::default()
        }
    }

    fn payload(&self, i: usize) -> InternalMessage {
        InternalMessage {
            message_handle: Some(Arc::new("h")),
            unauthenticated_proposal: self.all[i].clone(),
            ..InternalMessage::default()
        }
    }

    fn event(&self, s: &GoStep) -> Event {
        let proto = ConsensusVersionView {
            err: (s.fail == "proto").then(|| "no version".into()),
            version: s.ver.clone(),
        };
        let mut e = MessageEvent {
            proto: proto.clone(),
            cancelled: s.fail == "cancelled",
            err: matches!(&s.fail[..], "err" | "cancelled")
                .then(|| SerializableError::new("it failed")),
            ..MessageEvent::default()
        };
        e.input.message_handle = Some(Arc::new("h"));
        let vote = s.vote.as_ref().map(|v| self.vote(v));
        let timeout = |t| {
            Event::Timeout(TimeoutEvent {
                t,
                random_entropy: s.rand,
                round: Round(s.round),
                proto: proto.clone(),
            })
        };
        match &s.op[..] {
            "vote" => {
                e.t = EventType::VotePresent;
                e.input.unauthenticated_vote = vote.unwrap().to_unauthenticated();
                e.tail = s.tail.map(|i| {
                    Box::new(MessageEvent {
                        t: EventType::PayloadPresent,
                        input: self.payload(i),
                        proto,
                        ..MessageEvent::default()
                    })
                });
            }
            "voted" => {
                let mut vote = vote.unwrap();
                vote.validated_at = Duration::from_nanos(s.at);
                e.t = EventType::VoteVerified;
                e.input.unauthenticated_vote = vote.to_unauthenticated();
                e.input.vote = Some(vote);
                e.task_index = s.task;
            }
            "payload" | "payloaded" => {
                e.t = EventType::PayloadPresent;
                e.input = self.payload(s.prop);
                if s.op == "payloaded" {
                    e.t = EventType::PayloadVerified;
                    e.input.proposal = e.err.is_none().then(|| Proposal {
                        unauthenticated_proposal: self.all[s.prop].clone(),
                        ..Proposal::default()
                    });
                }
            }
            "bundle" | "bundled" => {
                let v = vote.unwrap().raw_vote;
                e.t = EventType::BundlePresent;
                e.input.unauthenticated_bundle = UnauthenticatedBundle {
                    round: v.round,
                    period: v.period,
                    step: v.step,
                    proposal: v.proposal,
                    ..UnauthenticatedBundle::default()
                };
                if s.op == "bundled" {
                    e.t = EventType::BundleVerified;
                    e.input.verified_bundle_votes = s
                        .votes
                        .iter()
                        .chain(&s.equi)
                        .map(|v| self.vote(v))
                        .collect();
                }
            }
            "timeout" => return timeout(EventType::Timeout),
            "fast" => return timeout(EventType::FastTimeout),
            "interrupt" => {
                return Event::RoundInterruption(RoundInterruptionEvent {
                    round: Round(s.round),
                    proto,
                })
            }
            "checkpoint" => {
                let v = vote.unwrap().raw_vote;
                return Event::Checkpoint(CheckpointEvent {
                    round: v.round,
                    period: v.period,
                    step: v.step,
                    ..CheckpointEvent::default()
                });
            }
            other => panic!("op {other}"),
        }
        Event::Message(e)
    }

    fn action(&self, a: &Action) -> String {
        match a {
            Action::Crypto(c) => {
                let m = match c.t {
                    ActionType::VerifyVote => hash(&encode_vote(&c.m.unauthenticated_vote)),
                    ActionType::VerifyPayload => self.name(&c.m.unauthenticated_proposal.value()),
                    _ => hash(&encode_bundle(&c.m.unauthenticated_bundle)),
                };
                format!(
                    "{} r{} p{} s{} pin={} task={} {m}",
                    c.t, c.round.0, c.period.0, c.step.0, c.pinned, c.task_index
                )
            }
            Action::Network(n) => {
                let s = format!("{} {} h={}", n.t, n.tag, n.message_handle.is_some());
                if let Some(err) = &n.err {
                    return format!("{s} {err}");
                }
                if n.t == ActionType::BroadcastVotes {
                    let votes = n.unauthenticated_votes.iter();
                    let mut votes: Vec<_> = votes.map(|v| hash(&encode_vote(v))).collect();
                    votes.sort();
                    return format!("{s} [{}]", votes.join(" "));
                }
                match &n.tag[..] {
                    "AV" => format!("{s} {}", hash(&encode_vote(&n.unauthenticated_vote))),
                    "VB" => {
                        let b = &n.unauthenticated_bundle;
                        format!(
                            "{s} r{} p{} s{} {} {}+{} {}",
                            b.round.0,
                            b.period.0,
                            b.step.0,
                            self.name(&b.proposal),
                            b.votes.len(),
                            b.equivocation_votes.len(),
                            hash(&encode_bundle(b))
                        )
                    }
                    "PP" => {
                        let c = &n.compound_message;
                        format!(
                            "{s} {} {}",
                            self.name(&c.proposal.value()),
                            hash(&encode_vote(&c.vote))
                        )
                    }
                    _ => s,
                }
            }
            Action::Ensure(e) => format!(
                "ensure {} {} at={} filter={}",
                self.name(&e.payload.unauthenticated_proposal.value()),
                hash(&encode_bundle(&e.certificate.to_unauthenticated_bundle())),
                e.vote_validated_at.as_nanos(),
                e.dynamic_filter_timeout.as_nanos()
            ),
            Action::StageDigest(s) => format!(
                "stageDigest {}",
                hash(&encode_bundle(&s.certificate.to_unauthenticated_bundle()))
            ),
            Action::Rezero(r) => format!("rezero r{}", r.round.0),
            Action::Pseudonode(p) => format!(
                "{} r{} p{} s{} {}",
                p.t,
                p.round.0,
                p.period.0,
                p.step.0,
                self.name(&p.proposal)
            ),
            Action::Checkpoint(c) => format!(
                "checkpoint r{} p{} s{} err={}",
                c.round.0,
                c.period.0,
                c.step.0,
                c.err.is_some()
            ),
            other => other.to_string(),
        }
    }
}

fn state(p: &Player) -> String {
    format!(
        "r{} p{} s{} last={} nap={} deadline={}/{} fast={} filter={}",
        p.round.0,
        p.period.0,
        p.step.0,
        p.last_concluding.0,
        p.napping,
        p.deadline.duration.as_nanos(),
        p.deadline.timeout_type as i8,
        p.fast_recovery_deadline.as_nanos(),
        p.dynamic_filter_timeout.as_nanos()
    )
}

#[test]
fn player_does_what_go_does() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/player_go.jsonl.gz")[..]);
    let mut rows = BufReader::new(rows).lines().map(Result::unwrap);
    let encoded: Vec<String> = serde_json::from_str(&rows.next().unwrap()).unwrap();
    let mut proposals = Proposals {
        all: Vec::new(),
        index: HashMap::new(),
    };
    for (i, p) in encoded.iter().enumerate() {
        let p = decode_compound_message(&hex::decode(p).unwrap()).unwrap();
        proposals.index.insert(p.proposal.value(), i);
        proposals.all.push(p.proposal);
    }

    let mut steps = 0;
    let mut wrong = Vec::new();
    for (n, row) in rows.enumerate() {
        let run: GoRun = serde_json::from_str(&row).unwrap();
        let params = consensus_params_for_version(&run.ver).unwrap();
        let [round, period, step] = run.start;
        let (mut player, _, _) = setup_p(Round(round), Period(period), Step(step), &params);
        let mut router = RootRouter::new(&player);
        for (i, s) in run.steps.iter().enumerate() {
            let params = consensus_params_for_version(&s.ver).unwrap();
            let (p, actions) = router.submit_top(player, proposals.event(s), &params, None);
            player = p;
            steps += 1;
            let got: Vec<_> = actions.iter().map(|a| proposals.action(a)).collect();
            if state(&player) != s.state || got != s.acts {
                wrong.push(format!(
                    "run {n} step {i} {} {}:\n  go   {}\n       {:?}\n  rust {}\n       {got:?}",
                    s.op,
                    s.fail,
                    s.state,
                    s.acts,
                    state(&player)
                ));
                break;
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} runs differ after {steps} steps\n{}",
        wrong.len(),
        wrong[..wrong.len().min(6)].join("\n")
    );
    assert!(steps > 10_000, "{steps}");
}
