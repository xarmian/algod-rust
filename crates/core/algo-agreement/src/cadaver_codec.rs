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

//! The bytes go writes for the player, an event and an action in a cadaver:
//! `protocol.EncodeStream`, which is go-codec's reflection over the structs of
//! `agreement/{player,events,actions,message}.go`. Fields go in the order of
//! their names, and only the structs marked `omitempty` leave empty ones out.
//! Votes, bundles, proposals and proposal-values have go's wire encoding
//! already (`crate::codec`).

use rmp::encode::{
    write_array_len, write_bin, write_bool, write_map_len, write_nil, write_str, write_uint,
};

use crate::actions::{Action, ActionType};
use crate::codec::{
    encode_bundle, encode_one_time_signature, encode_proposalvalue, encode_rawvote,
    encode_unauthenticated_proposal, encode_vote,
};
use crate::credential::Credential;
use crate::events::{
    CompoundMessage, ConsensusVersionView, Event, InternalMessage, MessageEvent, SerializableError,
};
use crate::player::Player;
use crate::vote::Vote;

/// An empty struct.
const EMPTY: &[u8] = &[0x80];

/// The value of a struct field.
enum Val {
    Uint(u64),
    Bool(bool),
    Raw(Vec<u8>),
}

use Val::{Bool, Raw, Uint};

fn str_val(s: &str) -> Val {
    let mut buf = Vec::new();
    write_str(&mut buf, s).expect("write to a Vec");
    Raw(buf)
}

fn bin_val(b: &[u8]) -> Val {
    let mut buf = Vec::new();
    write_bin(&mut buf, b).expect("write to a Vec");
    Raw(buf)
}

fn nil_val() -> Val {
    let mut buf = Vec::new();
    write_nil(&mut buf).expect("write to a Vec");
    Raw(buf)
}

fn list_val(items: impl ExactSizeIterator<Item = Vec<u8>>) -> Val {
    let mut buf = Vec::new();
    write_array_len(&mut buf, items.len() as u32).expect("write to a Vec");
    items.for_each(|i| buf.extend(i));
    Raw(buf)
}

/// go's `*serializableError`.
fn err_val(err: Option<&SerializableError>) -> Val {
    err.map_or_else(nil_val, |e| str_val(&e.0))
}

/// A struct with all of `fields`, which are in the order of their names.
fn strukt(fields: Vec<(&str, Val)>) -> Vec<u8> {
    let mut buf = Vec::new();
    write_map_len(&mut buf, fields.len() as u32).expect("write to a Vec");
    for (name, val) in fields {
        write_str(&mut buf, name).expect("write to a Vec");
        match val {
            Uint(v) => {
                write_uint(&mut buf, v).expect("write to a Vec");
            }
            Bool(v) => write_bool(&mut buf, v).expect("write to a Vec"),
            Raw(v) => buf.extend(v),
        }
    }
    buf
}

/// A struct marked `omitempty`: the fields whose flag says so are left out.
fn strukt_omitempty(fields: Vec<(&str, bool, Val)>) -> Vec<u8> {
    let set = fields.into_iter().filter(|f| !f.1);
    strukt(set.map(|(name, _, val)| (name, val)).collect())
}

fn raw_field(name: &str, bytes: Vec<u8>) -> (&str, bool, Val) {
    (name, bytes == EMPTY, Raw(bytes))
}

fn uint_field(name: &str, v: u64) -> (&str, bool, Val) {
    (name, v == 0, Uint(v))
}

fn bin_field<'a>(name: &'a str, b: &[u8]) -> (&'a str, bool, Val) {
    (name, b.iter().all(|x| *x == 0), bin_val(b))
}

fn credential(c: &Credential) -> Vec<u8> {
    let hashable = strukt_omitempty(vec![
        uint_field("i", c.hashable.iter),
        bin_field("m", &c.hashable.member.0),
        bin_field("v", &c.hashable.raw_out),
    ]);
    let ds = c.domain_separation_enabled;
    strukt_omitempty(vec![
        ("ds", !ds, Bool(ds)),
        bin_field("h", &c.vrf_out.0),
        raw_field("hc", hashable),
        bin_field("pf", &c.proof),
        uint_field("wt", c.weight),
    ])
}

fn vote(v: &Vote) -> Vec<u8> {
    strukt_omitempty(vec![
        raw_field("cred", credential(&v.cred)),
        raw_field("r", encode_rawvote(&v.raw_vote)),
        (
            "sig",
            v.sig.is_empty(),
            Raw(encode_one_time_signature(&v.sig)),
        ),
    ])
}

/// go's `equivocationVote`, which holds the two votes of `pair` in one.
fn equivocation_vote(pair: &[Vote; 2]) -> Vec<u8> {
    let r = &pair[0].raw_vote;
    let bottoms = pair.iter().all(|v| v.raw_vote.proposal.is_bottom());
    let props = pair
        .iter()
        .map(|v| encode_proposalvalue(&v.raw_vote.proposal));
    let unsigned = pair.iter().all(|v| v.sig.is_empty());
    let sigs = pair.iter().map(|v| encode_one_time_signature(&v.sig));
    strukt_omitempty(vec![
        raw_field("cred", credential(&pair[0].cred)),
        uint_field("per", r.period.0),
        ("props", bottoms, list_val(props)),
        uint_field("rnd", r.round.0),
        ("sigs", unsigned, list_val(sigs)),
        bin_field("snd", &r.sender.0),
        uint_field("step", r.step.0),
    ])
}

/// go's `message.Bundle`. A verified bundle is kept here as the votes it
/// stands for: first the plain ones, then two of the same sender for each
/// equivocation. No sender comes twice in a bundle otherwise.
fn bundle(m: &InternalMessage) -> Vec<u8> {
    let votes = &m.verified_bundle_votes;
    if votes.is_empty() {
        return EMPTY.to_vec();
    }
    let equivocates = |v: &[Vote]| v[0].raw_vote.sender == v[1].raw_vote.sender;
    let plain = votes.windows(2).position(equivocates);
    let (plain, pairs) = votes.split_at(plain.unwrap_or(votes.len()));
    let pairs = pairs.as_chunks().0.iter().map(equivocation_vote);
    strukt_omitempty(vec![
        ("eqv", pairs.len() == 0, list_val(pairs)),
        raw_field("u", encode_bundle(&m.unauthenticated_bundle)),
        ("vote", plain.is_empty(), list_val(plain.iter().map(vote))),
    ])
}

fn compound_message(c: &CompoundMessage) -> Vec<u8> {
    strukt(vec![
        (
            "Proposal",
            Raw(encode_unauthenticated_proposal(&c.proposal)),
        ),
        ("Vote", Raw(encode_vote(&c.vote))),
    ])
}

fn message(m: &InternalMessage) -> Vec<u8> {
    let empty = || EMPTY.to_vec();
    let proposal = m.proposal.as_ref();
    let proposal = proposal.map(|p| encode_unauthenticated_proposal(&p.unauthenticated_proposal));
    strukt(vec![
        ("Bundle", Raw(bundle(m))),
        (
            "CompoundMessage",
            Raw(compound_message(&m.compound_message)),
        ),
        ("Proposal", Raw(proposal.unwrap_or_else(empty))),
        ("Tag", str_val(&m.tag)),
        (
            "UnauthenticatedBundle",
            Raw(encode_bundle(&m.unauthenticated_bundle)),
        ),
        (
            "UnauthenticatedProposal",
            Raw(encode_unauthenticated_proposal(&m.unauthenticated_proposal)),
        ),
        (
            "UnauthenticatedVote",
            Raw(encode_vote(&m.unauthenticated_vote)),
        ),
        ("Vote", Raw(m.vote.as_ref().map_or_else(empty, vote))),
    ])
}

fn proto(p: &ConsensusVersionView) -> Val {
    Raw(strukt(vec![
        ("Err", p.err.as_deref().map_or_else(nil_val, str_val)),
        ("Version", str_val(&p.version)),
    ]))
}

fn message_event(e: &MessageEvent) -> Vec<u8> {
    strukt(vec![
        ("Cancelled", Bool(e.cancelled)),
        ("Err", err_val(e.err.as_ref())),
        ("Input", Raw(message(&e.input))),
        ("Proto", proto(&e.proto)),
        ("T", Uint(e.t as u64)),
        ("Tail", tail(e.tail.as_deref())),
        ("TaskIndex", Uint(e.task_index)),
    ])
}

fn tail(e: Option<&MessageEvent>) -> Val {
    e.map_or_else(nil_val, |e| Raw(message_event(e)))
}

/// An event the service submits to the player.
pub(crate) fn event(e: &Event) -> Vec<u8> {
    match e {
        Event::Message(e) => message_event(e),
        Event::RoundInterruption(e) => {
            strukt(vec![("Proto", proto(&e.proto)), ("Round", Uint(e.round.0))])
        }
        Event::Timeout(e) => strukt(vec![
            ("Proto", proto(&e.proto)),
            ("RandomEntropy", Uint(e.random_entropy)),
            ("Round", Uint(e.round.0)),
            ("T", Uint(e.t as u64)),
        ]),
        Event::Checkpoint(e) => strukt(vec![
            ("Err", err_val(e.err.as_ref())),
            ("Period", Uint(e.period.0)),
            ("Round", Uint(e.round.0)),
            ("Step", Uint(e.step.0)),
        ]),
        Event::Empty(_) => EMPTY.to_vec(),
        other => unreachable!("{} is not submitted to the player", other.event_type()),
    }
}

pub(crate) fn action(a: &Action) -> Vec<u8> {
    match a {
        Action::Noop(_) => EMPTY.to_vec(),
        Action::Network(a) => {
            // go leaves the slice nil in the others
            let votes = if a.t == ActionType::BroadcastVotes {
                list_val(a.unauthenticated_votes.iter().map(encode_vote))
            } else {
                nil_val()
            };
            strukt(vec![
                (
                    "CompoundMessage",
                    Raw(compound_message(&a.compound_message)),
                ),
                ("Err", err_val(a.err.as_ref())),
                ("T", Uint(a.t as u64)),
                ("Tag", str_val(&a.tag)),
                (
                    "UnauthenticatedBundle",
                    Raw(encode_bundle(&a.unauthenticated_bundle)),
                ),
                (
                    "UnauthenticatedVote",
                    Raw(encode_vote(&a.unauthenticated_vote)),
                ),
                ("UnauthenticatedVotes", votes),
            ])
        }
        Action::Crypto(a) => strukt(vec![
            ("M", Raw(message(&a.m))),
            ("Period", Uint(a.period.0)),
            ("Pinned", Bool(a.pinned)),
            ("Proposal", Raw(encode_proposalvalue(&a.proposal))),
            ("Round", Uint(a.round.0)),
            ("Step", Uint(a.step.0)),
            ("T", Uint(a.t as u64)),
            ("TaskIndex", Uint(a.task_index)),
        ]),
        Action::Ensure(a) => strukt(vec![
            (
                "Certificate",
                Raw(encode_bundle(&a.certificate.to_unauthenticated_bundle())),
            ),
            (
                "Payload",
                Raw(encode_unauthenticated_proposal(
                    &a.payload.unauthenticated_proposal,
                )),
            ),
        ]),
        Action::StageDigest(a) => strukt(vec![(
            "Certificate",
            Raw(encode_bundle(&a.certificate.to_unauthenticated_bundle())),
        )]),
        Action::Rezero(a) => strukt(vec![("Round", Uint(a.round.0))]),
        Action::Pseudonode(a) => strukt(vec![
            ("Period", Uint(a.period.0)),
            ("Proposal", Raw(encode_proposalvalue(&a.proposal))),
            ("Round", Uint(a.round.0)),
            ("Step", Uint(a.step.0)),
            ("T", Uint(a.t as u64)),
        ]),
        Action::Checkpoint(a) => strukt(vec![
            ("Err", err_val(a.err.as_ref())),
            ("Period", Uint(a.period.0)),
            ("Round", Uint(a.round.0)),
            ("Step", Uint(a.step.0)),
        ]),
    }
}

pub(crate) fn player(p: &Player) -> Vec<u8> {
    let entries = p.pending.entries();
    let mut pending = Vec::new();
    write_map_len(&mut pending, entries.len() as u32).expect("write to a Vec");
    for (index, event) in &entries {
        write_uint(&mut pending, *index).expect("write to a Vec");
        match tail(*event) {
            Raw(v) => pending.extend(v),
            _ => unreachable!("a tail is encoded"),
        }
    }
    let table = strukt_omitempty(vec![
        ("Pending", entries.is_empty(), Raw(pending)),
        uint_field("PendingNext", p.pending.next_seq()),
    ]);
    strukt(vec![
        (
            "FastRecoveryDeadline",
            Uint(p.fast_recovery_deadline.as_nanos() as u64),
        ),
        ("LastConcluding", Uint(p.last_concluding.0)),
        ("Napping", Bool(p.napping)),
        ("Pending", Raw(table)),
        ("Period", Uint(p.period.0)),
        ("Round", Uint(p.round.0)),
        ("Step", Uint(p.step.0)),
        (
            "TimersDeadline",
            Raw(strukt(vec![
                ("Duration", Uint(p.deadline.duration.as_nanos() as u64)),
                ("Type", Uint(p.deadline.timeout_type as u64)),
            ])),
        ),
    ])
}

/// go's `CadaverMetadata`.
pub(crate) fn metadata(num_opened: u64, version_commit_hash: &str) -> Vec<u8> {
    strukt(vec![
        ("NumOpened", Uint(num_opened)),
        ("VersionCommitHash", str_val(version_commit_hash)),
    ])
}
