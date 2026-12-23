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

// Proposal store types matching go-algorand/agreement/proposalStore.go.
//
// - `BlockAssembler`: assembles a block from proposal + payload, handling
//   pipelining (payload can arrive before or after proposal-vote).
// - `ProposalStore`: per-round proposal storage containing proposal trackers
//   per period and block assemblers per proposal-value.
//
// These correspond to Go's `blockAssembler` and `proposalStore` types
// (the proposalMachineRound state machine).

use std::collections::HashMap;

use algo_types::Round;
use serde::{Deserialize, Serialize};

use crate::events::{
    CommittableEvent, EmptyEvent, Event, EventType, PayloadProcessedEvent, Proposal,
    ProposalAcceptedEvent, SerializableError, StagingValueEvent,
};
use crate::proposal::UnauthenticatedProposal;
use crate::proposal_tracker::ProposalTracker;
use crate::step::Period;
use crate::vote::{ProposalValue, Vote, BOTTOM};

// ---------------------------------------------------------------------------
// BlockAssembler
// ---------------------------------------------------------------------------

/// Contains the proposal data associated with some proposal-value.
///
/// When an unauthenticated proposal first arrives at the state machine, it is
/// pipelined by the blockAssembler. Subsequent duplicates are filtered.
///
/// Once a proposal is successfully validated, it is stored by the
/// blockAssembler.
///
/// Mirrors Go's `blockAssembler`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlockAssembler {
    /// A proposal which has not yet been validated. The proposal might be
    /// inside the cryptoVerifier, or it might be a pipelined proposal from
    /// the next round.
    pub pipeline: UnauthenticatedProposal,
    /// Whether the blockAssembler has seen a pipelined proposal.
    pub filled: bool,

    /// A valid proposal seen by the blockAssembler.
    pub payload: Option<Proposal>,
    /// Whether the blockAssembler has seen a valid proposal.
    pub assembled: bool,

    /// Caches the set of proposal-votes which have been seen for a given
    /// proposal-value. When a proposal payload is relayed by the state
    /// machine, a matching vote can be concatenated with the payload to ensure
    /// peers do not drop it.
    pub authenticators: Vec<Vote>,

    /// Set if `pipeline` has no validation request because, when it was
    /// pipelined or when its validation was cancelled, only a period which had
    /// not started was interested in it. Validation is requested once a period
    /// which has started is interested in it (see `ProposalStore::resume_held`).
    ///
    /// Not serialized, as in go: after a crash, agreement does not request
    /// validation of a held `pipeline`, as for a `pipeline` whose validation
    /// was in the cryptoVerifier.
    #[serde(skip)]
    pub held: bool,

    /// Set once `Player::decode_payload_if_wanted` has matched a payload to
    /// this proposal-value's encoding digest and is about to decode it. The
    /// proposer chose that digest, so the payload may not decode, or may have
    /// another proposal-value. The digest fixes the payload's contents, so no
    /// other copy does better, and `ReadWantedPayloads` stops reporting the
    /// proposal-value.
    ///
    /// Not serialized, as in go: after a restart, one more payload is decoded
    /// for such a proposal-value.
    #[serde(skip)]
    pub decode_attempted: bool,
}

impl BlockAssembler {
    /// Adds the given unvalidated proposal to the blockAssembler, returning
    /// an error if the pipelining operation is redundant.
    ///
    /// Mirrors Go's `blockAssembler.pipeline`.
    pub fn pipeline(mut self, p: UnauthenticatedProposal) -> Result<BlockAssembler, String> {
        if self.assembled {
            return Err("blockAssembler.pipeline: already assembled".to_string());
        }

        if self.filled {
            return Err("blockAssembler.pipeline: already filled".to_string());
        }

        self.pipeline = p;
        self.filled = true;

        Ok(self)
    }

    /// Adds the given validated proposal to the blockAssembler, returning an
    /// error if a validated proposal has already been received.
    ///
    /// Mirrors Go's `blockAssembler.bind`, including the "remember when the
    /// original unauthenticatedProposal was received" step: `received_at`
    /// is copied from `self.pipeline` (populated when the `payloadPresent`
    /// event was pipelined, with `received_at` attached at the demux
    /// boundary — see `MessageEvent::attach_received_at`) into the bound
    /// `Proposal`, overwriting whatever the crypto verifier set (always
    /// `Duration::ZERO`, mirroring Go's zero-valued `proposal` before
    /// `bind`).
    pub fn bind(mut self, mut p: Proposal) -> Result<BlockAssembler, String> {
        if self.assembled {
            return Err("blockAssembler.pipeline: already assembled".to_string());
        }

        p.received_at = self.pipeline.received_at;
        self.payload = Some(p);
        self.assembled = true;

        Ok(self)
    }

    /// Returns a proposal-vote which matches the blockAssembler's proposal
    /// for the given period, or `None` if none exists.
    ///
    /// Mirrors Go's `blockAssembler.authenticator`.
    pub fn authenticator(&self, p: Period) -> Option<Vote> {
        for v in &self.authenticators {
            if v.raw_vote.period == p {
                return Some(v.clone());
            }
        }
        None
    }

    /// Removes authenticators older than the given period from the
    /// blockAssembler.
    ///
    /// Mirrors Go's `blockAssembler.trim`.
    pub fn trim(mut self, p: Period) -> BlockAssembler {
        let old = std::mem::take(&mut self.authenticators);
        self.authenticators = Vec::new();
        for v in old {
            if v.raw_vote.period >= p {
                self.authenticators.push(v);
            }
        }
        self
    }
}

// ---------------------------------------------------------------------------
// ProposalStore
// ---------------------------------------------------------------------------

/// A per-round state machine that stores payload data and caches
/// proposal-votes for a given round in a space-efficient manner.
///
/// Handles: `VoteVerified`, `PayloadPresent`, `PayloadVerified`, `NewRound`,
/// `NewPeriod`, `SoftThreshold`, `CertThreshold`, `ReadStaging`,
/// `ReadLowestVote`, `ReadPinned`.
///
/// Mirrors Go's `proposalStore` (the `proposalMachineRound`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalStore {
    /// Current collection of important proposal-values in the round.
    /// Indexed by period; the `ProposalValue` is the last one reported by
    /// the corresponding `ProposalTracker`.
    pub relevant: HashMap<Period, ProposalValue>,
    /// The extra proposal-value (not tracked in `relevant`) for which a
    /// certificate may have formed (i.e., vbar in the spec).
    pub pinned: ProposalValue,

    /// The set of proposal-values currently tracked and held by the
    /// proposalStore, keyed by proposal-value.
    pub assemblers: HashMap<ProposalValue, BlockAssembler>,

    /// Per-period proposal trackers. In Go these are dispatched via the
    /// router; here we maintain them directly.
    pub trackers: HashMap<Period, ProposalTracker>,
}

impl Default for ProposalStore {
    fn default() -> Self {
        Self {
            relevant: HashMap::new(),
            pinned: BOTTOM,
            assemblers: HashMap::new(),
            trackers: HashMap::new(),
        }
    }
}

impl ProposalStore {
    /// Dispatch an event to the `ProposalTracker` for the given period,
    /// creating one if it does not exist.
    ///
    /// This replaces Go's `r.dispatch(p, e, proposalMachinePeriod, ...)`.
    pub(crate) fn dispatch_to_tracker(&mut self, period: Period, e: Event) -> Event {
        let tracker = self.trackers.entry(period).or_default();
        tracker.handle(e)
    }

    /// Query the staging value for a given round and period.
    ///
    /// Mirrors Go's `stagedValue` free function.
    fn staged_value(&mut self, round: Round, period: Period) -> StagingValueEvent {
        let qe = Event::StagingValue(StagingValueEvent {
            round,
            period,
            ..StagingValueEvent::default()
        });
        let result = self.dispatch_to_tracker(period, qe);
        match result {
            Event::StagingValue(se) => se,
            _ => panic!("proposalStore: stagedValue: expected StagingValueEvent"),
        }
    }

    /// Returns `(period, pinned)` where `pinned` is true if the given
    /// proposal-value is the pinned value; otherwise, returns the greatest
    /// period for which the proposal-value is relevant.
    ///
    /// Mirrors Go's `proposalStore.lastRelevant`.
    fn last_relevant(&self, pv: ProposalValue) -> (Period, bool) {
        if self.pinned == pv {
            return (Period(0), true);
        }

        let mut best = Period(0);
        for (&per, ref_pv) in &self.relevant {
            if per > best && *ref_pv == pv {
                best = per;
            }
        }
        (best, false)
    }

    /// Reduces the size of `assemblers` to account for a minimal set of
    /// proposal-values.
    ///
    /// Mirrors Go's `proposalStore.trim`.
    fn trim(&mut self, current_period: Period) {
        let old = std::mem::take(&mut self.assemblers);
        self.assemblers = HashMap::new();

        // Always keep the pinned assembler
        self.assemblers.insert(
            self.pinned,
            old.get(&self.pinned)
                .cloned()
                .unwrap_or_default()
                .trim(current_period),
        );

        // Keep all relevant assemblers
        for pv in self.relevant.values() {
            self.assemblers.insert(
                *pv,
                old.get(pv)
                    .cloned()
                    .unwrap_or_default()
                    .trim(current_period),
            );
        }

        // Remove the bottom assembler if pinned is not set
        self.assemblers.remove(&BOTTOM);
    }

    /// Stores `ea`, whose `pipeline` has no validation request in flight. If
    /// `pv` is pinned or relevant to a period no later than `cur`, returns the
    /// `PayloadPipelined` event on which the player requests validation of the
    /// `pipeline`. Otherwise only a period after `cur` is interested in `pv`:
    /// it marks `ea` held and returns an event with `held` set, on which the
    /// player does not request validation.
    ///
    /// Mirrors Go's `proposalStore.requestOrHold`.
    fn request_or_hold(
        &mut self,
        pv: ProposalValue,
        mut ea: BlockAssembler,
        cur: Period,
    ) -> PayloadProcessedEvent {
        let (per, pinned, ok) = self.request_key(pv, cur);
        ea.held = !ok;
        let event = PayloadProcessedEvent {
            t: EventType::PayloadPipelined,
            vote: ea.authenticator(cur),
            period: per,
            pinned,
            held: ea.held,
            proposal: pv,
            unauthenticated_payload: ea.pipeline.clone(),
            ..PayloadProcessedEvent::default()
        };
        self.assemblers.insert(pv, ea);
        event
    }

    /// Returns the `PayloadPipelined` event for a held payload whose
    /// proposal-value is now pinned or relevant to a period no later than
    /// `cur`, and clears its held flag. Returns a zero event if there is no
    /// such payload. A payload stays held only while its proposal-value is
    /// relevant to the next period alone, so at most one blockAssembler is held
    /// at a time. Like go's, the scan order over the assemblers is unspecified.
    ///
    /// Mirrors Go's `proposalStore.resumeHeld`.
    fn resume_held(&mut self, cur: Period) -> PayloadProcessedEvent {
        let held: Vec<ProposalValue> = self
            .assemblers
            .iter()
            .filter(|(_, ea)| ea.held && !ea.assembled)
            .map(|(pv, _)| *pv)
            .collect();
        for pv in held {
            let ea = self.assemblers[&pv].clone();
            let ep = self.request_or_hold(pv, ea, cur);
            if !self.assemblers[&pv].held {
                return ep;
            }
        }
        PayloadProcessedEvent::default()
    }

    /// Returns the period whose validation request a payload of `pv` belongs
    /// to: the pinned request, or the latest period no later than `cur` for
    /// which `pv` is relevant. `ok` is false if there is no such period, and
    /// the payload is held until there is one.
    ///
    /// Mirrors Go's `proposalStore.requestKey`.
    fn request_key(&self, pv: ProposalValue, cur: Period) -> (Period, bool, bool) {
        if self.pinned == pv {
            return (Period(0), true, true);
        }
        let mut best: Option<Period> = None;
        for (&p, v) in &self.relevant {
            if p <= cur && *v == pv && best.is_none_or(|b| p > b) {
                best = Some(p);
            }
        }
        (best.unwrap_or(Period(0)), false, best.is_some())
    }

    /// Handle an event dispatched to this proposalMachineRound.
    ///
    /// Dispatches on event type and returns the resulting event.
    ///
    /// Mirrors Go's `proposalStore.handle`.
    pub fn handle(&mut self, current_period: Period, e: Event) -> Event {
        match e.event_type() {
            EventType::VoteVerified => {
                let me = match &e {
                    Event::Message(me) => me.clone(),
                    _ => panic!("proposalStore: expected MessageEvent for VoteVerified"),
                };
                let v = me
                    .input
                    .vote
                    .as_ref()
                    .expect("proposalStore: VoteVerified must have vote")
                    .clone();

                let period = v.raw_vote.period;
                let ev = self.dispatch_to_tracker(period, e);

                if ev.event_type() == EventType::ProposalAccepted {
                    let mut pae = match ev {
                        Event::ProposalAccepted(pae) => pae,
                        _ => unreachable!(),
                    };

                    let ea = self.assemblers.entry(pae.proposal).or_default();
                    ea.authenticators.push(v.clone());

                    let payload = ea.payload.clone();
                    let assembled = ea.assembled;

                    self.relevant.insert(period, pae.proposal);
                    self.trim(current_period);

                    pae.payload = payload;
                    pae.payload_ok = assembled;
                    pae.pipelined = self.resume_held(current_period);
                    return Event::ProposalAccepted(pae);
                }

                ev
            }

            EventType::PayloadPresent => {
                let me = match &e {
                    Event::Message(me) => me.clone(),
                    _ => panic!("proposalStore: expected MessageEvent for PayloadPresent"),
                };
                let up = me.input.unauthenticated_proposal.clone();
                let pv = up.value();

                let ea = match self.assemblers.get(&pv) {
                    Some(ea) => ea.clone(),
                    None => {
                        return Event::PayloadProcessed(PayloadProcessedEvent {
                            t: EventType::PayloadRejected,
                            err: Some(SerializableError::new(
                                "proposalStore: no accepting blockAssembler found on payloadPresent",
                            )),
                            ..PayloadProcessedEvent::default()
                        });
                    }
                };

                match ea.pipeline(up) {
                    Ok(new_ea) => {
                        Event::PayloadProcessed(self.request_or_hold(pv, new_ea, current_period))
                    }
                    Err(err) => Event::PayloadProcessed(PayloadProcessedEvent {
                        t: EventType::PayloadRejected,
                        err: Some(SerializableError::new(err)),
                        ..PayloadProcessedEvent::default()
                    }),
                }
            }

            EventType::PayloadVerified => {
                let me = match &e {
                    Event::Message(me) => me.clone(),
                    _ => panic!("proposalStore: expected MessageEvent for PayloadVerified"),
                };
                if me.cancelled {
                    // The payload was neither validated nor refuted, and its
                    // blockAssembler rejects later copies, so request its
                    // validation again or hold it, as if it had just been
                    // pipelined.
                    let up = me.input.unauthenticated_proposal.clone();
                    let pv = up.value();
                    return match self.assemblers.get(&pv) {
                        Some(ea) if !ea.assembled => {
                            let mut ea = ea.clone();
                            ea.pipeline = up;
                            ea.filled = true;
                            Event::PayloadProcessed(self.request_or_hold(pv, ea, current_period))
                        }
                        _ => Event::PayloadProcessed(PayloadProcessedEvent {
                            t: EventType::PayloadRejected,
                            err: me.err.clone(),
                            ..PayloadProcessedEvent::default()
                        }),
                    };
                }
                let pp = me
                    .input
                    .proposal
                    .as_ref()
                    .expect("proposalStore: PayloadVerified must have proposal")
                    .clone();
                let pv = pp.unauthenticated_proposal.value();

                let ea = match self.assemblers.get(&pv) {
                    Some(ea) => ea.clone(),
                    None => {
                        return Event::PayloadProcessed(PayloadProcessedEvent {
                            t: EventType::PayloadRejected,
                            err: Some(SerializableError::new(
                                "proposalStore: no accepting blockAssembler found on payloadVerified",
                            )),
                            ..PayloadProcessedEvent::default()
                        });
                    }
                };

                match ea.clone().bind(pp) {
                    Ok(new_ea) => {
                        let auth_vote = ea.authenticator(current_period);
                        self.assemblers.insert(pv, new_ea);

                        let staged = self.staged_value(Round(0), current_period);
                        if staged.proposal == pv {
                            return Event::Committable(CommittableEvent {
                                proposal: pv,
                                vote: auth_vote,
                                ..CommittableEvent::default()
                            });
                        }
                        Event::PayloadProcessed(PayloadProcessedEvent {
                            t: EventType::PayloadAccepted,
                            vote: auth_vote,
                            proposal: pv,
                            ..PayloadProcessedEvent::default()
                        })
                    }
                    Err(err) => Event::PayloadProcessed(PayloadProcessedEvent {
                        t: EventType::PayloadRejected,
                        err: Some(SerializableError::new(err)),
                        ..PayloadProcessedEvent::default()
                    }),
                }
            }

            EventType::NewPeriod => {
                let npe = match &e {
                    Event::NewPeriod(npe) => npe.clone(),
                    _ => panic!("proposalStore: expected NewPeriodEvent"),
                };
                let starting = npe.proposal;
                let staged = self.staged_value(Round(0), current_period);

                if starting != BOTTOM {
                    self.pinned = starting;
                } else if staged.proposal != BOTTOM {
                    self.pinned = staged.proposal;
                }

                // Clean up old periods: remove those more than 1 period behind
                // the new target period.
                let target_period = npe.period;
                let periods_to_remove: Vec<Period> = self
                    .relevant
                    .keys()
                    .filter(|per| per.0 + 1 < target_period.0)
                    .copied()
                    .collect();
                for per in periods_to_remove {
                    self.relevant.remove(&per);
                }
                self.trim(current_period);
                if npe.resume_held {
                    let ep = self.resume_held(npe.period);
                    if ep.t == EventType::PayloadPipelined {
                        return Event::PayloadProcessed(ep);
                    }
                }
                Event::Empty(EmptyEvent)
            }

            EventType::NewRound => {
                if self.assemblers.len() > 1 {
                    // This is an implementation invariant; in Go it panics
                    panic!("proposalStore: too many assemblers");
                }
                for (pv, ea) in &self.assemblers {
                    if ea.filled {
                        let auth_vote = ea.authenticator(current_period);
                        let (relevant_period, pinned) = self.last_relevant(*pv);
                        return Event::PayloadProcessed(PayloadProcessedEvent {
                            t: EventType::PayloadPipelined,
                            vote: auth_vote,
                            period: relevant_period,
                            pinned,
                            proposal: *pv,
                            unauthenticated_payload: ea.pipeline.clone(),
                            ..PayloadProcessedEvent::default()
                        });
                    }
                }
                Event::Empty(EmptyEvent)
            }

            EventType::SoftThreshold | EventType::CertThreshold => {
                let te = match &e {
                    Event::Threshold(te) => te.clone(),
                    _ => panic!("proposalStore: expected ThresholdEvent"),
                };
                let period = te.period;

                // Dispatch to the proposalTracker, which sets staging = val(threshold)
                let ev = self.dispatch_to_tracker(period, e);
                let pae = match ev {
                    Event::ProposalAccepted(pae) => pae,
                    _ => panic!("proposalStore: expected ProposalAccepted from tracker"),
                };

                // An assembler may not exist: add a new one if it does not.
                // The value is not pinned here: new period logic does that if
                // we fast forward.
                let ea = self.assemblers.entry(pae.proposal).or_default().clone();
                self.relevant.insert(period, pae.proposal);
                self.trim(current_period);

                // Resume held payloads only now that `relevant` and
                // `assemblers` reflect the threshold: a payload which the
                // threshold's value replaced in `relevant[period]` is no longer
                // tracked. `period` has started once the player handles the
                // threshold.
                let pipelined = self.resume_held(current_period.max(period));

                // Return committableEvent if the block is assembled.
                if ea.assembled {
                    return Event::Committable(CommittableEvent {
                        proposal: pae.proposal,
                        vote: ea.authenticator(current_period),
                        pipelined,
                    });
                }
                Event::ProposalAccepted(ProposalAcceptedEvent {
                    round: pae.round,
                    period: pae.period,
                    proposal: pae.proposal,
                    payload: ea.payload,
                    payload_ok: ea.assembled,
                    pipelined,
                })
            }

            EventType::ReadStaging => {
                let se = match e {
                    Event::StagingValue(se) => se,
                    _ => panic!("proposalStore: expected StagingValueEvent"),
                };
                let period = se.period;
                let mut result = {
                    let qe = Event::StagingValue(se);
                    let ev = self.dispatch_to_tracker(period, qe);
                    match ev {
                        Event::StagingValue(se) => se,
                        _ => panic!("proposalStore: expected StagingValueEvent from tracker"),
                    }
                };
                let ea = self
                    .assemblers
                    .get(&result.proposal)
                    .cloned()
                    .unwrap_or_default();
                result.committable = ea.assembled;
                result.payload = ea.payload;
                Event::StagingValue(result)
            }

            EventType::ReadLowestVote => {
                let rle = match e {
                    Event::ReadLowest(rle) => rle,
                    _ => panic!("proposalStore: expected ReadLowestEvent"),
                };
                let period = rle.period;
                let ev = self.dispatch_to_tracker(period, Event::ReadLowest(rle));
                match ev {
                    Event::ReadLowest(rle) => Event::ReadLowest(rle),
                    _ => panic!("proposalStore: expected ReadLowestEvent from tracker"),
                }
            }

            EventType::ReadWantedPayloads => {
                let mut ce = match e {
                    Event::WantedPayloads(ce) => ce,
                    _ => panic!("proposalStore: expected WantedPayloadsEvent"),
                };
                if let Some(decoding) = ce.decoding {
                    for (pv, ea) in &mut self.assemblers {
                        if pv.original_period == ce.original_period
                            && pv.original_proposer == ce.original_proposer
                            && pv.encoding_digest == decoding
                        {
                            ea.decode_attempted = true;
                        }
                    }
                    return Event::WantedPayloads(ce);
                }
                // The proposal-values of the payload's original period and
                // proposer that have neither been filled nor assembled, and
                // for which no payload was decoded.
                for (pv, ea) in &self.assemblers {
                    if pv.original_period != ce.original_period
                        || pv.original_proposer != ce.original_proposer
                    {
                        continue;
                    }
                    if !ea.assembled && !ea.filled && !ea.decode_attempted {
                        ce.encoding_digests.push(pv.encoding_digest);
                    }
                }
                Event::WantedPayloads(ce)
            }

            EventType::ReadPinned => {
                let mut se = match e {
                    Event::PinnedValue(se) => se,
                    _ => panic!("proposalStore: expected PinnedValueEvent"),
                };
                let ea = self
                    .assemblers
                    .get(&self.pinned)
                    .cloned()
                    .unwrap_or_default();
                se.proposal = self.pinned;
                se.payload_ok = ea.assembled;
                se.payload = ea.payload;
                Event::PinnedValue(se)
            }

            other => {
                panic!(
                    "proposalStore: bad event type: observed an event of type {}",
                    other
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{NewPeriodEvent, PinnedValueEvent};
    use crate::vote::RawVote;
    use algo_types::{Address, Digest};

    fn make_proposal_value(id: u8) -> ProposalValue {
        ProposalValue {
            original_period: Period(0),
            original_proposer: Address([id; 32]),
            block_digest: Digest([id; 32]),
            encoding_digest: Digest([id; 32]),
        }
    }

    #[test]
    fn block_assembler_pipeline() {
        let ba = BlockAssembler::default();
        assert!(!ba.filled);
        let up = UnauthenticatedProposal::default();
        let ba = ba.pipeline(up).expect("pipeline should succeed");
        assert!(ba.filled);
    }

    #[test]
    fn block_assembler_pipeline_already_filled() {
        let ba = BlockAssembler {
            filled: true,
            ..BlockAssembler::default()
        };
        let up = UnauthenticatedProposal::default();
        let result = ba.pipeline(up);
        assert!(result.is_err());
    }

    #[test]
    fn block_assembler_pipeline_already_assembled() {
        let ba = BlockAssembler {
            assembled: true,
            ..BlockAssembler::default()
        };
        let up = UnauthenticatedProposal::default();
        let result = ba.pipeline(up);
        assert!(result.is_err());
    }

    #[test]
    fn block_assembler_trim() {
        use crate::credential::{Credential, HashableCredential};
        use crate::VRF_PROOF_SIZE;

        let make_auth = |period: u64| Vote {
            raw_vote: RawVote {
                period: Period(period),
                ..RawVote {
                    sender: Address([0; 32]),
                    round: Round(1),
                    period: Period(period),
                    step: crate::step::Step(0),
                    proposal: BOTTOM,
                }
            },
            cred: Credential {
                weight: 1,
                vrf_out: Digest([0; 32]),
                domain_separation_enabled: true,
                hashable: HashableCredential::default(),
                proof: [0u8; VRF_PROOF_SIZE],
            },
            sig: algo_consensus_crypto::OneTimeSignature {
                sig: [0u8; 64],
                pk: [0u8; 32],
                pk_sig_old: [0u8; 64],
                pk2: [0u8; 32],
                pk1_sig: [0u8; 64],
                pk2_sig: [0u8; 64],
            },
            validated_at: std::time::Duration::ZERO,
        };

        let ba = BlockAssembler {
            authenticators: vec![make_auth(0), make_auth(1), make_auth(2)],
            ..BlockAssembler::default()
        };
        let ba = ba.trim(Period(1));
        assert_eq!(ba.authenticators.len(), 2);
        assert!(ba
            .authenticators
            .iter()
            .all(|v| v.raw_vote.period >= Period(1)));
    }

    #[test]
    fn block_assembler_msgpack_roundtrip() {
        // Mirrors go-algorand's TestMarshalUnmarshalblockAssembler /
        // TestRandomizedEncodingblockAssembler (agreement/msgp_gen_test.go):
        // roundtrip a populated (non-default) blockAssembler through msgpack.
        use crate::credential::{Credential, HashableCredential};
        use crate::events::Proposal;
        use crate::VRF_PROOF_SIZE;

        let vote = Vote {
            raw_vote: RawVote {
                sender: Address([7u8; 32]),
                round: Round(9),
                period: Period(2),
                step: crate::step::Step(3),
                proposal: make_proposal_value(0x22),
            },
            cred: Credential {
                weight: 5,
                vrf_out: Digest([9u8; 32]),
                domain_separation_enabled: true,
                hashable: HashableCredential::default(),
                proof: [0x11u8; VRF_PROOF_SIZE],
            },
            sig: algo_consensus_crypto::OneTimeSignature {
                sig: [0x22u8; 64],
                pk: [0x33u8; 32],
                pk_sig_old: [0x44u8; 64],
                pk2: [0x55u8; 32],
                pk1_sig: [0x66u8; 64],
                pk2_sig: [0x77u8; 64],
            },
            validated_at: std::time::Duration::from_millis(42),
        };
        let ba = BlockAssembler {
            pipeline: UnauthenticatedProposal::default(),
            filled: true,
            payload: Some(Proposal {
                unauthenticated_proposal: UnauthenticatedProposal {
                    original_period: Period(4),
                    ..UnauthenticatedProposal::default()
                },
                ..Default::default()
            }),
            assembled: true,
            authenticators: vec![vote],
            held: false,
            decode_attempted: false,
        };
        let bytes = rmp_serde::to_vec_named(&ba).expect("msgpack serialize");
        let decoded: BlockAssembler = rmp_serde::from_slice(&bytes).expect("msgpack decode");
        assert_eq!(decoded.filled, ba.filled);
        assert_eq!(decoded.assembled, ba.assembled);
        assert_eq!(decoded.authenticators.len(), 1);
        assert_eq!(
            decoded.authenticators[0].raw_vote.sender,
            Address([7u8; 32])
        );
        assert_eq!(
            decoded
                .payload
                .unwrap()
                .unauthenticated_proposal
                .original_period,
            Period(4)
        );
    }

    #[test]
    fn proposal_store_msgpack_roundtrip() {
        // Mirrors go-algorand's TestMarshalUnmarshalproposalStore /
        // TestRandomizedEncodingproposalStore (agreement/msgp_gen_test.go):
        // roundtrip a populated (non-default) proposalStore through msgpack.
        let mut store = ProposalStore::default();
        let pv = make_proposal_value(0xaa);
        store.relevant.insert(Period(0), pv);
        store.pinned = make_proposal_value(0xbb);
        store.assemblers.insert(pv, BlockAssembler::default());
        store.trackers.insert(Period(1), ProposalTracker::default());

        let bytes = rmp_serde::to_vec_named(&store).expect("msgpack serialize");
        let decoded: ProposalStore = rmp_serde::from_slice(&bytes).expect("msgpack decode");
        assert_eq!(decoded.relevant.get(&Period(0)), Some(&pv));
        assert_eq!(decoded.pinned, make_proposal_value(0xbb));
        assert!(decoded.assemblers.contains_key(&pv));
        assert!(decoded.trackers.contains_key(&Period(1)));
    }

    #[test]
    fn proposal_store_new_period() {
        let mut store = ProposalStore::default();
        let pv = make_proposal_value(0xaa);
        store.relevant.insert(Period(0), pv);
        store.assemblers.insert(pv, BlockAssembler::default());

        let e = Event::NewPeriod(NewPeriodEvent {
            period: Period(3),
            proposal: BOTTOM,
            resume_held: false,
        });
        let result = store.handle(Period(0), e);
        assert_eq!(result.event_type(), EventType::None);
        // Period 0 should have been removed since 0 + 1 < 3
        assert!(!store.relevant.contains_key(&Period(0)));
    }

    #[test]
    fn proposal_store_new_round_empty() {
        let mut store = ProposalStore::default();
        let e = Event::NewRound(crate::events::NewRoundEvent);
        let result = store.handle(Period(0), e);
        assert_eq!(result.event_type(), EventType::None);
    }

    #[test]
    fn proposal_store_read_pinned_empty() {
        let mut store = ProposalStore::default();
        let e = Event::PinnedValue(PinnedValueEvent::default());
        let result = store.handle(Period(0), e);
        assert_eq!(result.event_type(), EventType::ReadPinned);
        if let Event::PinnedValue(pve) = result {
            assert_eq!(pve.proposal, BOTTOM);
            assert!(!pve.payload_ok);
        } else {
            panic!("expected PinnedValue");
        }
    }

    /// Extract the `err` field's message from a `PayloadProcessed` event,
    /// panicking if the event isn't `PayloadProcessed` or carries no error.
    fn expect_payload_rejected_err(e: Event) -> String {
        match e {
            Event::PayloadProcessed(pe) => {
                assert_eq!(pe.t, EventType::PayloadRejected);
                pe.err.expect("PayloadRejected event must carry an err").0
            }
            other => panic!("expected PayloadProcessed(PayloadRejected), got {other:?}"),
        }
    }

    /// Port of go-algorand's `TestProposalStoreHandle`
    /// (`agreement/proposalStore_test.go:473`).
    ///
    /// Go's version drives `proposalStore.handle` directly through a full
    /// sequence of `payloadPresent`/`payloadVerified`/`newPeriodEvent`
    /// scenarios (valid + each rejection branch) plus the `newRoundEvent`
    /// "too many assemblers" implementation-invariant panic. This ports
    /// the same sequence against `ProposalStore::handle`, asserting on
    /// both the returned `EventType` and (where Go asserts on
    /// `makeSerErrStr(...)`) the exact rejection-reason string, so a
    /// future edit to any of these error messages or branch conditions is
    /// caught here rather than only by go-algorand's own test suite.
    #[test]
    fn proposal_store_handle_full_sequence() {
        let proposer = Address([0x11; 32]);
        let period = Period(0);
        let payload = proposal_for_regression(period, proposer);
        let pv = payload.unauthenticated_proposal.value();

        // 1. payloadPresent with no accepting blockAssembler -> rejected.
        let mut store = ProposalStore::default();
        let res = store.handle(
            period,
            payload_event(EventType::PayloadPresent, payload.clone()),
        );
        assert_eq!(
            expect_payload_rejected_err(res),
            "proposalStore: no accepting blockAssembler found on payloadPresent"
        );

        // 2. Install an accepting (empty, unfilled) assembler -> a valid
        //    payloadPresent pipelines the proposal.
        store.assemblers.insert(pv, BlockAssembler::default());
        store.relevant.insert(period, pv);
        store.pinned = pv;
        let res = store.handle(
            period,
            payload_event(EventType::PayloadPresent, payload.clone()),
        );
        assert_eq!(res.event_type(), EventType::PayloadPipelined);

        // 3. The same payloadPresent again -> blockAssembler is now
        //    `filled`, so pipelining is rejected as redundant.
        let res = store.handle(
            period,
            payload_event(EventType::PayloadPresent, payload.clone()),
        );
        assert_eq!(
            expect_payload_rejected_err(res),
            "blockAssembler.pipeline: already filled"
        );

        // 4. payloadVerified with no accepting blockAssembler -> rejected
        //    (fresh store; nothing pipelined for this proposal-value yet).
        let mut store2 = ProposalStore::default();
        let res = store2.handle(
            period,
            payload_event(EventType::PayloadVerified, payload.clone()),
        );
        assert_eq!(
            expect_payload_rejected_err(res),
            "proposalStore: no accepting blockAssembler found on payloadVerified"
        );

        // 5. Install an accepting assembler -> a valid payloadVerified is
        //    accepted (bound to the blockAssembler).
        store2.assemblers.insert(pv, BlockAssembler::default());
        store2.relevant.insert(period, pv);
        store2.pinned = pv;
        let res = store2.handle(
            period,
            payload_event(EventType::PayloadVerified, payload.clone()),
        );
        assert_eq!(res.event_type(), EventType::PayloadAccepted);

        // 6. The same payloadVerified again -> blockAssembler is now
        //    `assembled`, so binding is rejected as redundant.
        let res = store2.handle(
            period,
            payload_event(EventType::PayloadVerified, payload.clone()),
        );
        assert_eq!(
            expect_payload_rejected_err(res),
            "blockAssembler.pipeline: already assembled"
        );

        // 7. newPeriodEvent: a period already present in `relevant` (the
        //    proposal is still current) returns emptyEvent without
        //    mutating `pinned` away from what step 5 set.
        let res = store2.handle(
            period,
            Event::NewPeriod(NewPeriodEvent {
                period: Period(3),
                proposal: pv,
                resume_held: false,
            }),
        );
        assert_eq!(res.event_type(), EventType::None);
        assert_eq!(store2.pinned, pv);

        // 8. newPeriodEvent with `proposal == BOTTOM`: falls back to
        //    whatever is currently staged (nothing staged here), so
        //    `pinned` is left unchanged and the event is still empty.
        let res = store2.handle(
            period,
            Event::NewPeriod(NewPeriodEvent {
                period: Period(4),
                proposal: BOTTOM,
                resume_held: false,
            }),
        );
        assert_eq!(res.event_type(), EventType::None);
        assert_eq!(store2.pinned, pv);
    }

    /// Port of the `newRoundEvent` half of go-algorand's
    /// `TestProposalStoreHandle` (`agreement/proposalStore_test.go:601`),
    /// which asserts `require.Panics` when `proposalStore.handle`
    /// receives a `newRoundEvent` while more than one blockAssembler is
    /// present (`assemblers` should be trimmed to at most one entry by
    /// round-transition time; seeing more is an implementation
    /// invariant violation in both go-algorand and this port).
    #[test]
    fn proposal_store_new_round_too_many_assemblers_panics() {
        let mut store = ProposalStore::default();
        store
            .assemblers
            .insert(make_proposal_value(1), BlockAssembler::default());
        store
            .assemblers
            .insert(make_proposal_value(2), BlockAssembler::default());

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.handle(Period(0), Event::NewRound(crate::events::NewRoundEvent))
        }));
        assert!(
            result.is_err(),
            "handle(NewRound) with >1 assembler must panic, mirroring go's \
             `proposalStore: too many assemblers` invariant check"
        );
    }

    // ───────────────────────────────────────────────────────────────────
    // BF-5 tests (TASK-94): port of go-algorand
    // agreement/proposalStore_test.go.
    //
    // Two are regression tests for shipped Go bugs (b29ea57 and 39387501)
    // that previously corrupted proposal-store state for proposals across
    // period transitions. Without Rust counterparts those bugs could
    // silently re-emerge.
    // ───────────────────────────────────────────────────────────────────

    /// Build a `Vote` for the given period — only the `period` field is
    /// inspected by `BlockAssembler::authenticator`, so the rest is
    /// zero-filled to keep the helper minimal. Mirrors Go's
    /// `makeVoteTesting` shape (which fabricates an OTS-signed vote)
    /// reduced to what `authenticator()` actually reads.
    fn vote_in_period(period: Period) -> Vote {
        use crate::credential::{Credential, HashableCredential};
        use crate::VRF_PROOF_SIZE;
        Vote {
            raw_vote: RawVote {
                sender: Address([0u8; 32]),
                round: Round(1),
                period,
                step: crate::step::Step(0),
                proposal: BOTTOM,
            },
            cred: Credential {
                weight: 1,
                vrf_out: Digest([0u8; 32]),
                domain_separation_enabled: true,
                hashable: HashableCredential::default(),
                proof: [0u8; VRF_PROOF_SIZE],
            },
            sig: algo_consensus_crypto::OneTimeSignature {
                sig: [0u8; 64],
                pk: [0u8; 32],
                pk_sig_old: [0u8; 64],
                pk2: [0u8; 32],
                pk1_sig: [0u8; 64],
                pk2_sig: [0u8; 64],
            },
            validated_at: std::time::Duration::ZERO,
        }
    }

    // -- TestBlockAssemblerBind -----------------------------------------

    /// First bind on a fresh assembler must succeed. Mirrors the
    /// `assembled: false` row of go-algorand's `TestBlockAssemblerBind`.
    #[test]
    fn block_assembler_bind_accepts_first() {
        let ba = BlockAssembler::default();
        let result = ba.bind(Proposal::default());
        let bound = result.expect("first bind should succeed");
        assert!(bound.assembled, "bind sets assembled = true");
        assert!(bound.payload.is_some(), "bind stores payload");
    }

    /// Second bind on an already-assembled assembler must fail. Mirrors
    /// the `assembled: true` row of `TestBlockAssemblerBind`.
    #[test]
    fn block_assembler_bind_rejects_double() {
        let ba = BlockAssembler {
            assembled: true,
            ..BlockAssembler::default()
        };
        let result = ba.bind(Proposal::default());
        assert!(
            result.is_err(),
            "bind on already-assembled must reject (Go: 'already assembled')",
        );
    }

    // -- TestBlockAssemblerAuthenticator --------------------------------

    /// `authenticator(p)` returns the first vote whose period matches.
    /// Mirrors the "test with vote authenticators" row of Go's
    /// `TestBlockAssemblerAuthenticator`.
    #[test]
    fn block_assembler_authenticator_returns_first_vote() {
        let v = vote_in_period(Period(0));
        let ba = BlockAssembler {
            authenticators: vec![v.clone()],
            ..BlockAssembler::default()
        };
        let got = ba.authenticator(Period(0)).expect("expected matching vote");
        // Identity check via raw_vote — the helper zeroes the cred/sig,
        // so RawVote equality is the meaningful comparison.
        assert_eq!(got.raw_vote, v.raw_vote);
    }

    /// `authenticator(p)` returns `None` when no votes are stored. Go
    /// returns the zero `vote{}`; Rust returns `Option::None` — same
    /// semantics. Mirrors the "no vote authenticators" row.
    /// The payload keeps the time its first message arrived at.
    #[test]
    fn a_bound_payload_has_the_time_of_its_arrival() {
        let arrived = std::time::Duration::from_millis(1234);
        let up = UnauthenticatedProposal {
            received_at: arrived,
            ..UnauthenticatedProposal::default()
        };
        let ba = BlockAssembler::default().pipeline(up).unwrap();
        let ba = ba.bind(Proposal::default()).unwrap();
        assert_eq!(ba.payload.unwrap().received_at, arrived);
    }

    /// go's `lastRelevant`, which says for a payload that waited for its round
    /// whose validation request it belongs to.
    #[test]
    fn a_waiting_payload_belongs_to_the_pinned_or_latest_request() {
        let [pv, other] = [1, 2].map(make_proposal_value);
        let waiting = BlockAssembler {
            filled: true,
            authenticators: vec![vote_in_period(Period(2))],
            ..BlockAssembler::default()
        };
        for (pinned, relevant, want) in [
            (pv, vec![(1, pv)], (Period(0), true)),
            (
                other,
                vec![(1, pv), (3, pv), (4, other)],
                (Period(3), false),
            ),
            (BOTTOM, vec![(4, other)], (Period(0), false)),
        ] {
            let relevant = relevant.into_iter().map(|(p, v)| (Period(p), v));
            let mut store = ProposalStore {
                pinned,
                relevant: relevant.collect(),
                assemblers: [(pv, waiting.clone())].into(),
                ..ProposalStore::default()
            };
            let e = store.handle(Period(2), Event::NewRound(crate::events::NewRoundEvent));
            let Event::PayloadProcessed(e) = e else {
                panic!("{e:?}");
            };
            assert_eq!((e.t, e.proposal), (EventType::PayloadPipelined, pv));
            assert_eq!((e.period, e.pinned), want);
            assert_eq!(e.vote.unwrap().raw_vote.period, Period(2));
        }
    }

    #[test]
    fn block_assembler_authenticator_returns_empty_when_none() {
        let ba = BlockAssembler::default();
        assert!(ba.authenticator(Period(0)).is_none());
    }

    // -- TestProposalStoreGetPinnedValue (with-payload) -----------------

    /// Once a `PayloadVerified` event lands an assembled `Proposal` for
    /// the pinned value, a subsequent `ReadPinned` must return both the
    /// proposal AND the payload (with `payload_ok = true`). Pre-PR Rust
    /// only covered the empty/no-payload case; this fills the with-
    /// payload gap that go-algorand's `TestProposalStoreGetPinnedValue`
    /// asserts.
    #[test]
    fn proposal_store_get_pinned_value_with_payload() {
        // Build a payload whose `value()` is non-bottom so we have a
        // distinct PV to pin. `Proposal::default()` would value() to
        // BOTTOM (all-zero originals), so set `original_proposer` to
        // a non-zero address.
        let mut payload = Proposal::default();
        payload.unauthenticated_proposal.original_proposer = Address([0xa1; 32]);
        let pv = payload.unauthenticated_proposal.value();
        assert_ne!(pv, BOTTOM, "test fixture must produce non-bottom pv");

        // Pre-seed the pinned slot AND a default assembler under the
        // matching pv. Mirrors Go's white-box setup: pin the value,
        // then drive PayloadVerified through `handle()` to bind the
        // payload to the pinned assembler.
        let mut store = ProposalStore {
            pinned: pv,
            ..ProposalStore::default()
        };
        store.assemblers.insert(pv, BlockAssembler::default());

        // 1. Without an assembled payload yet: ReadPinned returns the
        //    pinned proposal but `payload_ok = false`.
        let result = store.handle(Period(0), Event::PinnedValue(PinnedValueEvent::default()));
        if let Event::PinnedValue(pve) = result {
            assert_eq!(pve.proposal, pv);
            assert!(!pve.payload_ok, "no payload yet → payload_ok must be false");
        } else {
            panic!("expected PinnedValue event");
        }

        // 2. Drive PayloadVerified through `handle()` — this exercises
        //    the assembler-lookup + bind() round trip rather than
        //    white-boxing it. Should return PayloadAccepted (no
        //    matching staging proposal at current_period=0, so we
        //    don't get Committable).
        let res = store.handle(
            Period(0),
            payload_event(EventType::PayloadVerified, payload.clone()),
        );
        assert_eq!(
            res.event_type(),
            EventType::PayloadAccepted,
            "PayloadVerified path must accept the payload",
        );

        // 3. ReadPinned now returns the proposal AND the payload.
        let result = store.handle(Period(0), Event::PinnedValue(PinnedValueEvent::default()));
        if let Event::PinnedValue(pve) = result {
            assert_eq!(pve.proposal, pv);
            assert!(pve.payload_ok, "pinned with assembled payload → payload_ok");
            let returned = pve.payload.expect("payload must be returned");
            // Mirrors Go's `returnEvent.Payload.value() == proposalV`.
            assert_eq!(returned.unauthenticated_proposal.value(), pv);
        } else {
            panic!("expected PinnedValue event");
        }
    }

    // -- Regression tests for shipped Go bugs ---------------------------

    /// Build a minimal authenticated `Proposal` whose
    /// `unauthenticated_proposal` carries the given `original_period`
    /// and `original_proposer`. Mirrors the
    /// `proposal{ unauthenticatedProposal: unauthenticatedProposal{ ... }}`
    /// pattern in Go's regression tests.
    fn proposal_for_regression(original_period: Period, proposer: Address) -> Proposal {
        Proposal {
            unauthenticated_proposal: UnauthenticatedProposal {
                original_period,
                original_proposer: proposer,
                ..UnauthenticatedProposal::default()
            },
            ..Proposal::default()
        }
    }

    /// Build a vote-verified `MessageEvent` carrying the proposal's value
    /// in `raw_vote.proposal`. Mirrors Go's
    /// `messageEvent{T: voteVerified, Input: msg}` shape.
    fn vote_verified_event(
        round: Round,
        period: Period,
        sender: Address,
        pv: ProposalValue,
    ) -> Event {
        let v = Vote {
            raw_vote: RawVote {
                sender,
                round,
                period,
                step: crate::step::Step(0),
                proposal: pv,
            },
            ..vote_in_period(period)
        };
        Event::Message(crate::events::MessageEvent {
            t: EventType::VoteVerified,
            input: crate::events::InternalMessage {
                vote: Some(v.clone()),
                unauthenticated_vote: v.to_unauthenticated(),
                ..crate::events::InternalMessage::default()
            },
            ..crate::events::MessageEvent::default()
        })
    }

    /// Build a payload-verified or payload-present `MessageEvent`
    /// carrying the given proposal. Choose the event type via `t`.
    fn payload_event(t: EventType, payload: Proposal) -> Event {
        Event::Message(crate::events::MessageEvent {
            t,
            input: crate::events::InternalMessage {
                proposal: Some(payload.clone()),
                unauthenticated_proposal: payload.unauthenticated_proposal,
                ..crate::events::InternalMessage::default()
            },
            ..crate::events::MessageEvent::default()
        })
    }

    /// Regression for go-algorand bug `b29ea57` (port of
    /// `TestProposalStoreRegressionBlockRedeliveryBug_b29ea57`).
    ///
    /// **What the bug was:** When the proposal-store handled two
    /// proposals with different `OriginalPeriod` fields (e.g., one from
    /// period 1 reproposed and one freshly proposed in period 2), the
    /// store could mistake the second proposal's payload for a duplicate
    /// of the first and reject it. The fix in commit `b29ea57` ensured
    /// the proposal-value's `original_period` is part of the key, so the
    /// two payloads are tracked under distinct assemblers.
    ///
    /// **What this test guards:** drive period 1 + period 2 through the
    /// store; both payloads must be ACCEPTED (not REJECTED). Repeats 10
    /// times because Go's `HashMap` iteration order made the bug
    /// intermittent.
    #[test]
    fn proposal_store_regression_block_redelivery_b29ea57() {
        let cur_round = Round(10);
        let proposer = Address([0xab; 32]);

        for _ in 0..10 {
            let mut store = ProposalStore::default();

            // Period 1.
            let pay1 = proposal_for_regression(Period(1), proposer);
            let pv1 = pay1.unauthenticated_proposal.value();
            assert_eq!(
                store
                    .handle(
                        Period(0),
                        Event::NewPeriod(NewPeriodEvent {
                            period: Period(1),
                            proposal: BOTTOM,
                            resume_held: false,
                        })
                    )
                    .event_type(),
                EventType::None,
            );
            let res = store.handle(
                Period(0),
                vote_verified_event(cur_round, Period(1), proposer, pv1),
            );
            assert_eq!(res.event_type(), EventType::ProposalAccepted);
            let res = store.handle(Period(0), payload_event(EventType::PayloadVerified, pay1));
            assert_eq!(res.event_type(), EventType::PayloadAccepted);

            // Period 2 — a *different* proposal value (different
            // original_period AND different encoding_digest because the
            // unauthenticated_proposal's `original_period` is part of
            // the canonical encoding).
            let pay2 = proposal_for_regression(Period(2), proposer);
            let pv2 = pay2.unauthenticated_proposal.value();
            assert_ne!(pv1, pv2, "test malformed: PVs must differ across periods");

            assert_eq!(
                store
                    .handle(
                        Period(0),
                        Event::NewPeriod(NewPeriodEvent {
                            period: Period(2),
                            proposal: BOTTOM,
                            resume_held: false,
                        })
                    )
                    .event_type(),
                EventType::None,
            );
            let res = store.handle(
                Period(0),
                vote_verified_event(cur_round, Period(2), proposer, pv2),
            );
            assert_eq!(res.event_type(), EventType::ProposalAccepted);

            let res = store.handle(Period(0), payload_event(EventType::PayloadVerified, pay2));
            assert_ne!(
                res.event_type(),
                EventType::PayloadRejected,
                "bug b29ea57: payload from new original period was rejected as duplicate",
            );
            assert_eq!(res.event_type(), EventType::PayloadAccepted);
        }
    }

    /// Regression for go-algorand bug `39387501` (port of
    /// `TestProposalStoreRegressionWrongPipelinePeriodBug_39387501`).
    ///
    /// **What the bug was:** Go's old `lastRelevant(pv)` returned the
    /// highest period for which ANY proposal-value was relevant — it
    /// ignored the requested `pv` argument. So when a period-1 payload
    /// arrived after the store had already recorded `relevant[2] = pv2`,
    /// the lookup attributed the period-1 payload to period 2.
    /// Downstream consumers used the returned `period` to attribute the
    /// payload to the wrong relevant slot. The fix made `lastRelevant`
    /// search only entries whose value equals the requested `pv`, so a
    /// period-1 payload bound to `pv1` correctly reports period 1
    /// regardless of what later periods have recorded.
    ///
    /// **What this test guards:** after period transitions and out-of-
    /// order payload arrivals, the `PayloadPipelined` event for a
    /// payload bound to a period-1 PV must report `period = 1`, not
    /// the current period.
    #[test]
    fn proposal_store_regression_wrong_pipeline_period_39387501() {
        let cur_round = Round(10);
        let proposer = Address([0xcd; 32]);
        let mut store = ProposalStore::default();

        let pay1 = proposal_for_regression(Period(1), proposer);
        let pv1 = pay1.unauthenticated_proposal.value();
        let pay2 = proposal_for_regression(Period(2), proposer);
        let pv2 = pay2.unauthenticated_proposal.value();
        assert_ne!(pv1, pv2);

        // Period 1: NewPeriod + voteVerified (binds assembler entry under pv1).
        store.handle(
            Period(0),
            Event::NewPeriod(NewPeriodEvent {
                period: Period(1),
                proposal: BOTTOM,
                resume_held: false,
            }),
        );
        let res = store.handle(
            Period(0),
            vote_verified_event(cur_round, Period(1), proposer, pv1),
        );
        assert_eq!(res.event_type(), EventType::ProposalAccepted);

        // Period 2: NewPeriod + voteVerified (binds assembler under pv2).
        store.handle(
            Period(0),
            Event::NewPeriod(NewPeriodEvent {
                period: Period(2),
                proposal: BOTTOM,
                resume_held: false,
            }),
        );
        // The player is in period 2 from here on. A payload for a period that
        // has not started is held, and its event leaves `period` unset.
        let res = store.handle(
            Period(2),
            vote_verified_event(cur_round, Period(2), proposer, pv2),
        );
        assert_eq!(res.event_type(), EventType::ProposalAccepted);

        // PayloadPresent for pay2 — pipelined with period == 2.
        let res = store.handle(Period(2), payload_event(EventType::PayloadPresent, pay2));
        assert_eq!(res.event_type(), EventType::PayloadPipelined);
        if let Event::PayloadProcessed(pe) = res {
            assert_eq!(pe.period, Period(2));
        } else {
            panic!("expected PayloadProcessed event");
        }

        // PayloadPresent for pay1, arriving AFTER pay2 — must report
        // period = 1 (its own period), NOT period = 2 (current).
        let res = store.handle(Period(2), payload_event(EventType::PayloadPresent, pay1));
        assert_eq!(res.event_type(), EventType::PayloadPipelined);
        if let Event::PayloadProcessed(pe) = res {
            assert_ne!(
                pe.period,
                Period(2),
                "bug 39387501: out-of-order period-1 payload reported as period 2",
            );
            assert_eq!(pe.period, Period(1));
        } else {
            panic!("expected PayloadProcessed event");
        }
    }

    /// go's `held` is not serialized: after a crash, agreement does not
    /// request validation of a held payload. Neither is `decodeAttempted`:
    /// after a restart, one more payload is decoded for such a proposal-value.
    #[test]
    fn block_assembler_held_and_decode_attempted_are_not_serialized() {
        let ba = BlockAssembler {
            held: true,
            decode_attempted: true,
            filled: true,
            ..BlockAssembler::default()
        };
        let bytes = rmp_serde::to_vec_named(&ba).expect("serialize");
        let decoded: BlockAssembler = rmp_serde::from_slice(&bytes).expect("decode");
        assert!(decoded.filled);
        assert!(!decoded.held);
        assert!(!decoded.decode_attempted);
    }

    /// `requestKey`/`requestOrHold`/`resumeHeld` (go v5.1.1): a payload whose
    /// value is relevant only to a period after the player's is held without
    /// a validation request, and resumed once a started period is interested.
    #[test]
    fn payload_for_a_future_period_is_held_then_resumed() {
        let pv = make_proposal_value(0xaa);
        let mut store = ProposalStore::default();
        store.relevant.insert(Period(1), pv);
        let ea = BlockAssembler {
            filled: true,
            ..BlockAssembler::default()
        };
        store.assemblers.insert(pv, ea);

        let held = store.request_or_hold(pv, store.assemblers[&pv].clone(), Period(0));
        assert!(held.held);
        assert_eq!(
            held.period,
            Period(0),
            "period is not set for a held payload"
        );
        assert!(store.assemblers[&pv].held);
        assert_eq!(store.resume_held(Period(0)).t, EventType::None);

        let resumed = store.resume_held(Period(1));
        assert_eq!(resumed.t, EventType::PayloadPipelined);
        assert!(!resumed.held);
        assert_eq!(resumed.period, Period(1));
        assert!(!store.assemblers[&pv].held);
        assert_eq!(store.resume_held(Period(1)).t, EventType::None);

        // a pinned value is never held
        store.pinned = pv;
        store.relevant.clear();
        let pinned = store.request_or_hold(pv, store.assemblers[&pv].clone(), Period(0));
        assert!(pinned.pinned && !pinned.held);
    }

    #[test]
    fn proposal_store_read_staging() {
        let mut store = ProposalStore::default();
        let se = StagingValueEvent {
            round: Round(1),
            period: Period(0),
            ..StagingValueEvent::default()
        };
        let result = store.handle(Period(0), Event::StagingValue(se));
        assert_eq!(result.event_type(), EventType::ReadStaging);
        if let Event::StagingValue(se) = result {
            assert_eq!(se.proposal, BOTTOM);
        } else {
            panic!("expected StagingValue");
        }
    }
}
