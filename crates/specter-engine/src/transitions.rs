//! Per-input dispatch handlers.
//!
//! Each `on_*` method handles one [`specter_core::Input`] variant for one Profile. Logic that fits
//! in one row of the transition table stays inline; logic shared across rows (e.g., emit Effects on
//! Standard stable verdict) is factored into private helpers within this module.

use crate::Engine;
use crate::coverage::CoverageClass;
use crate::engine::is_timer_referenced;
use crate::graft::{Committed, Over, claim_departed, graft};
use crate::probe::{DescentOutcome, ProfileProbeRoute, ProofOutcome, WalkerContractViolation};
use crate::watch::reask_watch;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    AbsorbMode, ActiveBurst, AwaitVerdict, BurstFinish, ClassSet, Deadline, Denial, DescentEntry,
    DescentRemaining, DetachReason, Diagnostic, EffectCompletion, EffectKey, EffectOutcome,
    FsEvent, NonEmptyPathSet, Noted, OverflowScope, Owed, PathSet, PostFirePhase, PreFirePhase,
    ProbeFailure, ProbeResponse, Profile, ProfileId, ProfileState, ProofAuthority,
    QuiescenceVerdict, Reach, Reopened, ResourceId, ResourceKind, StepOutput, SubId, SubRef,
    SubRegistryDiff, TimerId, TimerKind, TreeSnapshot, Unsettled, diff_leaf, quiescence_verdict,
    reopens,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Engine {
    /// Dispatch an [`FsEvent`] for `resource`.
    ///
    /// Routing:
    /// 1. Idempotence guard — `watch_demand == 0` ⇒ `EventOnUnwatchedResource` + drop (race between
    ///    `Unwatch` and the Sensor's drain).
    /// 2. The slot's carriers ([`Self::classify_event_carriers`]): a departure is the slot's object
    ///    leaving its name ([`Self::depart`]), a change has them look again ([`Self::reobserve`]).
    ///    Descent prefix and parent watches register STRUCTURE-only, so carrier dispatch is
    ///    unfiltered.
    /// 3. Per covering Profile:
    ///    - A departure at the anchor is the anchor's, whatever its mask ([`Self::depart_anchor`])
    ///      — uniform across static, mixed, and minted Profiles.
    ///    - Any other event whose classes — a departure's by [`departure_class`] — the Profile's
    ///      `events` hold none of drops with `EventClassDropped` before driving the burst, at the
    ///      anchor as below it.
    ///    - A mask-admitted change at a slot the Profile holds as a boundary — a directory its shape
    ///      lists but does not descend into — cannot move its proof object, and drops with
    ///      `EventOutsideProofObject`; a departure there does not (the proof-relevance guard below).
    ///    - What passes drives the burst (`drive_burst`).
    pub(crate) fn on_fs_event(
        &mut self, resource: ResourceId, event: FsEvent, now: Instant, out: &mut StepOutput,
    ) {
        // Idempotence + the single pre-dispatch resource resolution. One `tree.get`: a stale id or
        // `watch_demand == 0` is a race between Unwatch and the Sensor's drain (drop with
        // `EventOnUnwatchedResource`). A live, watched slot yields what the event says, noted here
        // — pre-dispatch, off the proven-live `&Resource`. Its path is the staleness-immune
        // historical fact the burst accumulators need: a later covering dispatch can reap the slot,
        // so a post-dispatch `path_of` would be fallible exactly where the obligation must not lose
        // an entry.
        let Some(r) = self.tree.get(resource) else {
            out.diagnostics.push(Diagnostic::EventOnUnwatchedResource { resource });
            return;
        };
        if r.watch_demand() == 0 {
            out.diagnostics.push(Diagnostic::EventOnUnwatchedResource { resource });
            return;
        }
        // Noted once, the same to every Profile the event reaches, off an `Arc::clone` of the slot's
        // materialised path — an O(1) refcount bump, total by construction (the slot is live). The
        // kind, which gives a departure its class, is read off the live slot too: the departure's
        // own dispatch below can reap it. An unprobed slot reads as File-shape (`kind_or_file`).
        let noted = Noted::new(Arc::clone(r.path()), &event);
        let resource_kind = r.kind_or_file();

        let carriers = self.classify_event_carriers(resource);
        let classes = match event {
            FsEvent::Changed(classes) => {
                self.reobserve(&carriers, out);
                classes
            }
            FsEvent::Gone(_) => {
                self.depart(resource, &carriers, now, out);
                departure_class(resource_kind)
            }
        };

        // Find covering Profiles (anchor or any covering ancestor). For P4 single-Profile this
        // resolves to 0 or 1; P5 multi-Profile dispatches to each in encounter order.
        let covering = crate::coverage::covering_profiles(
            &self.tree,
            &self.profiles,
            resource,
            &mut self.coverage_scratch,
        );
        if covering.is_empty() && carriers.is_empty() {
            // No consumer: covered by no Profile, no in-flight descent, no recovery kicked off. Emit
            // `EventNoConsumer` (a benign "watched but no listener" signal — typically a
            // `WatchRootParent` event for an entry we don't track) and drop. Distinct from
            // `EventOnUnwatchedResource` (the `watch_demand == 0` race earlier) so log levels can
            // diverge.
            out.diagnostics.push(Diagnostic::EventNoConsumer { resource });
            return;
        }

        // Class-aware routing: per-Profile dispatch reads `classes` against the Profile's `events`
        // (every Sub on a Profile shares the same mask, so the union is each Sub's mask).
        for (profile_id, class) in covering {
            let Some((is_anchor, profile_events)) =
                self.profiles.get(profile_id).map(|p| (p.resource() == resource, p.events()))
            else {
                continue;
            };

            let driven = if is_anchor && matches!(event, FsEvent::Gone(_)) {
                // An anchor's departure, which no mask opts out of.
                self.depart_anchor(profile_id, out)
            } else if !profile_events.intersects(classes) {
                // An event whose classes the Profile's `events` hold none of drops here, before
                // `drive_burst` tells the pre-fire or post-fire burst — at the anchor as below it:
                // a slot two claims share reports the classes either registered.
                out.diagnostics.push(Diagnostic::EventClassDropped {
                    resource,
                    event,
                    profile: profile_id,
                });
                continue;
            } else if matches!(event, FsEvent::Changed(_))
                && matches!(class, CoverageClass::Boundary)
            {
                // Proof-relevance guard: of a boundary — a directory the shape lists but does not
                // descend into; never the anchor, which is Interior — the proof object folds only
                // its identity, where its parent lists it, so no change at one can move it. Such a
                // change drops before `drive_burst`: it neither opens a burst, which could only
                // conclude on its baseline, nor extends one. A departure moves that identity, and
                // drives: a discovery terminus's deletion drives the discovery burst beside its
                // parent chain directory's own STRUCTURE event.
                out.diagnostics.push(Diagnostic::EventOutsideProofObject {
                    resource,
                    event,
                    profile: profile_id,
                });
                continue;
            } else {
                // A change that passes the filter, or a covered descendant's departure, drives the
                // burst; the next probe response reconciles a departed slot through the
                // diff-against-prior pass.
                self.drive_burst(profile_id, &noted, Said::Event, now, out)
            };
            if driven == Driven::Absorbed {
                out.diagnostics.push(Diagnostic::EventAbsorbedByRun {
                    profile: profile_id,
                    resource,
                    event,
                });
            }
        }
    }

    /// Re-enter recovery descent for a [`ProfileState::Parked`] Profile — the single park exit every
    /// recovery trigger converges on: the event-scan arm of [`Self::classify_event_carriers`] (a
    /// `structure` change at `watch_root_parent` or at the co-claimed anchor slot),
    /// `on_sensor_overflow`'s Parked arm, and `join_profile`'s `Join::Parked` re-arm. **Every park
    /// exit is a descent entry, never a Seed** — a parked anchor may be gone or refused, so its exit
    /// probes for it first, and only the descent's terminus, finding it, runs the tail that
    /// re-installs the claim, the anchor watch and the parent edge (`seed_at_anchor`).
    ///
    /// **The prefix is re-derived from the Profile, not the trigger.** `watch_root_parent` when
    /// cached, else `tree.parent(anchor)` (the Tree chain is retained by the anchor back-ref, so
    /// the parent resolves for every non-root anchor) — so a channel-bearing park, a channel-less
    /// park reached by an anchor-slot event or an overflow, and a re-attach all enter the same
    /// single-segment descent. Descent is self-correcting (a probe at a disk-absent prefix answers
    /// `Vanished` → rewind toward `/`), so any Tree-derived entry is safe; a re-rejected prefix watch
    /// re-purges to `Parked` — converges, no loop within a step. A root anchor with no parent stays
    /// parked (degenerate — nothing to descend from).
    ///
    /// **Fallback, not the primary recovery route.** Every *observed* loss (anchor-terminal event,
    /// probe `Vanished`, kind mismatch) re-enters descent inside the loss step itself via
    /// [`Self::finalize_anchor_lost_and_descend`], so this arm never sees those Profiles — they are
    /// `Pending` before any later trigger can arrive. What parks and needs this arm: the
    /// probe-`Failed { Denied }` terminals, the watch-rejection purges, and an observed loss with
    /// no recovery parent.
    ///
    /// **Unwitnessed entry — the trigger does not latch the descent's appearance witness.** The
    /// selecting event can be sibling churn entirely out of the Sub's scope (and an overflow / a
    /// re-attach carries no observation at all); latching it would measure an anchor that never left
    /// against absence. A genuine replacement is witnessed by the probes themselves: an entry probe
    /// finding the anchor absent records the absence half, and the later probe that finds it
    /// completes the appearance — descent-wide semantics, not a recovery special case. Either way
    /// the return is measured against the baseline the loss left; an anchor never read before its
    /// loss pins what it returns with, where the entry probe finds it already present.
    ///
    /// **Recovery overlap.** A channel-bearing park's parent already holds `+1 STRUCTURE` from
    /// `Profile.watch_root_parent` (set at the original anchor materialization, never cleared on
    /// anchor loss). The helper bumps another `+1` for the descent contribution; the refcount sums
    /// to `+2`. The descent contribution drops at re-materialization while the `watch_root_parent`
    /// contribution persists — see the rustdoc on `enter_pending_descent` for the full lifecycle.
    pub(crate) fn start_pending_recovery(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        let Some(parent) = p.watch_root_parent().or_else(|| self.tree.parent(p.resource())) else {
            return;
        };
        self.enter_anchor_recovery_descent(profile_id, parent, DescentEntry::Park, out);
    }

    /// Shared single-segment descent entry for anchor recovery: the anchor's segment becomes the
    /// sole remaining component and `parent` the descent prefix. Both recovery producers funnel here
    /// — the park exit ([`Self::start_pending_recovery`]: parent / anchor-slot event, overflow,
    /// re-attach — unwitnessed) and the observed-loss wrapper
    /// ([`Self::finalize_anchor_lost_and_descend`], witnessed) — differing only in their entry.
    ///
    /// The early returns are structural no-recovery cases, not races: a reaped Profile has nothing
    /// to recover, and an anchor with no segment name (the FS root) has no parent to descend from.
    fn enter_anchor_recovery_descent(
        &mut self, profile_id: ProfileId, parent: ResourceId, entry: DescentEntry,
        out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        let Some(anchor_name) = self.tree.name(anchor).map(CompactString::from) else {
            return;
        };
        // `vec![anchor_name]` is non-empty by construction, so the `from_vec` discriminant is
        // structurally `Some`. `expect` documents the contract.
        let remaining = DescentRemaining::from_vec(vec![anchor_name])
            .expect("anchor recovery descent: single-segment remaining is non-empty");
        self.enter_pending_descent(profile_id, parent, remaining, entry, out);
    }

    /// Dispatch a [`ProbeResponse`]. Every probe — `Pending` descent, `Active(PreFire(Verifying))`,
    /// `Active(PostFire(Rebasing))` — carries its correlation on a state-resident
    /// [`specter_core::ProbeSlot`]. One uniform sequence, no per-carrier branch:
    ///
    /// **Gate.** `profile_probe_gate(response.owner)` yields the gated slot's own correlation and
    /// routing class in one resolution. The response is gated by `correlation == received`; a
    /// mismatch, or an absent gate (stale `ProfileId`, response after Cancel, response after a fresh
    /// mint, out-of-order response, no probe in flight), leaves live state intact and yields
    /// [`Diagnostic::StaleProbeResponse`].
    ///
    /// **Consume-once.** `take_owner_probe` disarms the slot exactly once, *after* the gate captured
    /// the route and *before* any dispatch. The received correlation is absent from state before
    /// dispatch, so it cannot route twice — disarm *is* the consume.
    ///
    /// **Routing.** [`Engine::profile_probe_gate`] captures the routing class *with* the staleness
    /// correlation, one resolution ([`crate::probe::ProfileProbeRoute`] is [`Copy`]; the later disarm
    /// leaves the carrier variant intact). The old `Some(c)`/no-route regression case folds
    /// structurally into an absent gate (⇒ stale). Each route then *parses* the wire
    /// [`ProbeOutcome`](specter_core::ProbeOutcome) into the typed engine-side outcome that route's
    /// consumers accept — `ProofOutcome` for `Verifying` / `Rebasing`, `DescentOutcome` for `Descent`
    /// — so an illegal `(route, outcome)` pairing is unrepresentable past the parse and never reaches
    /// the certifier or the descent dispatcher. A payload shape the route cannot accept (a proof
    /// route receiving the structural `SegmentObserved`, or a descent receiving an `AnchorOk` /
    /// `SubtreeProven` proof) is a walker-contract violation: the parse fails and the arm routes to
    /// the route-appropriate recovery, each emitting one honest `WalkerContractViolated` — the burst
    /// recovery parks what the burst owes a read and ends it as a walk that read nothing does (its
    /// anchor and baseline stay: a walker defect is not an anchor-identity change), the descent
    /// recovery abandons the descent prefix. The match is total over `ProfileProbeRoute`'s three
    /// variants.
    pub(crate) fn on_probe_response(
        &mut self, response: ProbeResponse, now: Instant, out: &mut StepOutput,
    ) {
        let profile_id = response.owner;
        let received = response.correlation;

        // One resolution yields the gated correlation *and* the routing class. The route is captured
        // with the gate — before the disarm — so it stays valid through dispatch (disarm empties
        // the slot but leaves the carrier variant intact). An absent gate or a `received` mismatch
        // is every stale path.
        let Some((_, route)) = self.profile_probe_gate(profile_id).filter(|&(c, _)| c == received)
        else {
            out.diagnostics
                .push(Diagnostic::StaleProbeResponse { owner: profile_id, correlation: received });
            return;
        };
        let consumed = self.take_owner_probe(profile_id);
        debug_assert_eq!(
            consumed,
            Some(received),
            "consume-once: state-slot disarm must yield the gated correlation \
             (profile = {profile_id:?})",
        );
        #[cfg(debug_assertions)]
        self.dispatch_ledger.record(profile_id, received);

        // Parse the wire `ProbeOutcome` into the typed engine-side outcome the route's consumers
        // accept; an illegal pairing (the `Err` arm) is a walker-contract violation routed to the
        // route-appropriate recovery, unrepresentable past the parse.
        match route {
            ProfileProbeRoute::Verifying { reach, target, sent } => {
                match ProofOutcome::try_from(response.outcome) {
                    Ok(proof) => {
                        self.dispatch_burst_outcome(
                            profile_id, reach, target, sent, proof, now, out,
                        );
                    }
                    Err(WalkerContractViolation) => {
                        self.walker_contract_violated_burst(profile_id, now, out);
                    }
                }
            }

            ProfileProbeRoute::Rebasing { target } => {
                match ProofOutcome::try_from(response.outcome) {
                    // Same certifier as the Verifying choke; a rebase is not read again, so its
                    // answer is its burst's last. `Vanished` / `Failed` route to the rebase-specific
                    // cleanup; `Degraded` was already resolved inside the certifier.
                    Ok(proof) => {
                        match self.certify_probe_response(profile_id, target, proof, true, now, out)
                        {
                            CertifiedResponse::Read(_) => {
                                self.dispatch_rebase_read(profile_id, now, out);
                            }
                            CertifiedResponse::Unread(denied) => {
                                self.dispatch_rebase_unread(profile_id, denied.iter(), now, out);
                            }
                            CertifiedResponse::Vanished => {
                                self.dispatch_rebase_vanished(profile_id, target, now, out);
                            }
                            CertifiedResponse::Failed(failure) => {
                                self.dispatch_rebase_failed(profile_id, target, failure, now, out);
                            }
                            CertifiedResponse::Degraded => {}
                        }
                    }
                    Err(WalkerContractViolation) => {
                        self.walker_contract_violated_burst(profile_id, now, out);
                    }
                }
            }

            ProfileProbeRoute::Descent => match DescentOutcome::try_from(response.outcome) {
                Ok(descent) => self.dispatch_descent(profile_id, descent, now, out),
                Err(WalkerContractViolation) => {
                    self.walker_contract_violated_descent(profile_id, out);
                }
            },
        }
    }

    /// Recover a pre-fire (`Verifying`) or post-fire (`Rebasing`) burst from a walker-contract
    /// violation — a proof-route probe whose payload resolved to the structural `SegmentObserved`
    /// shape the route cannot accept. The typed [`ProofOutcome`] parse rejected the payload at the
    /// demux seam; this recovers the burst.
    ///
    /// `debug_assert!` in dev/CI (a production walker never emits this shape), then in release emits
    /// [`Diagnostic::WalkerContractViolated`] and ends the burst as every walk that read nothing
    /// does: what it owes a read is parked ([`Profile::park_burst_evidence`]), and it restarts or
    /// finishes ([`Self::restart_or_finish`]). **Not** [`Self::finalize_anchor_lost`]: a walker
    /// defect is not an anchor-identity change, so the anchor watch, the view and the baseline stay.
    /// The probe slot was disarmed by `take_owner_probe` before dispatch, as `restart_or_finish`
    /// asks.
    fn walker_contract_violated_burst(
        &mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        debug_assert!(
            false,
            "walker contract violated: a Verifying/Rebasing (proof) probe received \
             a non-proof outcome (SegmentObserved) — a structural answer is not a \
             quiescence observation (owner = {profile_id:?})",
        );
        out.diagnostics.push(Diagnostic::WalkerContractViolated { owner: profile_id });
        if let Some(p) = self.profiles.get_mut(profile_id) {
            p.park_burst_evidence();
        }
        self.restart_or_finish(profile_id, now, out);
    }

    /// Certify a Verifying / Rebasing probe response — the part both routes share, before they part
    /// at their consequences and at their `Vanished` / `Failed` cleanups.
    ///
    /// - **Lowering.** `AnchorOk` is `(File, Authoritative)`: one `lstat` has nothing to skip, so
    ///   the engine injects the certificate the wire omits. `SubtreeProven` is `(Dir, authority)`.
    /// - **Kind agreement**, before anything is done with the answer. A response of another kind
    ///   than the Profile's is no observation of its anchor: [`Diagnostic::AnchorKindMismatch`],
    ///   the burst torn down through the anchor-loss route, `Degraded`. The walker collapses every
    ///   Dir↔File swap to `Vanished`, so this is a contract floor.
    /// - **The ceiling cell.** An `Undischarged` answer on a [`Denial::Bound`] shape that its bound
    ///   makes the `last` — a closing read's at a reached deadline, a rebase's, which is not read
    ///   again — goes on over what was read: [`Engine::narrate_denied`] names each directory it went
    ///   on without, and the certificate lowers to `Authoritative`. A [`Denial::Hole`] shape's stays
    ///   unread.
    /// - **Read, or not.** An answer that read all it was sent for is the view from its arrival,
    ///   before it is judged ([`Engine::commit`] at `target`, the walk's root), so the watch set
    ///   follows the tree at the pace of reads, and its diff is sorted ([`Self::reopened`]); one
    ///   the walker could not fully read changes nothing.
    #[must_use]
    fn certify_probe_response(
        &mut self, profile_id: ProfileId, target: ResourceId, proof: ProofOutcome, last: bool,
        now: Instant, out: &mut StepOutput,
    ) -> CertifiedResponse {
        let (snap, authority) = match proof {
            ProofOutcome::AnchorOk(leaf) => {
                (TreeSnapshot::File(leaf), ProofAuthority::Authoritative)
            }
            ProofOutcome::SubtreeProven { snapshot, authority } => {
                (TreeSnapshot::Dir(snapshot), authority)
            }
            ProofOutcome::Vanished => return CertifiedResponse::Vanished,
            ProofOutcome::Failed(failure) => return CertifiedResponse::Failed(failure),
        };

        let Some((denial, prior_kind)) =
            self.profiles.get(profile_id).map(|p| (p.config().denial(), p.kind()))
        else {
            debug_assert!(
                false,
                "certify_probe_response: absent Profile {profile_id:?} — \
                 profile_probe_gate dispatches only on Active(Verifying | Rebasing)",
            );
            return CertifiedResponse::Degraded;
        };

        // A kind swap is itself evidence the anchor was replaced, so the burst re-enters descent. A
        // first classification (`prior_kind == None`) passes: the snapshot's variant is the kind
        // its commit installs.
        let response_kind = match &snap {
            TreeSnapshot::Dir(_) => ResourceKind::Dir,
            TreeSnapshot::File(_) => ResourceKind::File,
        };
        if let Some(prior_kind) = prior_kind
            && prior_kind != response_kind
        {
            debug_assert!(
                false,
                "walker contract violated: response {response_kind:?} \
                 for kind {prior_kind:?} (profile = {profile_id:?})",
            );
            out.diagnostics.push(Diagnostic::AnchorKindMismatch {
                profile: profile_id,
                prior_kind,
                response_kind,
            });
            self.finalize_anchor_lost_and_descend(profile_id, out);
            return CertifiedResponse::Degraded;
        }

        // At its ceiling a bounded proof goes on over what was read, naming what it went on without
        // before the pass that follows.
        let authority = match (authority, denial) {
            (ProofAuthority::Undischarged { denied }, Denial::Bound) if last => {
                self.narrate_denied(profile_id, &denied, out);
                ProofAuthority::Authoritative
            }
            (authority, _) => authority,
        };
        if let ProofAuthority::Undischarged { denied } = authority {
            return CertifiedResponse::Unread(denied);
        }

        // A walk's root is resolved against the view its answer meets, and nothing reaps a directory
        // on its way there while the walk runs: the Profile's own claim holds each. A miss changes
        // nothing, so nothing is concluded over it: the burst parks what it owes a read, for the
        // next to re-prove, and ends.
        match self.commit(profile_id, target, snap, out) {
            Some(committed) => {
                CertifiedResponse::Read(self.reopened(profile_id, target, &committed))
            }
            None => {
                debug_assert!(
                    false,
                    "certify_probe_response: the view could not take an answer at its walk's root \
                     (profile = {profile_id:?}, target = {target:?})",
                );
                if let Some(p) = self.profiles.get_mut(profile_id) {
                    p.park_burst_evidence();
                }
                self.restart_or_finish(profile_id, now, out);
                CertifiedResponse::Degraded
            }
        }
    }

    /// What `committed`, the answer of `profile_id`'s walk rooted at `target`, reopens the burst's
    /// window for ([`reopens`]), against what the walk covered, what was noted while it ran and what
    /// the burst owes. Nothing where the commit was the Profile's first read, which is its baseline,
    /// and nothing past its fire: a rebase's cut proves nothing.
    fn reopened(
        &self, profile_id: ProfileId, target: ResourceId, committed: &Committed,
    ) -> Option<Reopened> {
        let p = self.profiles.get(profile_id)?;
        let pre = p.pre_fire_burst()?;
        let PreFirePhase::Verifying { covers, .. } = &pre.phase else {
            return None;
        };
        let prior = match &committed.over {
            Over::Nothing => return None,
            Over::Absence => None,
            Over::View(prior) => Some(prior),
        };
        // The commit has just reached `target`, so its path resolves; a miss reopens the window
        // rather than conclude over a diff nothing sorted.
        let Some(base) = self.tree.path_of(target) else {
            debug_assert!(false, "reopened: the commit's root {target:?} resolves no path");
            return Some(Reopened { by: Unsettled::Event, owed: PathSet::new(), path: None });
        };
        reopens(
            &committed.diff,
            &base,
            prior,
            &committed.answer,
            [covers, &pre.named],
            &pre.owed,
            p.config().proof_classes(),
        )
    }

    /// The single Verifying-phase choke: certify the response through
    /// [`Self::certify_probe_response`], then hand it to the pre-fire consequence of what it is.
    /// The certifier owns the lower→kind-check→commit spine (shared with the Rebase arm); this
    /// routine owns only the pre-fire consequence. `reach` is which read the walk is, `target` where
    /// it was rooted and `sent` when, all read off its `Verifying` phase by the gate. Only a closing
    /// read's answer is ever the burst's last, so only its answer is lowered at the bound.
    ///
    /// `Read` ⇒ [`Self::dispatch_pre_fire_read`], `Unread` ⇒ [`Self::dispatch_pre_fire_unread`].
    /// `Vanished` / `Failed` ⇒ their pre-fire cleanups, which part a root below the anchor from the
    /// anchor itself (the Rebase arm maps the same variants to its own). `Degraded` ⇒ nothing: the
    /// certifier already resolved the terminal.
    fn dispatch_burst_outcome(
        &mut self, profile_id: ProfileId, reach: Reach, target: ResourceId, sent: Instant,
        proof: ProofOutcome, now: Instant, out: &mut StepOutput,
    ) {
        let last = reach == Reach::Close && self.deadline_reached(profile_id);
        match self.certify_probe_response(profile_id, target, proof, last, now, out) {
            CertifiedResponse::Read(reopened) => {
                self.dispatch_pre_fire_read(profile_id, reopened, reach, sent, now, out);
            }
            CertifiedResponse::Unread(denied) => {
                self.dispatch_pre_fire_unread(profile_id, denied, reach, sent, now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_pre_fire_vanished(profile_id, target, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_pre_fire_failed(profile_id, target, reach, sent, failure, now, out);
            }
            CertifiedResponse::Degraded => {}
        }
    }

    /// Commit `answer`, a walk's answer at `target` that read all it was sent for, to `profile_id`'s
    /// view: a directory's through [`graft`], which brings the claims under `target` to it; a file
    /// anchor's leaf in place ([`specter_core::Profile::install_file_current`]), its diff of the
    /// two leaves, or of the leaf alone where the view held none, and its watch asked for again where
    /// it departed ([`claim_departed`]). Returns what it committed; `None` where the splice could
    /// not reach `target`, which changes nothing.
    ///
    /// The answer's kind is the Profile's: [`Engine::certify_probe_response`] checked it.
    #[must_use]
    pub(crate) fn commit(
        &mut self, profile_id: ProfileId, target: ResourceId, answer: TreeSnapshot,
        out: &mut StepOutput,
    ) -> Option<Committed> {
        match answer {
            TreeSnapshot::Dir(listing) => {
                graft(profile_id, target, &listing, &mut self.tree, &mut self.profiles, out)
            }
            TreeSnapshot::File(leaf) => {
                let p = self.profiles.get_mut(profile_id)?;
                let prior = p.current_file().cloned();
                let diff = diff_leaf(prior.as_ref(), &leaf);
                let over = Over::of(prior.map(TreeSnapshot::File), p.baseline());
                p.install_file_current(leaf.clone());
                claim_departed(profile_id, target, &mut self.tree, out);
                Some(Committed { diff, over, answer: TreeSnapshot::File(leaf) })
            }
        }
    }

    /// Dispatch a [`specter_core::Input::TimerExpired`].
    ///
    /// `kind` tells us which transition this timer drives — a resting pre-fire burst's next read,
    /// or burst-deadline expiry. The `id` epoch survives the validation re-check that
    /// [`is_timer_referenced`] performs against the live burst slot for that `kind`; `pop_expired`
    /// already ran the same check before `step` was called, so the production path runs it twice
    /// (cheap), and any direct `step(Input::TimerExpired)` from a test or fuzzer falls through the
    /// same gate.
    pub(crate) fn on_timer_expired(
        &mut self, profile: ProfileId, kind: TimerKind, id: TimerId, now: Instant,
        out: &mut StepOutput,
    ) {
        if !is_timer_referenced(&self.profiles, profile, kind, id) {
            out.diagnostics.push(Diagnostic::StaleTimer { id });
            return;
        }
        match kind {
            TimerKind::Settle => self.on_settle_expired(profile, now, out),
            TimerKind::BurstDeadline => self.handle_burst_deadline(profile, now, out),
        }
    }

    /// A resting burst's timer popped: it takes the read it rests for where that read is due
    /// ([`specter_core::PreFireBurst::rest`]) — a look, or its closing read — and rests again where
    /// a note moved it later ([`Engine::transition_to_batching`]).
    ///
    /// **Preconditions** (guaranteed by [`is_timer_referenced`] upstream): `Profile.state ==
    /// Active(PreFire(_))` and `pre.phase == PreFirePhase::Batching { timer == popped_id }`. The
    /// defensive early returns below cover direct `step(Input::TimerExpired)` calls that bypass
    /// `pop_expired`.
    pub(crate) fn on_settle_expired(
        &mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        let (Some(pre), Some(settle)) = (
            self.profiles.get(profile_id).and_then(Profile::pre_fire_burst),
            self.settle_floor(profile_id),
        ) else {
            return;
        };
        if !matches!(pre.phase, PreFirePhase::Batching { .. }) {
            return;
        }
        match pre.rest(settle) {
            (_, at) if now < at => self.transition_to_batching(profile_id, out),
            (reach, _) => self.transition_to_verifying(profile_id, reach, now, out),
        }
    }

    /// Dispatch a [`specter_core::Input::EffectComplete`].
    ///
    /// The Profile is resolved from the completion's key ([`EffectKey::profile`] is O(1)), never
    /// from the Sub registry, which keeps how a Sub's share ended and names a completion no run
    /// awaits.
    ///
    /// A failed completion goes down with how it ended, and what it was handed, which joins what
    /// the run failed ([`specter_core::PostFireBurst::failed`]) where its run counts it, the baseline
    /// moving over none of it: the whole subtree where a subtree Effect failed, and a failed per-file
    /// Effect's file, the path of the slot its key names.
    ///
    /// The awaited run owns its count and its zero-edges
    /// ([`specter_core::Profile::note_effect_completion`]); this routes the verdict, matched by
    /// value:
    /// - `SubRunEnded` ⇒ the Sub's share ended ([`Engine::end_sub_run`]); the run awaits the rest.
    /// - `LastReached` ⇒ the share ended, then a zombie's ([`BurstFinish::Reap`]) burst finishes;
    ///   any other moves the baseline over the run's input, but for what failed
    ///   ([`Engine::rebase_baseline`]), so a rebase that cannot read leaves that input consumed.
    ///   Then the run's one read is sent at once ([`Engine::rebase_walk`],
    ///   [`Engine::transition_to_rebasing`]) — probe-first, no driving FS event to debounce — or,
    ///   where the run left nothing to read, the burst ends at `now` ([`Engine::restart_or_finish`]),
    ///   restarting on what its residual names.
    /// - `Decremented` ⇒ stay Awaiting.
    /// - `Unawaited`, or no Profile ⇒ a completion no run awaits ([`Engine::narrate_unawaited`]).
    pub(crate) fn on_effect_complete(
        &mut self, completion: EffectCompletion, now: Instant, out: &mut StepOutput,
    ) {
        let EffectCompletion { key, correlation, outcome } = completion;
        // The key resolves the Profile, never the Sub registry: a Sub detached mid-Awaiting (the
        // reap-pending case) is gone from the registry by the time its Effects' completions arrive,
        // but the Profile is still alive and waiting for its run to drain — the run would never end
        // were the completion dropped here.
        let profile_id = key.profile();
        let failure = match (outcome, key) {
            (EffectOutcome::Ok, _) => None,
            (EffectOutcome::Failed(ended), EffectKey::Subtree { .. }) => Some((ended, Owed::Whole)),
            // A slot another watch's release reaped while the run was in flight resolves no path:
            // the whole subtree, so the baseline moves less, never more.
            (EffectOutcome::Failed(ended), EffectKey::PerFile { resource, .. }) => Some((
                ended,
                self.tree
                    .path_of(resource)
                    .map_or(Owed::Whole, |file| Owed::Paths(std::iter::once(file).collect())),
            )),
        };
        let Some(profile) = self.profiles.get_mut(profile_id) else {
            self.narrate_unawaited(completion, out);
            return;
        };
        match profile.note_effect_completion(correlation, failure) {
            AwaitVerdict::Decremented => {}
            AwaitVerdict::SubRunEnded(sub, end) => {
                self.end_sub_run(profile_id, sub, end, now, out);
            }
            // No Subs left to rebase for; finish_burst_to_idle runs the burst-end Draining-sweep
            // reconfirm then the deferred reap (a direct reap_profile would skip the sweep).
            AwaitVerdict::LastReached(sub, end)
                if matches!(profile.state().burst_finish(), Some(BurstFinish::Reap { .. })) =>
            {
                self.end_sub_run(profile_id, sub, end, now, out);
                self.finish_burst_to_idle(profile_id, out);
            }
            // `Awaiting` commits nothing, so the view is still the tree the fire was decided on,
            // and the baseline moves to it here, once: a run that left nothing to read ends on this
            // move, the residual's paths holding their fire-time state there.
            AwaitVerdict::LastReached(sub, end) => {
                self.end_sub_run(profile_id, sub, end, now, out);
                self.rebase_baseline(profile_id);
                match self.rebase_walk(profile_id) {
                    Some((target, obligation)) => {
                        self.transition_to_rebasing(profile_id, target, obligation, now, out);
                    }
                    None => self.restart_or_finish(profile_id, now, out),
                }
            }
            // An Effect no run awaits: an earlier run's, its burst parked mid-run, the Profile
            // perhaps having fired again since.
            AwaitVerdict::Unawaited => self.narrate_unawaited(completion, out),
        }
    }

    /// A completion no run awaits, said with its Effect and how its command ended, which nothing
    /// else says: by the Sub the registry holds ([`Diagnostic::EffectCompleteUnawaited`]), or by
    /// its number where the registry no longer holds it
    /// ([`Diagnostic::EffectCompleteForUnknownSub`]).
    fn narrate_unawaited(&self, completion: EffectCompletion, out: &mut StepOutput) {
        let EffectCompletion { key, correlation, outcome } = completion;
        let sub = key.sub();
        out.diagnostics.push(match self.subs.get(sub) {
            None => Diagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome },
            Some(held) => Diagnostic::EffectCompleteUnawaited {
                sub: SubRef { id: sub, name: held.name.clone(), minted_by: held.minted_by() },
                profile: key.profile(),
                correlation,
                outcome,
            },
        });
    }

    /// Dispatch a [`specter_core::Input::ConfigDiff`].
    ///
    /// Atomic, name-keyed apply of the [`SubRegistryDiff`] buckets in the canonical order. The diff
    /// carries operator names, never engine ids: name → id resolution is a registry-owner operation
    /// and homes here against the engine's authoritative `by_name` index, never bin-side off the
    /// order-unguaranteed diagnostic stream.
    ///
    /// # Four buckets, validate-then-act
    ///
    /// The `modified` bucket is split into two semantically distinct transformations; the engine's
    /// response collapses to each arm's natural shape:
    ///
    /// 1. **Sub `removed`** — resolve the name. `Some` ⇒ `detach_sub_inner` (reap the Profile if
    ///    its last Sub left, defer if active). `None` ⇒ [`Diagnostic::ConfigDiffUnknownSub`] (a name
    ///    whose prior attach failed and never entered the registry — nothing to detach).
    /// 2. **Sub `modified_params`** — target + identity unchanged; only the params differ. Resolve
    ///    the name; on `Some`, [`Self::rebind_sub_inner`] rebinds the Sub in place via the
    ///    [`specter_core::SubRegistry::rebind`] edge, a template with the set it minted — no Profile
    ///    churn, no kernel-watch flap, no baseline loss. On `None`, the prior attach failed and the
    ///    Sub never entered the registry; the engine degrades the entry to a fresh attach
    ///    ([`Diagnostic::ConfigDiffRebindFallbackAttach`] narrates the reason).
    /// 3. **Sub `modified_identity`** — target / scan / max_settle / events changed; the Sub must
    ///    move to a different Profile partition. The attach's own gate
    ///    ([`Self::admit_attach_target`]) is asked first; on success, the engine detaches the old
    ///    Sub (if present) and attaches the new. A refused target leaves the old Sub in place —
    ///    **structural rollback** at the composition layer: the gate captures nothing, the attach
    ///    re-derives, so the state-mid-operation problem doesn't arise.
    /// 4. **Sub `added`** — `attach_sub_inner` materialises the anchor and registers the Sub.
    ///
    /// **Ordering: removed → params → identity → added.** `removed` first frees name slots a
    /// downstream identity-arm might want (defense in depth — the four buckets are name-disjoint by
    /// diff construction). `modified_params` next is the cheapest path (in-place rebind, no Profile
    /// churn) and locks in the new params before any reap could drop the Sub. `modified_identity`
    /// next, and `added` last, after every detach has freed its name slot. The buckets are
    /// name-disjoint by diff construction, and each `find_by_name` reads the live registry *after*
    /// prior mutations in the same step, resolving the current id.
    ///
    /// All resulting ops (across every attach / detach / rebind in the diff) merge into a single
    /// sorted `StepOutput`.
    pub(crate) fn on_config_diff(
        &mut self, subs: SubRegistryDiff, now: Instant, out: &mut StepOutput,
    ) {
        // removed → modified_params → modified_identity → added
        for name in subs.removed {
            match self.subs.find_by_name(&name) {
                Some(sid) => self.detach_sub_inner(sid, DetachReason::ConfigDiffRemoved, out),
                None => out.diagnostics.push(Diagnostic::ConfigDiffUnknownSub { name }),
            }
        }
        for req in subs.modified_params {
            match self.subs.find_by_name(&req.name) {
                Some(sid) => self.rebind_sub_inner(sid, req.params, out),
                None => {
                    // Prior attach failed; the Sub never entered the registry. Params alone cannot
                    // apply to a non-existent Sub — degrade to a fresh attach, narrating the *reason*
                    // (the fallback attach emits its own lifecycle diagnostics).
                    out.diagnostics.push(Diagnostic::ConfigDiffRebindFallbackAttach {
                        name: req.name.clone(),
                    });
                    self.attach_sub_inner(req, now, out);
                }
            }
        }
        for req in subs.modified_identity {
            if self.admit_attach_target(&req.target, out).is_none() {
                continue;
            }
            if let Some(old) = self.subs.find_by_name(&req.name) {
                self.detach_sub_inner(old, DetachReason::ConfigDiffIdentityChanged, out);
            }
            self.attach_sub_inner(req, now, out);
        }
        for req in subs.added {
            self.attach_sub_inner(req, now, out);
        }
        // The single-StepOutput sort happens at `step`'s caller.
    }

    /// The sensor dropped notes over `scope` (inotify's `IN_Q_OVERFLOW`), and a watch's departure
    /// may be among them: each watch the Tree takes to be bound there is asked for again — at once,
    /// or by the commit that still shows its entry ([`reask_watch`]) — and what its answer finds
    /// takes its route ([`Self::on_watch_response`]). No Profile in scope stands on what it read
    /// before the loss, and every burst in flight is kept.
    ///
    /// # Per-Profile dispatch
    ///
    /// - **`Active(_)`, past its conclusion** ([`ProfileState::has_concluded`]) — it keeps its place
    ///   and owes the whole subtree ([`Engine::owe_whole_subtree`]). A draining burst holds its fire
    ///   back until its covered descendants settle, and the closing read its release takes reads
    ///   the whole subtree. A run in flight is the run's to end: an overflow is stepped after the
    ///   notes it stands for, so one stepped while the command runs lost only what the run takes,
    ///   which then absorbs the whole subtree, the read an overflow asks for. A rebase in flight
    ///   may have read before the loss, so the burst it restarts reads the whole subtree.
    /// - **`Active(_)`, still proving its quiet** — reseeded in place ([`Engine::reseed_burst`]):
    ///   it reads the whole subtree at once, over a walk in flight that may have read before the
    ///   loss, and its window and its deadline stand, so its settle is waited out whole.
    /// - **`Idle`** — [`Engine::start_seed_burst`], whose read at its birth is the whole subtree.
    /// - **`Pending(_)`** — the anchor doesn't yet exist and the Profile holds no baseline to
    ///   drift-test, so there is nothing to re-Seed; instead the descent re-probes via
    ///   [`Engine::on_descent_event`]. A disarmed descent (awaiting an `IN_CREATE` for the next path
    ///   component) that lost that event to the overflow window would otherwise wedge until some
    ///   unrelated event at the prefix; the fresh probe reads the post-overflow tree directly. When
    ///   a probe is already in flight, [`Engine::on_descent_event`] latches a re-probe-owed debt
    ///   instead of dropping the overflow — the in-flight walk may predate the overflow window, so
    ///   the response dispatch repays it with a probe that reads the post-overflow tree.
    /// - **`Parked`** — one recovery-descent attempt via [`Engine::start_pending_recovery`]
    ///   (channel-less parks included: the prefix re-derives from the Tree). Never a re-Seed — a
    ///   park has no anchor to probe; the cold Seed the Idle arm runs would fabricate a baseline
    ///   for a tree the Profile no longer observes, closing the recovery channel forever.
    ///
    /// # Scope
    ///
    /// [`OverflowScope::Global`] (the v1 inotify backend's only emit) covers every slot and every
    /// Profile. [`OverflowScope::Resource`] covers the slots at or under `r` and the Profiles
    /// anchored there — the FSEvents per-stream signal.
    ///
    /// One [`Diagnostic::SensorOverflow`] per call surfaces the event in operator logs — the bursts
    /// the reseed schedules carry no per-Profile annotation that they were triggered by overflow.
    pub(crate) fn on_sensor_overflow(
        &mut self, scope: OverflowScope, now: Instant, out: &mut StepOutput,
    ) {
        let in_scope = |r: ResourceId| match scope {
            OverflowScope::Global => true,
            OverflowScope::Resource(root) => {
                r == root || self.tree.ancestors(r).any(|above| above == root)
            }
        };

        // Taken from the Tree as the overflow found it, so a claim the reseed makes — a park's
        // recovery descent — asks for itself alone. A slot the Tree holds unbound is not asked: a
        // refused one waits for a claim to arrive, a departed one for the commit that still shows
        // its entry.
        let bound: Vec<ResourceId> = self.tree.bound().filter(|&r| in_scope(r)).collect();
        // Each arm below moves its own Profile alone, so the Profiles are taken once, up front.
        let profiles: SmallVec<[ProfileId; 8]> = self
            .profiles
            .iter()
            .filter(|(_, p)| in_scope(p.resource()))
            .map(|(pid, _)| pid)
            .collect();

        for r in bound {
            reask_watch(&mut self.tree, r, out);
        }
        for pid in profiles {
            let Some(p) = self.profiles.get(pid) else {
                continue;
            };
            match p.state() {
                ProfileState::Active(..) if p.state().has_concluded() => {
                    self.owe_whole_subtree(pid);
                }
                ProfileState::Active(..) => self.reseed_burst(pid, now, out),
                ProfileState::Idle => self.start_seed_burst(pid, None, now, out),
                ProfileState::Pending(_) => {
                    // No baseline to drift-test — re-probe the descent prefix instead, so an
                    // IN_CREATE lost to the unreliable window can't wedge the descent (a disarmed
                    // slot would otherwise wait forever for an event the kernel already dropped).
                    // When a descent probe is already in flight, `on_descent_event` latches a
                    // re-probe-owed debt rather than dropping the overflow: the in-flight walk may
                    // predate the overflow window, so the response dispatch repays it with a probe
                    // that reads the post-overflow tree. No per-Profile diagnostic — consistent with
                    // the Idle/Active arms; the step's SensorOverflow diagnostic covers it.
                    self.on_descent_event(pid, out);
                }
                ProfileState::Parked => {
                    // One recovery-descent attempt per overflow — including channel-less parks: the
                    // purge's no-descend rationale is about *immediate* re-descent at purge time,
                    // while an overflow is a later, externally-paced signal, so re-trying the prefix
                    // watch the kernel may now accept is bounded by overflow rate, not a tight loop.
                    // The entry derives the prefix from `watch_root_parent` or the Tree; a
                    // re-rejected watch re-purges to Parked — converges. A root anchor with no parent
                    // stays parked (degenerate).
                    self.start_pending_recovery(pid, out);
                }
            }
        }

        out.diagnostics.push(Diagnostic::SensorOverflow { scope });
    }

    /// Note what `noted` says, said by `said`, for `profile_id`'s next read, as what the Profile is
    /// doing takes it: at rest a burst opens on it — over a view, a Standard burst resting for its
    /// first read; with none (a first read that could not read), a Seed reading whole at its birth;
    /// in a burst, it is told it ([`Self::note`]), before its fire however it was said, past it by
    /// who said it and when. Each caller narrates its own cause, by where the entry went.
    pub(crate) fn drive_burst(
        &mut self, profile_id: ProfileId, noted: &Noted, said: Said, now: Instant,
        out: &mut StepOutput,
    ) -> Driven {
        let Some(p) = self.profiles.get(profile_id) else {
            return Driven::Dropped;
        };
        match p.state() {
            ProfileState::Idle => {
                if p.current_is_some() {
                    self.start_standard_burst(profile_id, noted.clone(), now, out);
                } else {
                    self.start_seed_burst(profile_id, Some(noted.clone()), now, out);
                }
                Driven::Opened
            }
            ProfileState::Active(_, _) => self.note(profile_id, noted, said, now, out),
            // Pending and Parked Profiles never reach here — `covering_profiles` filters both at
            // the source (a parked anchor's slot can stay kernel-watched through a co-claimer's FD,
            // so the filter is load-bearing routing, not belt-and-braces; events at a parked anchor
            // route to the recovery arm instead). Defensive no-ops.
            ProfileState::Pending(_) | ProfileState::Parked => Driven::Dropped,
        }
    }

    /// Arm (or re-arm) the operator `absorb` window on each Profile `sub`'s watch fires on
    /// ([`specter_core::SubRegistry::firing_profiles`]) — the [`specter_core::Input::ArmAbsorb`]
    /// handler. Deriving a window's `(expiry, mode)` from the operator's `duration` is the one place
    /// this policy lives: `None` ⇒ a one-shot window one `settle` interval of that Profile wide
    /// ([`AbsorbMode::ConsumeOnFirst`], to cover a single expected replication); `Some(d)` ⇒ a
    /// `d`-wide window ([`AbsorbMode::PersistUntil`], to cover a run of them). A `--for 0s` yields
    /// `expiry == now`, which `absorb_window_live` reads inert — a harmless operator-owned no-op,
    /// no validation.
    ///
    /// [`Profile::arm_absorb`] sets the window **and** retro-latches any in-flight pre-fire burst
    /// in one operation (the reverse race — the replication's events opened a burst before the signal
    /// arrived — so a burst already batching folds too). A stale `sub`, or a template that holds no
    /// match, arms nothing. Each window narrates [`Diagnostic::AbsorbArmed`], in `firing_profiles`'
    /// order, so a `tail` sees every arm, not only the eventual [`Diagnostic::QuiescenceAbsorbed`]
    /// fold.
    pub(crate) fn on_arm_absorb(
        &mut self, sub: SubId, duration: Option<Duration>, now: Instant, out: &mut StepOutput,
    ) {
        for profile_id in self.subs.firing_profiles(sub) {
            let Some(settle) = self.settle_floor(profile_id) else {
                continue;
            };
            let (expiry, mode) = match duration {
                Some(d) => (now + d, AbsorbMode::PersistUntil),
                None => (now + settle, AbsorbMode::ConsumeOnFirst),
            };
            let Some(p) = self.profiles.get_mut(profile_id) else {
                continue;
            };
            p.arm_absorb(expiry, mode);
            out.diagnostics.push(Diagnostic::AbsorbArmed { profile: profile_id, mode });
        }
    }

    /// Finalize the loss of a Profile's anchor: cancel any in-flight probe, release the anchor's
    /// `watch_demand` contribution, drop the view — the baseline stands, for the anchor's return to
    /// be measured against — and finish the burst to Idle if Active.
    ///
    /// **The single anchor-loss coordinator, reachable only through the two loss wrappers.** Every
    /// loss route funnels here: an observed loss through [`Self::finalize_anchor_lost_and_descend`]
    /// (which re-enters descent after this returns), a probe's failure and a refused anchor watch
    /// through [`Self::finalize_anchor_lost_and_park`] (no descent — their failure modes would loop
    /// it; the park is the honest terminal). The probe-dispatch callers reach this with their slot
    /// already disarmed (`take_owner_probe` ran before dispatch), so the `cancel_owner_probe` below
    /// is a no-op there — no wire Cancel; for the event/rejection routes it cancels a genuinely
    /// in-flight Verifying/Rebasing probe.
    ///
    /// **`watch_root_parent` is intentionally preserved.** It is both the descent prefix the
    /// observed-loss wrapper re-enters against immediately, and — for the parked terminals — the
    /// channel through which a later `structure` change at the parent re-enters descent
    /// (`start_pending_recovery`); releasing it here would close recovery in both shapes. The
    /// contribution is released only when the Profile itself reaps (`reap_profile` →
    /// `release_watch_root_parent_claim`). Sibling helpers — anchor, descendants, descent prefix —
    /// *are* released here; the asymmetry is by design.
    ///
    /// **Ordering.** The anchor release runs BEFORE `finish_burst_to_idle`, so any deferred
    /// `reap_profile` (`reap_pending`) sees an `AnchorClaim::None` and skips its redundant release
    /// inside `reap_profile::release_anchor_claim`. Reverse-ordering would have
    /// `finish_burst_to_idle` invoke `reap_profile`, which would release the anchor; the
    /// post-`finish` release would then see an absent contribution and silently no-op — correct but
    /// redundant. The "release-then-finish" ordering keeps the cleanup ordered.
    ///
    /// **Pending / Parked exclusion.** `ProfileState::Pending` is defensive on the FsEvent route
    /// (`covering_profiles` filters Pending Profiles at the source) and vacuous on the probe-dispatch
    /// routes (`profile_probe_gate` proves `Active(Verifying | Rebasing)`). `refused` reaches this
    /// through its wrapper after iterating the full registry, where the guard does load-bearing work:
    /// a Pending Profile holds no anchor (it is still descending toward one) — anchor-loss
    /// finalization does not apply to it, and its descent-prefix watch rejection is handled
    /// separately as a descent-prefix claim purge. `Parked` joins the guard for idempotence: a second
    /// loss signal against an already-parked Profile (e.g. a watch rejection racing a probe failure)
    /// must not re-discard or double-narrate.
    fn finalize_anchor_lost(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        if matches!(p.state(), ProfileState::Pending(_) | ProfileState::Parked) {
            return;
        }
        // Capture `was_active` BEFORE discard_anchor_state. The helper does not mutate Profile.state
        // (only `finish_burst_to_idle` does), so the read is order-insensitive in v1; pinning it
        // before the helper guards against any future helper change that touches state.
        let was_active = matches!(p.state(), ProfileState::Active(_, _));

        // Idempotent: emits Cancel iff a probe is in flight (Active+Verifying ⇒ slot armed). For
        // Active+Batching / Draining no probe is in flight and the helper is a no-op — structural
        // equivalent of the prior `was_verifying` snapshot. Required by discard_anchor_state's
        // cancel-first contract.
        self.cancel_owner_probe(profile_id, out);

        // Discard runs BEFORE finish_burst_to_idle. The release-helpers inside emit
        // `AnchorClaim::None` and clear `Profile.kind` before any deferred `reap_profile`
        // (`reap_pending`) fires from `finish_burst_to_idle` — preserves the trichotomy invariant
        // `!(Pending && Held)` across the eventual `start_pending_recovery` transition, and lets
        // the next Seed burst route through the kind-agnostic Subtree probe rather than misroute
        // against a recreated anchor of a different shape.
        self.discard_anchor_state(profile_id, out);

        if was_active {
            self.finish_burst_to_idle(profile_id, out);
        }
    }

    /// `profile_id`'s anchor left its name — an event said so, or a bind found another object there,
    /// or none — as what the Profile is doing takes it. While its run is awaited it is the run's:
    /// the command may have made it, so the run absorbs the whole subtree
    /// ([`Self::owe_whole_subtree`]), and the rebase sent at its end reads the anchor's path, a
    /// replaced anchor as any change the run made, whose commit asks for its watch again, and a gone
    /// one as the loss ([`Self::dispatch_rebase_vanished`]). Otherwise it is the loss
    /// ([`Self::finalize_anchor_lost_and_descend`]).
    pub(crate) fn depart_anchor(&mut self, profile_id: ProfileId, out: &mut StepOutput) -> Driven {
        match self.profiles.get(profile_id).map(Profile::state) {
            Some(ProfileState::Active(ActiveBurst::PostFire(post), _))
                if matches!(post.phase, PostFirePhase::Awaiting(_)) =>
            {
                self.owe_whole_subtree(profile_id);
                Driven::Absorbed
            }
            _ => {
                self.finalize_anchor_lost_and_descend(profile_id, out);
                Driven::Dropped
            }
        }
    }

    /// Observed-loss terminal: [`Self::finalize_anchor_lost`], then re-enter pending descent at the
    /// anchor's recovery parent *inside the loss step itself* — witnessed, so what the anchor returns
    /// with is measured against the baseline the loss left, or, where it was never read, against
    /// absence ([`specter_core::Profile::appeared`]).
    ///
    /// "Anchor lost" and "anchor doesn't yet exist" are the same state: Resource identity is
    /// `(parent, segment)` and survives delete-and-recreate, so an observed loss re-enters the same
    /// descent a not-yet-existing attach runs, and operators see an honest `Pending`. Descending
    /// immediately — rather than parking and betting on a *future* `watch_root_parent` event — is
    /// what kills the two atomic-save races: the loss signal postdates the rename, so the descent
    /// probe reads post-rename truth (a parent event that *preceded* the terminal can no longer
    /// strand the Profile), and there is no anchorless window in which the next save's early
    /// tmp-create event could re-capture the dying inode.
    ///
    /// An observed loss takes this wrapper: an anchor's departure no run takes
    /// ([`Self::depart_anchor`]), a walk's answer of another kind, a walk that found nothing at the
    /// anchor. A probe's failure and a refused anchor watch take the sibling wrapper
    /// [`Self::finalize_anchor_lost_and_park`] — descending there would loop tightly (probe → fail;
    /// materialize → watch → reject) against a condition the descent cannot fix.
    pub(crate) fn finalize_anchor_lost_and_descend(
        &mut self, profile_id: ProfileId, out: &mut StepOutput,
    ) {
        self.finalize_anchor_lost(profile_id, out);
        // `finish_burst_to_idle` may have honoured a deferred reap (`BurstFinish::Reap`); a reaped
        // Profile has nothing to recover.
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        // Post-finalize the Profile is Idle-anchorless on every reachable path (finalize returns
        // early on `Pending` / `Parked` and never constructs either). The guard is a structural
        // backstop rather than an assert: a non-Idle or still-anchored Profile here means finalize
        // declined, and descending would tear live state.
        if !matches!(p.state(), ProfileState::Idle) || p.current_is_some() {
            return;
        }
        // The recovery channel, NOT `tree.parent(anchor)`: `None` only after a parent-watch rejection
        // purge, where a descent would loop materialize → watch → reject. Park explicitly — the
        // honest state label; recovery comes from the channel-less park's own doors (a sensor
        // overflow re-deriving the parent from the Tree, an operator re-attach, detach).
        let Some(parent) = p.watch_root_parent() else {
            self.park_profile(profile_id, ParkNarration::Operational, out);
            return;
        };
        self.enter_anchor_recovery_descent(profile_id, parent, DescentEntry::Loss, out);
    }

    /// Unhealable-loss terminal: [`Self::finalize_anchor_lost`], then park. The wrapper for the loss
    /// routes where an immediate descent would tight-loop against a condition descent cannot fix —
    /// the three probe-`Failed { Denied }` dispatches (path-fatal `EACCES`/`ELOOP`/`EIO`: the anchor
    /// typically never left disk, so probe → fail repeats) and `refused`'s anchor purge (the kernel
    /// refused the watch, so materialize → Watch → reject repeats).
    ///
    /// The park is the typed home of "anchorless, awaiting recovery or operator action": the Profile
    /// leaves every burst-routing surface (`covering_profiles` filters `Parked`) and gains the
    /// recovery doors — a `structure` change at `watch_root_parent` or at the co-claimed anchor slot,
    /// a sensor overflow, an operator re-attach — each re-entering descent, never a Seed.
    pub(crate) fn finalize_anchor_lost_and_park(
        &mut self, profile_id: ProfileId, out: &mut StepOutput,
    ) {
        self.finalize_anchor_lost(profile_id, out);
        // A reaped Profile has nothing to park; a non-Idle or still-anchored Profile means finalize
        // declined (already Pending / Parked, the idempotence guard) — same backstop as the descend
        // wrapper.
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        if !matches!(p.state(), ProfileState::Idle) || p.current_is_some() {
            return;
        }
        self.park_profile(profile_id, ParkNarration::Operational, out);
    }

    /// The single `Parked` writer — every park entry (the two loss wrappers' park arms and
    /// [`Self::release_descent_prefix_claim`]'s descent teardown) routes the state write through
    /// here. Transitions through the `ProfileMap` chokepoint (counting the carrier edge; the dropped
    /// prior is `Idle` or a disarmed `Pending` descent — `ProbeSlot`'s Drop tripwire enforces
    /// cancel-first at the discard itself), asserts the park's anchor coherence (`Parked ⇒
    /// Unclassified ∧ AnchorClaim::None`), and narrates.
    ///
    /// `narration` keeps the operator stream honest in both directions: every *operational* park
    /// emits exactly one [`Diagnostic::ProfileParked`] (carrying the recovery channel, so a debug
    /// tail shows whether auto-recovery is possible), while a park that is part of the Profile's
    /// own teardown in the same step ([`Engine::reap_profile`]'s descent release) is silent — a
    /// Profile detached in the same step must not log as parked.
    pub(crate) fn park_profile(
        &mut self, profile_id: ProfileId, narration: ParkNarration, out: &mut StepOutput,
    ) {
        if self.profiles.transition_state(profile_id, ProfileState::Parked).is_none() {
            return;
        }
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        p.debug_assert_anchor_coherent();
        if matches!(narration, ParkNarration::Operational) {
            out.diagnostics.push(Diagnostic::ProfileParked {
                profile: profile_id,
                recovery: p.watch_root_parent(),
            });
        }
    }

    /// (pre-fire, read) — the walk read all it was sent for, its answer is committed, and the commit
    /// reopened the window by `reopened`: the walk is [`Engine::walked`]; a closing read's verdict
    /// follows ([`Self::dispatch_pre_fire_verdict`]), and a look reads on ([`Self::rest_or_close`]).
    fn dispatch_pre_fire_read(
        &mut self, profile_id: ProfileId, reopened: Option<Reopened>, reach: Reach, sent: Instant,
        now: Instant, out: &mut StepOutput,
    ) {
        self.walked(profile_id, reopened, now);
        match reach {
            Reach::Look => self.rest_or_close(profile_id, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile_id,
                &ProofAuthority::Authoritative,
                sent,
                now,
                out,
            ),
        }
    }

    /// (pre-fire, unread) — the walk had cause to read `denied` and could not, so nothing is
    /// committed: the walk is [`Engine::unwalked`]; a closing read's verdict follows
    /// ([`Self::dispatch_pre_fire_verdict`]), and a look reads on ([`Self::rest_or_close`]).
    fn dispatch_pre_fire_unread(
        &mut self, profile_id: ProfileId, denied: NonEmptyPathSet, reach: Reach, sent: Instant,
        now: Instant, out: &mut StepOutput,
    ) {
        self.unwalked(profile_id, denied.iter(), now, out);
        match reach {
            Reach::Look => self.rest_or_close(profile_id, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile_id,
                &ProofAuthority::Undischarged { denied },
                sent,
                now,
                out,
            ),
        }
    }

    /// The walk in flight answered, and its answer is not the burst's last — a look's, or a walk's
    /// whose root left its name: the burst rests for the read it takes next
    /// ([`Engine::transition_to_batching`]), or, its deadline reached, takes its closing read at
    /// once, whose answer is.
    fn rest_or_close(&mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput) {
        if self.deadline_reached(profile_id) {
            self.transition_to_verifying(profile_id, Reach::Close, now, out);
        } else {
            self.transition_to_batching(profile_id, out);
        }
    }

    /// Fold a closing read's certificate `authority` over the burst's deadline and the window the
    /// read, `sent` then, met ([`quiescence_verdict`]), and act on the verdict:
    ///
    /// - [`QuiescenceVerdict::Stable`] — [`Engine::conclude`] runs or pins over the view the answer
    ///   was committed to.
    /// - [`QuiescenceVerdict::Retry`] — the burst rests for its next read, a look or its window's
    ///   close ([`Engine::transition_to_batching`]).
    /// - [`QuiescenceVerdict::Abandon`] — [`Diagnostic::QuiescenceCeilingUnreadable`] names the
    ///   directory, and the burst finishes: its walk read nothing into the view. Its evidence parks
    ///   rather than re-batching against a region that stays unreadable, and the next burst re-proves
    ///   it.
    fn dispatch_pre_fire_verdict(
        &mut self, profile_id: ProfileId, authority: &ProofAuthority, sent: Instant, now: Instant,
        out: &mut StepOutput,
    ) {
        let (Some(pre), Some(settle)) = (
            self.profiles.get(profile_id).and_then(Profile::pre_fire_burst),
            self.settle_floor(profile_id),
        ) else {
            return;
        };
        match quiescence_verdict(authority, &pre.deadline, pre.window(sent, settle)) {
            QuiescenceVerdict::Stable(reason) => self.conclude(profile_id, reason, now, out),
            QuiescenceVerdict::Retry => self.transition_to_batching(profile_id, out),
            QuiescenceVerdict::Abandon { first_unread } => {
                out.diagnostics.push(Diagnostic::QuiescenceCeilingUnreadable {
                    profile: profile_id,
                    first_unread,
                });
                if let Some(p) = self.profiles.get_mut(profile_id) {
                    p.park_burst_evidence();
                }
                self.restart_or_finish(profile_id, now, out);
            }
        }
    }

    /// (pre-fire, Vanished) — the walk found nothing at `target`, its root.
    ///
    /// At the anchor — every Seed's walk, and a Standard walk whose chains meet there — the anchor
    /// is gone: [`Diagnostic::ProbeVanished`], then [`Self::finalize_anchor_lost_and_descend`], whose
    /// discard releases the anchor's `watch_demand` contribution so the trichotomy invariant in
    /// `reap_profile` — `!(Pending && AnchorClaim::Held)` — holds when the wrapper re-enters descent
    /// within this same step. Recovery does not depend on the anchor's FD: the kqueue registration
    /// auto-detached on the inode disappearing, and the wrapper's witnessed descent re-acquires it
    /// at materialization (`dispatch_descent_ok`'s anchor arm re-bumps `anchor.watch_demand` with
    /// the Profile's mask).
    ///
    /// Below it — a Standard walk roots at the deepest directory its chains reach — the root left
    /// its name while the anchor stands, as an `rm -rf` racing the walk does. That is a departure
    /// the walk read ([`Self::walked`]), noted as one is ([`Self::note`]) and narrated by nothing:
    /// the next walk reads the listing that held the root, one level up — a look, or the closing
    /// read at once where the deadline is reached ([`Self::rest_or_close`]) — and a root that goes
    /// on vanishing climbs to the anchor in at most its depth. No claim is released. The Profile's
    /// claim on the root holds its slot, so its path resolves; where it does not, the walk degrades
    /// to the anchor's loss, whose descent ends.
    fn dispatch_pre_fire_vanished(
        &mut self, profile_id: ProfileId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.walked(profile_id, None, now);
                self.note(profile_id, &Noted::Gone(root), Said::Own, now, out);
                self.rest_or_close(profile_id, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile: profile_id });
                self.finalize_anchor_lost_and_descend(profile_id, out);
            }
        }
    }

    /// (pre-fire, Failed) — the two [`ProbeFailure`] classes say different things and take different
    /// consequences:
    ///
    /// - [`ProbeFailure::Denied`] at the anchor — it refused its `lstat`, or could be read neither
    ///   whole nor from an earlier listing, or the prober faulted. The anchor's identity is in
    ///   question: [`Diagnostic::ProbeFailed`], then [`Self::finalize_anchor_lost_and_park`], not
    ///   the descend wrapper, since an anchor that still exists would probe and fail in a tight loop.
    ///   The park's recovery ([`Self::start_pending_recovery`]) is the parent's (or a co-claimed
    ///   anchor slot's) next event, an overflow, or a re-attach.
    /// - [`ProbeFailure::Denied`] at a root below the anchor — a directory the walk had cause to
    ///   read and could not: the answer an unread walk rooted there gives, its certificate naming
    ///   the root, so it is taken as that answer is ([`Self::dispatch_pre_fire_unread`]). It says
    ///   nothing of the anchor, and tearing the anchor down would discard a healthy baseline.
    /// - [`ProbeFailure::Pressure`] — want of a resource: the walk observed nothing.
    ///   [`Diagnostic::ProbeFailed`] on each one — pressure is its own health signal, bounded by
    ///   the deadline, and silence would hide it — and the walk is one that did not read
    ///   ([`Self::unwalked`]): the burst reads again a `settle` on. A closing read's parks the
    ///   burst's evidence once the deadline is reached; a look's reads on ([`Self::rest_or_close`]).
    ///
    /// The anchor watch and the baseline stay, and no claim is released, below the anchor.
    fn dispatch_pre_fire_failed(
        &mut self, profile_id: ProfileId, target: ResourceId, reach: Reach, sent: Instant,
        failure: ProbeFailure, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                let denied = NonEmptyPathSet::new(BTreeSet::from([root]))
                    .expect("a set of one path is not empty");
                self.dispatch_pre_fire_unread(profile_id, denied, reach, sent, now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: profile_id, failure });
                self.finalize_anchor_lost_and_park(profile_id, out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: profile_id, failure });
                self.unwalked(profile_id, [], now, out);
                match reach {
                    Reach::Close if self.deadline_reached(profile_id) => {
                        if let Some(p) = self.profiles.get_mut(profile_id) {
                            p.park_burst_evidence();
                        }
                        self.restart_or_finish(profile_id, now, out);
                    }
                    Reach::Close => self.transition_to_batching(profile_id, out),
                    Reach::Look => self.rest_or_close(profile_id, now, out),
                }
            }
        }
    }

    /// (Rebase, read) — the rebase read all it was sent for: a cut of the post-command tree proves
    /// nothing, so it concludes, on every mask. The baseline moves to the post-command tree the
    /// answer was committed to, but for what the run failed and what the burst it restarts reads
    /// ([`Engine::rebase_baseline`]), and the burst ends ([`Engine::restart_or_finish`]).
    fn dispatch_rebase_read(&mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput) {
        self.rebase_baseline(profile_id);
        self.restart_or_finish(profile_id, now, out);
    }

    /// (Rebase, unread) — the rebase could not read what it was sent for: `unread` holds each
    /// directory it had cause to read and could not, named once
    /// ([`Diagnostic::QuiescenceUnreadable`]), and nothing where it lacked a resource. Nothing is
    /// committed, and it is not read again: the view stays the tree the fire was decided on, and
    /// the baseline where the run's end left it, never moved blind. What its run absorbed is parked
    /// ([`specter_core::Profile::park_burst_evidence`]) for the next burst to read, and the burst
    /// ends ([`Engine::restart_or_finish`]).
    fn dispatch_rebase_unread<'a>(
        &mut self, profile_id: ProfileId, unread: impl IntoIterator<Item = &'a Arc<Path>>,
        now: Instant, out: &mut StepOutput,
    ) {
        out.diagnostics.extend(unread.into_iter().map(|directory| {
            Diagnostic::QuiescenceUnreadable { profile: profile_id, unread: Arc::clone(directory) }
        }));
        if let Some(p) = self.profiles.get_mut(profile_id) {
            p.park_burst_evidence();
        }
        self.restart_or_finish(profile_id, now, out);
    }

    /// (Rebase, Vanished) — the walk found nothing at `target`, its root, the post-fire mirror of
    /// [`Self::dispatch_pre_fire_vanished`].
    ///
    /// At the anchor — its departure while the command ran was the run's ([`Self::depart_anchor`])
    /// — the anchor is lost now, through [`Self::finalize_anchor_lost_and_descend`], and its return
    /// is measured against the baseline the run's end left.
    ///
    /// Below it, the root left its name after the walk was sent: a removal while the command ran
    /// names the listing that held it, which the walk would have been rooted at or above. That is a
    /// departure the walk read, noted as one is ([`Self::note`], the residual's) and narrated by
    /// nothing, and the burst ends ([`Engine::restart_or_finish`]): the one it restarts looks at
    /// the listing that held the root. Nothing is parked — all the walk was sent for was at or under
    /// the root, and went with it.
    fn dispatch_rebase_vanished(
        &mut self, profile_id: ProfileId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.note(profile_id, &Noted::Gone(root), Said::Own, now, out);
                self.restart_or_finish(profile_id, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile: profile_id });
                self.finalize_anchor_lost_and_descend(profile_id, out);
            }
        }
    }

    /// (Rebase, Failed) — the post-fire mirror of [`Self::dispatch_pre_fire_failed`]:
    ///
    /// - [`ProbeFailure::Denied`] at the anchor: [`Diagnostic::ProbeFailed`], then
    ///   [`Self::finalize_anchor_lost_and_park`] (no descent — the tight-loop rationale on
    ///   `dispatch_pre_fire_failed`).
    /// - [`ProbeFailure::Denied`] at a root below the anchor, whose own `lstat` a directory above
    ///   it refused: the answer an unread walk rooted there gives, taken as that answer is
    ///   ([`Self::dispatch_rebase_unread`], naming the root).
    /// - [`ProbeFailure::Pressure`] — a rebase that read nothing for want of a resource:
    ///   [`Diagnostic::ProbeFailed`], then the unread arm with no directory, as a pre-fire walk's
    ///   takes [`Engine::unwalked`].
    fn dispatch_rebase_failed(
        &mut self, profile_id: ProfileId, target: ResourceId, failure: ProbeFailure, now: Instant,
        out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                self.dispatch_rebase_unread(profile_id, [&root], now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: profile_id, failure });
                self.finalize_anchor_lost_and_park(profile_id, out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: profile_id, failure });
                self.dispatch_rebase_unread(profile_id, [], now, out);
            }
        }
    }

    /// True iff the Profile's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn deadline_reached(&self, profile_id: ProfileId) -> bool {
        self.profiles
            .get(profile_id)
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|pre| pre.deadline == Deadline::Reached)
    }

    /// `BurstDeadline` row — the deadline is reached ([`Engine::reach_deadline`]), so the burst's
    /// next closing read's answer that read is its last: from `Batching` or `Draining` it takes that
    /// read at once; in `Verifying` the walk in flight is kept — no event cancels it — and is that
    /// read, or a look the closing read follows at once ([`Self::rest_or_close`]), so the bound holds
    /// whatever arrives.
    ///
    /// The caller is reached only through `is_timer_referenced`, which returns false for
    /// `BurstDeadline` in `Awaiting` / `Rebasing`, so only pre-fire phases arrive and the
    /// structurally-unreachable non-pre-fire re-read folds to "no read" — a silent no-op.
    fn handle_burst_deadline(&mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput) {
        self.reach_deadline(profile_id);
        let needs_verify = self
            .profiles
            .get(profile_id)
            .and_then(|p| match p.state() {
                ProfileState::Active(ActiveBurst::PreFire(pre), _) => Some(matches!(
                    &pre.phase,
                    PreFirePhase::Batching { .. } | PreFirePhase::Draining,
                )),
                _ => None,
            })
            .unwrap_or(false);
        if needs_verify {
            self.transition_to_verifying(profile_id, Reach::Close, now, out);
        }
    }
}

/// Who said what [`Engine::drive_burst`] is told. A burst past its fire parts on it: what is said
/// while its command runs may be the command's own write.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Said {
    /// An event: the kernel said it, as it is stepped.
    Event,
    /// What the Profile's own walk, or a bind its own claim asked for, found against its view.
    Own,
    /// What a bind another claim asked for, or none, found against the Profile's view.
    Other,
}

/// Where [`Engine::drive_burst`] put a named entry — what the Profile was doing, and who said it,
/// decided it.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Driven {
    /// At rest: a burst opened on it.
    Opened,
    /// A burst took it in for a read: a pre-fire burst's next, or the burst a post-fire one restarts.
    Joined,
    /// It is the run's, which may have written it: the run absorbed it, and its rebase reads it.
    Absorbed,
    /// No burst can take it: the Profile is gone, or holds no anchor.
    Dropped,
}

/// Whether a park entry narrates. Threaded into [`Engine::park_profile`] (and through
/// [`Engine::release_descent_prefix_claim`], whose teardown caller must stay silent):
///
/// - [`Self::Operational`] — the park is the step's outcome; emit [`Diagnostic::ProfileParked`].
///   The loss wrappers' park arms, the watch-rejection descent purge, the root-vanish abandon, and
///   the walker-contract descent abandon all narrate.
/// - [`Self::Teardown`] — the park is an internal stop on the way to reap within the same step
///   ([`Engine::reap_profile`]'s descent release); the reap narrates instead, so a parked line for
///   a Profile that no longer exists would only mislead.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum ParkNarration {
    Operational,
    Teardown,
}

/// Certified outcome of a Verifying / Rebase probe response — the shared result of
/// [`Engine::certify_probe_response`], routed differently by the two callers.
///
/// The certifier accepts a typed `ProofOutcome` (a proof-route probe resolves to exactly `AnchorOk`
/// / `SubtreeProven` / `Vanished` / `Failed`; the structural `SegmentObserved` shape is parsed out
/// at the demux seam, so it is unrepresentable here), then performs the operation common to the
/// Verifying choke and the post-fire Rebase arm — lower the outcome, guard kind agreement, and part
/// an answer that read from one that could not, committing and sorting the first — and yields this
/// result.
///
/// - `Read`: the walk read all it was sent for, its answer is committed, and what the commit reopened
///   the burst's window for ([`Engine::reopened`]).
/// - `Unread`: the walk had cause to read these directories and could not; nothing is committed.
/// - `Vanished` / `Failed`: nothing at the probe's root / a read there that failed; the caller routes
///   to its own per-route cleanup.
/// - `Degraded`: the certifier resolved a terminal state and the caller does nothing. Three
///   producers, each a contract-violation degrade: a kind mismatch (the certifier emitted
///   [`Diagnostic::AnchorKindMismatch`] and tore the burst down through
///   [`Engine::finalize_anchor_lost`]); a commit that could not reach the walk's root (the burst
///   parked what it owed a read and ended); or an absent Profile at the floor (a gate breach —
///   nothing to tear down).
///
/// **Reachability.** Every `Degraded` producer is a contract-violation degrade, and all are
/// unreachable on a correct sensor: the payload-shape violation (a proof route receiving
/// `SegmentObserved`) is rejected before the certifier by the typed demux decode; the absent Profile
/// cannot occur because the gate dispatches only on `Active(Verifying | Rebasing)`; the kind mismatch
/// cannot occur because the walker collapses every on-disk Dir↔File swap to `Vanished` rather than
/// returning a kind-divergent snapshot; and a walk's root is resolved against the view its answer
/// meets, through directories the Profile's own claims hold. The channel exists to degrade these
/// violations gracefully, not to handle a reachable fault.
#[derive(Debug)]
enum CertifiedResponse {
    Read(Option<Reopened>),
    Unread(NonEmptyPathSet),
    Vanished,
    Failed(ProbeFailure),
    Degraded,
}

/// The class a departure from a slot of `kind` is filtered by, as [`ClassSet`] defines it: a
/// directory's place in its parent changed, `structure`; a file's identity changed, `content`.
const fn departure_class(kind: ResourceKind) -> ClassSet {
    if matches!(kind, ResourceKind::Dir) { ClassSet::STRUCTURE } else { ClassSet::CONTENT }
}

#[cfg(test)]
mod tests {
    //! Per-input dispatch tests. Each `(state, input)` cell of the transition table gets a focused
    //! test. Goes hand-in-hand with the integration suite at `tests/integration.rs` which covers
    //! full-lifecycle flows.

    // Tests prioritize readability over the workspace's pedantic style budget.
    #![allow(
        clippy::items_after_statements,
        clippy::manual_let_else,
        clippy::match_wildcard_for_single_variants,
        clippy::missing_const_for_fn,
        clippy::needless_pass_by_value,
        clippy::option_if_let_else,
        clippy::redundant_clone,
        clippy::single_match_else,
        clippy::too_many_lines,
        clippy::unnecessary_wraps
    )]

    use crate::Engine;
    use compact_str::CompactString;
    use specter_core::program::SpawnBody;
    use specter_core::testkit::{
        MockSensor, covered_at, dir_snap_nested, proven, single_exec_program,
    };
    use specter_core::{
        ActionProgram, ActiveBurst, AnchorClaim, ArgPart, ArgTemplate, Baseline, BurstFinish,
        ChildEntry, ClaimKind, ClassSet, CorrelationId, Departure, DescentWitness, Diagnostic,
        DirChild, DirMeta, DirSnapshot, Effect, EffectCompletion, EffectKey, EffectOutcome,
        EffectScope, EntryKind, FS_ROOT_SEGMENT, Forced, FsEvent, FsIdentity, Input, LeafEntry,
        Named, NonEmptyPathSet, Opened, OverflowScope, Owed, PathSet, Placeholder, PostFirePhase,
        PreFireBurst, PreFirePhase, ProbeFailure, ProbeOp, ProbeOutcome, ProbeRequest,
        ProbeResponse, ProbeSlot, ProfileState, ProofAuthority, ProofObligation, Reach, Reopened,
        ResourceId, ResourceKind, ResourceRole, StepOutput, SubAttachAnchor, SubAttachRequest,
        SubAttachTarget, SubRef, SubtreeScan, Termination, TimerKind, TreeSnapshot, Unsettled,
        WatchOp,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const SETTLE: Duration = Duration::from_millis(100);
    const MAX_SETTLE: Duration = Duration::from_secs(6);
    /// Default events mask for the shared `engine_with_attached_sub` fixture — `STRUCTURE | CONTENT`
    /// matches production `EffectScope::SubtreeRoot` Profiles: both classes of a subtree's proof,
    /// so a closing read reads the chains of what its burst was told. CONTENT also sets
    /// `has_per_file_fds = true`, so the reconciler emits per-file FD `WatchOp`s for File children.
    /// Tests that pin "no per-file FDs" opt into `ClassSet::EMPTY` (or a CONTENT-free mask) inline.
    const DEFAULT_EVENTS: ClassSet = ClassSet::DEFAULT_SUBTREE_ROOT;
    const NO_EVENTS: ClassSet = ClassSet::EMPTY;

    fn empty_program() -> Arc<ActionProgram> {
        single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/true")])], Duration::MAX)
    }

    fn diff_program() -> Arc<ActionProgram> {
        single_exec_program(
            [ArgTemplate::new([
                ArgPart::literal("fmt"),
                ArgPart::Placeholder(Placeholder::Created),
            ])],
            Duration::MAX,
        )
    }

    /// Engine + Sub attached at `/anchor` (Dir, recursive). Returns the engine, `ProfileId`, `SubId`.
    fn engine_with_attached_sub()
    -> (Engine, specter_core::ProfileId, specter_core::SubId, ResourceId, Instant) {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let out = e.step(Input::AttachSub(req), now);
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        (e, pid, sid, r, now)
    }

    /// V5-native test helper: build a `TreeSnapshot::Dir` with the supplied single-component
    /// children. Each child is `(name, EntryKind, inode)`; Dirs are emitted as
    /// `DirChild::Uncovered(_)` (the walker stored the entry but did not recurse). Tests that need
    /// nested subtrees should use `dir_with_subtree`. Returns `Arc<DirSnapshot>` directly — the typed
    /// `ProbeOutcome::SubtreeProven` variant carries an `Arc<DirSnapshot>`, not a wrapping
    /// `TreeSnapshot`.
    fn dir_tree_snap(children: Vec<(&str, EntryKind, u64)>) -> Arc<DirSnapshot> {
        let mut map: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
        for (name, kind, inode) in children {
            let child = match kind {
                EntryKind::Dir => {
                    ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, 0)))
                }
                _ => ChildEntry::Leaf(LeafEntry::synthetic(
                    kind,
                    0,
                    UNIX_EPOCH,
                    FsIdentity::synthetic(inode, 0),
                )),
            };
            map.insert(CompactString::new(name), child);
        }
        Arc::new(DirSnapshot::new(
            DirMeta::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
            0,
            map,
        ))
    }

    /// `LeafEntry` for File-anchored Profiles. Consumed directly by `ProbeOutcome::AnchorOk`; the
    /// wrapping `TreeSnapshot::File` lives on the engine-internal `Profile.current`, not the wire
    /// response.
    fn file_tree_snap(kind: EntryKind, size: u64, mtime: SystemTime, inode: u64) -> LeafEntry {
        LeafEntry::synthetic(kind, size, mtime, FsIdentity::synthetic(inode, 0))
    }

    /// Drive a fresh-attach cold Seed burst from `Active(PreFire(Verifying))` through its quiescence
    /// verdict to pinned `Idle`, pinning against `snap`. After this, `Profile.current` and
    /// `Profile.baseline` are set to `snap`.
    ///
    /// The cold Seed burst pins on the first `Authoritative` response: a first read is the baseline,
    /// so its answer is not sorted, its window is closed, and the fold reaches
    /// `Stable(StableReason::Natural)` over a view equal to its baseline, which pins and finishes
    /// to Idle. A Seed reads at its birth, so the helper answers that read directly — no Batching
    /// settle expiry, no second read.
    ///
    /// Returns the pinning response's [`StepOutput`] so callers can assert the Seed-completion
    /// emission (a first read runs nothing, so it is effect-empty).
    fn complete_seed_burst_with(
        e: &mut Engine, pid: specter_core::ProfileId, snap: Arc<DirSnapshot>,
    ) -> StepOutput {
        let at = Instant::now();
        let correlation = e
            .pending_probe_for(pid)
            .expect("cold-Seed Verifying probe in flight from start_seed_burst(None)");
        let last = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: Arc::clone(&snap),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            at,
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "one Authoritative Seed sample pins the baseline → Idle",
        );
        last
    }

    /// [`complete_seed_burst_with`] against an empty baseline — the common case for attach→Idle
    /// setups that don't pin specific children.
    fn complete_seed_burst(e: &mut Engine, pid: specter_core::ProfileId) -> StepOutput {
        complete_seed_burst_with(e, pid, dir_tree_snap(vec![]))
    }

    /// Assert every Seed — a pre-fire burst owing the whole subtree — is in
    /// `Active(PreFire(Verifying))` with a probe in flight from its birth.
    ///
    /// Pure state projection over the whole `ProfileMap`: `start_seed_burst` puts every Seed in
    /// `Verifying` at its birth with its probe in flight, so this helper does not advance time. For
    /// the full Seed pin use [`complete_seed_burst`].
    fn assert_seed_verifying(e: &Engine) {
        let pids: Vec<_> = e.profiles.iter().map(|(pid, _)| pid).collect();
        for pid in pids {
            let Some(p) = e.profiles.get(pid) else {
                continue;
            };
            let ProfileState::Active(ActiveBurst::PreFire(pre), _) = p.state() else {
                continue;
            };
            if matches!(pre.owed, Owed::Whole) {
                assert!(
                    matches!(pre.phase, PreFirePhase::Verifying { .. }),
                    "a Seed reads at its birth: expected Verifying, got {:?}",
                    pre.phase,
                );
            }
        }
    }

    // ---- attach_sub ----

    #[test]
    fn attach_sub_fresh_profile_emits_watch_probe() {
        let (mut e, _pid, _sid, r, _now) = engine_with_attached_sub();
        // After attach: anchor watch_demand=1, Profile is Active(Seed Verifying).
        assert_eq!(e.tree.get(r).unwrap().watch_demand(), 1);
        let _ = e.cancel_all_in_flight_probes();
    }

    /// `Profile.kind` is the cached witness of the anchor's classification:
    /// `transition_to_verifying`'s probe-target dispatch and `Engine::emit`'s `compute_cwd` dispatch
    /// read this rather than re-deriving the kind from the Tree on every call. A resource-based
    /// attach against a kind-classified slot must populate the field at the `attach_sub_inner`
    /// post-`Profile::new` write.
    #[test]
    fn attach_sub_caches_anchor_kind_for_classified_resource() {
        let (mut e, pid, _sid, _r, _now) = engine_with_attached_sub();
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            Some(ResourceKind::Dir),
            "resource-based attach reads the classified anchor's kind into Profile.kind",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Resource-based attach against an `Unknown` slot leaves `Profile.kind = None` until the first
    /// probe response classifies the anchor. The commit of that response writes the field from its
    /// shape — the rare unprobed-attach path's only signal of the anchor's classification.
    #[test]
    fn attach_sub_unprobed_anchor_seeds_kind_on_first_response() {
        let mut e = Engine::new();
        // Resource exists but kind is left Unknown — the rare path where a caller passes a
        // resource-based attach against a freshly-`ensure`'d slot whose kind hasn't been classified
        // by any prior probe.
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();

        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            None,
            "unprobed anchor → Profile.kind starts as None",
        );

        // The Seed's read is in flight from its birth.
        assert_seed_verifying(&e);

        // Drive the first Seed verify with a Dir-shaped response. The kind-classification fallback
        // in `dispatch_burst_outcome` caches the anchor kind from the response shape on the *first*
        // response, before the first-sample `Retry` verdict re-batches.
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        let snap = dir_tree_snap(vec![]);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now,
        );
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            Some(ResourceKind::Dir),
            "Seed-Ok fallback caches the anchor kind from the response shape",
        );
    }

    /// `dispatch_burst_outcome` is the one fan-out for every burst, a Seed's and a Standard one, so
    /// the kind-classification fallback fires from every burst arm — not just Seed. Companion to
    /// `attach_sub_unprobed_anchor_seeds_kind_on_first_response`: that test pins the Seed-Ok /
    /// SubtreeProven path; this one pins it explicitly through the same outcome shape and asserts
    /// the Profile reaches its first classification before any subsequent dispatcher work runs.
    #[test]
    fn dispatch_burst_outcome_classifies_kind_on_first_seed_subtree() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        // Leave the Resource Unknown — anchor_kind from `Resource::kind()` collapses Unknown to None,
        // so Profile.kind starts as None.
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let now = Instant::now();
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            None,
            "unprobed anchor → Profile.kind starts as None",
        );

        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        let snap = dir_tree_snap(vec![]);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now,
        );
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            Some(ResourceKind::Dir),
            "SubtreeProven on a kind-None Profile classifies as Dir at dispatch_burst_outcome",
        );
    }

    /// Mirror of the SubtreeProven test for the AnchorOk arm: an `AnchorOk(leaf)` response on a
    /// Profile whose `kind` was None classifies the anchor as `File`. The walker's response variant
    /// is the canonical witness, so the fallback cannot be specialised to one shape.
    #[test]
    fn dispatch_burst_outcome_classifies_kind_on_first_seed_anchor() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        // Resource is Unknown ⇒ Profile.kind starts as None. The Seed burst emits
        // `ProbeRequest::Subtree` per the unified fallback (Subtree is the safe default for
        // unclassified anchors). The walker, finding a regular file at the path, replies with
        // `Vanished` in production (kind mismatch). For this test we synthesise an `AnchorOk(leaf)`
        // response — a deliberate deviation that exercises the dispatch_burst_outcome classification
        // path for AnchorOk; the walker never produces this response shape against a Subtree request,
        // but the engine's classification logic must still fall out correctly if it ever does
        // (defense-in-depth + symmetry with the SubtreeProven arm).
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let now = Instant::now();
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            None,
            "unprobed anchor → Profile.kind starts as None",
        );

        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        let leaf = file_tree_snap(EntryKind::File, 0, UNIX_EPOCH, 1);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::AnchorOk(leaf),
            }),
            now,
        );
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            Some(ResourceKind::File),
            "AnchorOk on a kind-None Profile classifies as File at dispatch_burst_outcome",
        );
    }

    /// Walker contract: a `Pending` Profile (descent state) probes a Dir prefix with
    /// `ProbeRequest::Descent`; the only valid responses are `SegmentObserved`, `Vanished`, or
    /// `Failed`. An `AnchorOk` in this slot is a walker-side bug — descent never queries an anchor's
    /// `lstat` shape. `DescentOutcome::try_from` rejects it at the demux seam and the Descent arm
    /// routes to `walker_contract_violated_descent`, which fires a `debug_assert!` in dev/CI and,
    /// in release, emits `WalkerContractViolated` and abandons the descent prefix (no re-probe loop
    /// against a buggy walker). The test pins the dev/CI panic.
    ///
    /// Disabled in release builds via the standard `cfg_attr` discipline, mirroring
    /// `mint_probe_correlation_panics_on_double_open`.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "walker contract violated")]
    fn dispatch_descent_with_anchor_outcome_is_walker_contract_violation() {
        let mut e = Engine::new();
        let foo = e
            .tree
            .ensure_path(&[FS_ROOT_SEGMENT, "foo"], ResourceRole::User)
            .expect("non-empty fixture");
        e.tree.set_kind(foo, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "guard".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/foo/bar")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let now = Instant::now();
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert!(
            matches!(
                e.profiles.get(pid).map(specter_core::Profile::state),
                Some(ProfileState::Pending(_)),
            ),
            "path-based attach against an absent leaf goes Pending",
        );
        let correlation = e.pending_probe_for(pid).expect("descent probe in flight at the prefix");

        // `AnchorOk` from a Descent probe is structurally impossible from the production walker —
        // `probe_descent` answers a structural query and can only yield `SegmentObserved` /
        // `Vanished` / `Failed`. We synthesise the breach to exercise the walker-contract
        // debug_assert in `walker_contract_violated_descent`.
        let leaf = file_tree_snap(EntryKind::File, 0, UNIX_EPOCH, 1);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::AnchorOk(leaf),
            }),
            now,
        );
    }

    /// Walker contract: a Verifying / Rebasing probe response carries a quiescence observation
    /// (`AnchorOk` / `SubtreeProven` / `Vanished` / `Failed`). A `SegmentObserved` outcome — the
    /// descent-route shape, which no production walker answers a `Subtree` read with — is rejected
    /// at the demux seam: loud in a debug build, and in a release one the burst ends as a walk that
    /// read nothing does. Here a rebase told a change while it read: what its burst owes a read is
    /// parked, and the burst it restarts owes it, told what was said.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "walker contract violated"))]
    fn a_walk_answered_out_of_contract_is_loud_in_debug_and_parks_what_its_burst_owes() {
        let (e, pid, said, out) =
            rebase_told_something(ProbeOutcome::SegmentObserved { kind: None });
        assert!(
            out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::WalkerContractViolated { owner } if *owner == pid)
            ),
            "the violation is named; got {:?}",
            out.diagnostics,
        );
        let pre = e.profiles.get(pid).unwrap().pre_fire_burst().expect("a burst restarts");
        let anchor = said.parent().expect("a.rs lies under the anchor");
        assert!(
            matches!(&pre.owed, Owed::Paths(owed) if owed.iter().map(AsRef::as_ref).eq([anchor])),
            "it owes what its burst parked, what its run absorbed: {:?}",
            pre.owed,
        );
        assert!(
            pre.named.files.contains(&said),
            "it is told what was said since the rebase was sent"
        );
    }

    /// `certify_probe_response`'s inline kind guard: a `Profile.kind = Some(File)` receiving a
    /// Dir-shaped response is a structurally unreachable kind divergence (the typed `ProbeRequest`
    /// chain emits `AnchorFile` for File-kinded Profiles, and the walker collapses any Dir↔File swap
    /// to `Vanished` by construction). The guard catches the case at the verdict floor and routes
    /// through [`Engine::finalize_anchor_lost`] rather than misroute the Dir snapshot onto a
    /// File-kinded Profile (which would leak watch contributions and break the cross-field
    /// invariant).
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "walker contract violated")]
    fn kind_mismatched_response_routes_through_finalize_anchor_lost_debug() {
        // Set up a File-kinded Profile in Active(Verifying) and inject a SubtreeProven (Dir)
        // response.
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::File);
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::METADATA,
        );
        let now = Instant::now();
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        // A cold Seed reads at its birth: a single Authoritative sample pins → Idle.
        let mut at = now + SETTLE;
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::AnchorOk(file_tree_snap(EntryKind::File, 0, UNIX_EPOCH, 1)),
            }),
            at,
        );
        assert_eq!(
            e.profiles.get(pid).and_then(specter_core::Profile::kind),
            Some(ResourceKind::File)
        );

        // Drive a Standard burst (FsEvent at the anchor) and let the settle timer fire so a Verifying
        // probe is in flight.
        at += SETTLE;
        let _ =
            e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::METADATA) }, at);
        let settle_at = at + SETTLE;
        while let Some(entry) = e.pop_expired(settle_at) {
            e.step(
                Input::TimerExpired { id: entry.id, kind: entry.kind, profile: entry.profile },
                settle_at,
            );
        }
        let correlation = e.pending_probe_for(pid).expect("Standard Verifying probe in flight");

        // Inject the kind-mismatched response: a SubtreeProven (Dir) for a File-kinded Profile. The
        // boundary check fires the debug_assert.
        let dir = dir_tree_snap(vec![]);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            settle_at,
        );
    }

    #[test]
    fn attach_sub_existing_profile_bumps_refcount() {
        let (mut e, pid, _sid, r, now) = engine_with_attached_sub();
        let pre_state = matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Active(_, _));
        assert!(pre_state, "first attach went Active");
        let pre_count = e.subs.at(pid).len();

        // Second attach with the same config_hash — must match the fixture's events mask, since
        // `events` folds into `config_hash`.
        let req = SubAttachRequest::for_anchor(
            "second".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let out = e.step(Input::AttachSub(req), now);
        let sid2 = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        assert_eq!(e.subs.at(pid).len(), pre_count + 1);
        assert_eq!(e.subs.get(sid2).unwrap().profile(), pid, "shared Profile");
        // No fresh watch/probe emitted: existing Profile already has them.
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---- ProbeResponse dispatch ----

    /// Smoke test: a `TreeSnapshot::Dir(...)` with one Leaf entry lands as a Seed-Ok on the Profile
    /// (no Effect, baseline set). Pins the dispatch wiring; the rest of the engine test suite is
    /// the broad coverage.
    #[test]
    fn engine_dispatch_through_shim_matches_v4_behaviour() {
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        // Drive the Seed burst to a pinned Idle baseline.
        let out = complete_seed_burst(&mut e, pid);
        let p = e.profiles.get(pid).unwrap();
        assert!(matches!(p.state(), ProfileState::Idle));
        assert!(p.current().is_some(), "Seed-Ok sets current");
        assert!(out.effects().is_empty(), "Seed bursts never fire Effects");
    }

    #[test]
    fn probe_response_seed_ok_sets_baseline_and_idles_no_effect() {
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        let out = complete_seed_burst(&mut e, pid);

        let p = e.profiles.get(pid).unwrap();
        assert!(matches!(p.state(), ProfileState::Idle));
        assert!(matches!(p.baseline(), Baseline::Snapshot(_)));
        assert!(p.current().is_some());
        assert!(out.effects().is_empty(), "Seed bursts never fire Effects");
    }

    #[test]
    fn probe_response_seed_vanished_parks_and_diagnoses() {
        let (mut e, pid, _sid, _r, now) = engine_with_attached_sub();
        // Answer the Seed's read at its birth Vanished — a terminal outcome regardless of verdict.
        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            now + SETTLE,
        );
        let p = e.profiles.get(pid).unwrap();
        // Root anchor — no recovery parent, so the observed-loss wrapper's fallback parks.
        assert!(matches!(p.state(), ProfileState::Parked));
        assert_eq!(p.baseline(), &Baseline::Unset, "no read set one");
        assert!(p.current().is_none());
        let has_diag =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. }));
        assert!(has_diag);
    }

    #[test]
    fn probe_response_seed_failed_diagnoses() {
        let (mut e, pid, _sid, _r, now) = engine_with_attached_sub();
        // Answer the Seed's read at its birth Failed — a terminal outcome regardless of verdict.
        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
            }),
            now + SETTLE,
        );
        let has_diag =
            out.diagnostics.iter().any(|d| {
                matches!(
                    d,
                    Diagnostic::ProbeFailed { failure: ProbeFailure::Denied { errno: 13 }, .. },
                )
            });
        assert!(has_diag);
    }

    #[test]
    fn probe_response_correlation_mismatch_drops_with_diagnostic() {
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        // Inject a response with the wrong correlation.
        let bogus = specter_core::ProbeCorrelation::from(99_999);
        let snap = dir_tree_snap(vec![]);
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: bogus,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            Instant::now(),
        );
        let stale =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. }));
        assert!(stale);
        // State unchanged: still Active(Seed Verifying).
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Active(_, _)));
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn probe_response_for_idle_profile_drops_with_diagnostic() {
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        // Profile is Idle; injecting a ProbeResponse drops with diagnostic.
        let snap = dir_tree_snap(vec![]);
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: specter_core::ProbeCorrelation::from(1),
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            Instant::now(),
        );
        let stale =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. }));
        assert!(stale);
    }

    // I5-breach panic/diagnostic tests deleted: the forged "probe armed in non-mint phase" shape
    // they exercised is structurally unrepresentable once probe correlation lives on a state-resident
    // `ProbeSlot` — a slot can only be armed via its owning phase's typed transition, so the (state,
    // phase)-mismatch arm cannot be reached without forging an invalid state. Structural property
    // tests for `ProbeSlot` live in `specter-core`'s `probe.rs` `#[cfg(test)] mod tests`.

    // ---- Standard burst dispatch ----

    #[test]
    fn standard_burst_stable_emits_effect_and_awaits() {
        // Stable verdict emits the Effect and transitions to `PostFirePhase::Awaiting`; the engine
        // waits for the completion before returning to Idle. Idle means "nothing in flight" —
        // outstanding Effects keep the burst Active until they report back.
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();
        // FsEvent at anchor → Standard Batching.
        e.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
        // Settle fires.
        while let Some(entry) = e.pop_expired(now + SETTLE) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                now + SETTLE,
            );
        }
        // The verify shows `a.rs` for the first time, which reopens the window; the read a `settle`
        // on finds nothing new and folds through `quiescence_verdict` to
        // `Stable(StableReason::Natural)`, whose view differs from the baseline the Seed pinned: it
        // fires the Effect.
        let snap = dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]);
        let crate::testkit::Verify { out, .. } = crate::testkit::conclude_with(
            &mut e,
            pid,
            || proven(Arc::clone(&snap)),
            now + SETTLE + Duration::from_millis(1),
        );
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => post,
            _ => panic!("expected Active(Awaiting) after firing"),
        };
        assert!(
            matches!(&burst.phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1),
            "stable verdict transitions to Awaiting with one outstanding Effect; got {:?}",
            burst.phase,
        );
        assert_eq!(out.effects().len(), 1, "one Effect emitted at stable verdict");
        let eff = &out.effects()[0];
        assert!(!eff.forced);
        // Engine carries the lowered ActionProgram; the actuator resolves argv at spawn time. Assert
        // on the template's literal-only first arg instead of the resolved argv. (`/bin/true` is
        // the test's stub command — see `empty_program()`.)
        let SpawnBody::Exec(exec) = &eff.program.ops()[0].body() else {
            panic!("expected SpawnBody::Exec");
        };
        assert_eq!(exec.argv().len(), 1);
        assert!(matches!(
            exec.argv()[0].parts(),
            [specter_core::ArgPart::Literal(s)] if s.as_str() == "/bin/true"
        ));
        // Substitution-domain inputs that the actuator-side resolver renders to SPECTER_PATH /
        // SPECTER_WATCH / SPECTER_FORCED / SPECTER_EVENT_KIND.
        assert!(
            !eff.anchor_path.as_os_str().is_empty(),
            "anchor_path populated; resolver derives target_path from anchor + relative"
        );
        assert!(
            !eff.sub_name.is_empty(),
            "sub_name populated for ${{specter.watch}} / SPECTER_WATCH"
        );
        assert!(!eff.forced, "SPECTER_FORCED == \"0\" derives from forced=false");
        assert!(
            matches!(eff.target, specter_core::EffectTarget::Subtree { .. }),
            "EVENT_KIND=dir-subtree derives from the Subtree target",
        );
        // SPECTER_DIFF_PATH is an actuator-side augmentation; engine's Effect doesn't carry it. The
        // structural witness is `eff.diff()`:
        assert!(eff.diff().is_none(), "engine doesn't include diff for non-needs_diff Sub");
        // cwd derives from (anchor_path, anchor_kind) at spawn time. Pin both:
        assert_eq!(eff.anchor_path.as_os_str(), "anchor");
        assert_eq!(eff.anchor_kind, specter_core::ResourceKind::Dir);
    }

    #[test]
    fn emit_subtree_root_uses_parent_dir_for_file_profile() {
        // Contract: SubtreeRoot Sub anchored at a File-kind Profile derives the Effect's `cwd` from
        // the file's parent dir (not the file itself — `Command::current_dir` requires a directory).
        // The surrounding burst flow (probe target, current-shape preservation, graft path) is
        // exercised by `standard_burst_on_file_anchor_targets_anchor_not_parent_dir`; this test
        // asserts only the cwd / env-var contract.
        let mut e = Engine::new();
        let parent = e.tree.ensure_root("parentdir", ResourceRole::User);
        e.tree.set_kind(parent, ResourceKind::Dir);
        let file_anchor =
            e.tree.ensure_child(parent, "main.rs", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(file_anchor, ResourceKind::File);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "build".into(),
            SubAttachAnchor::Resource(file_anchor),
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        // Seed → Idle: a cold Seed reads at its birth, and a single Authoritative response pins →
        // Idle.
        let snap = file_tree_snap(EntryKind::File, 0, std::time::UNIX_EPOCH, 1);
        let seed_corr = e
            .pending_probe_for(pid)
            .expect("cold-Seed Verify probe in flight at burst construction");
        e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: seed_corr,
                outcome: ProbeOutcome::AnchorOk(snap),
            }),
            now + SETTLE,
        );
        // Standard burst over the file grown in place. Start it after the Seed pin so the timeline
        // stays monotonic.
        let t1 = now + SETTLE * 3;
        e.step(
            Input::FsEvent { resource: file_anchor, event: FsEvent::Changed(ClassSet::CONTENT) },
            t1,
        );
        let t2 = t1 + SETTLE * 2;
        while let Some(entry) = e.pop_expired(t2) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t2,
            );
        }
        // The file's event announced its move, so the verify response folds to
        // `Stable(StableReason::Natural)` on the first sample — single dispatch fires the Effect.
        let std_corr = e.pending_probe_for(pid).expect("Verifying probe in flight");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: std_corr,
                outcome: ProbeOutcome::AnchorOk(file_tree_snap(
                    EntryKind::File,
                    1,
                    std::time::UNIX_EPOCH,
                    1,
                )),
            }),
            t2,
        );
        assert_eq!(out.effects().len(), 1);
        let eff = &out.effects()[0];
        // File-kind anchor: actuator's `compute_cwd` returns parent dir. The engine's job here is
        // to pin (anchor_path, anchor_kind) so the actuator's compute_cwd reaches "parentdir". The
        // original cwd assertion ("File-kind anchor uses parent dir as cwd") is now structural:
        // anchor_path is the file, anchor_kind is File ⇒ compute_cwd returns parent.
        assert_eq!(eff.anchor_path.as_os_str(), "parentdir/main.rs");
        assert_eq!(eff.anchor_kind, specter_core::ResourceKind::File);
        // SPECTER_PATH and SPECTER_ANCHOR both derive from `anchor_path` for a File-anchor Subtree
        // Effect: the resolver returns `Cow::Borrowed(&anchor_path)` when `relative()` is empty, so
        // both env values share the same byte sequence.
        assert_eq!(eff.relative(), "");
    }

    #[test]
    fn standard_burst_on_file_anchor_targets_anchor_not_parent_dir() {
        // Realistic Standard-burst-on-File-anchor flow. A real Sensor probing a File anchor returns
        // `TreeSnapshot::File(leaf)`; the engine must (1) probe the anchor itself rather than the
        // parent dir and (2) preserve `Profile.current` as `TreeSnapshot::File(_)` post-dispatch —
        // the snapshot navigation invariant `current` is anchor-shaped breaks if a Standard burst
        // graft wholesale-replaces with a Dir snapshot rooted at the parent.
        let mut e = Engine::new();
        let parent = e.tree.ensure_root("parentdir", ResourceRole::User);
        e.tree.set_kind(parent, ResourceKind::Dir);
        let file_anchor =
            e.tree.ensure_child(parent, "main.rs", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(file_anchor, ResourceKind::File);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "build".into(),
            SubAttachAnchor::Resource(file_anchor),
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();

        // A cold Seed reads at its birth: a single Authoritative sample pins → Idle.
        let snap = file_tree_snap(EntryKind::File, 0, UNIX_EPOCH, 1);
        let seed_corr = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: seed_corr,
                outcome: ProbeOutcome::AnchorOk(snap),
            }),
            now + SETTLE,
        );

        // Drive a Standard burst from an FsEvent at the file. Capture the probe request emitted on
        // the settle-timer expiry step. Start it after the Seed burst's two settle windows (monotonic
        // timeline).
        let t1 = now + SETTLE * 3;
        e.step(
            Input::FsEvent { resource: file_anchor, event: FsEvent::Changed(ClassSet::CONTENT) },
            t1,
        );
        let t2 = t1 + SETTLE * 2;
        let mut probe_request: Option<ProbeRequest> = None;
        while let Some(entry) = e.pop_expired(t2) {
            let out = e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t2,
            );
            for op in out.probe_ops().iter() {
                if let ProbeOp::Probe { request } = op {
                    probe_request = Some(request.clone());
                }
            }
        }

        // (1) The Standard probe is `AnchorFile` and its `target_path` is the anchor's filesystem
        // path. The two assertions are the structural witnesses for the v1 design: File anchors take
        // the typed `AnchorFile` arm (single-`lstat` walker dispatch) and never promote past the
        // anchor to the parent dir.
        let anchor_path = e.tree.path_of(file_anchor).expect("anchor path resolves");
        match probe_request.as_ref() {
            Some(ProbeRequest::AnchorFile { target_path, .. }) => {
                assert_eq!(
                    *target_path, anchor_path,
                    "AnchorFile target_path is the anchor's filesystem path",
                );
            }
            other => panic!(
                "Standard burst on a File-anchored Profile must emit ProbeRequest::AnchorFile; \
                 got {other:?}",
            ),
        }

        // (2) Inject a realistic File response (kqueue per-file FD path): the file grown in place,
        // a move its event announced. The verify response folds through `quiescence_verdict` to
        // `Stable(StableReason::Natural)` on the first sample — single dispatch, grafts the leaf
        // into `current` and fires the Effect.
        let std_corr = e.pending_probe_for(pid).expect("Standard verify probe in flight");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: std_corr,
                outcome: ProbeOutcome::AnchorOk(file_tree_snap(EntryKind::File, 1, UNIX_EPOCH, 1)),
            }),
            t2,
        );

        let p = e.profiles.get(pid).expect("Profile alive");
        match p.current() {
            Some(TreeSnapshot::File(_)) => {} // navigation invariant preserved
            Some(TreeSnapshot::Dir(arc)) => panic!(
                "Profile.current corrupted to Dir(root_meta={:?}); expected File(leaf)",
                arc.root_meta(),
            ),
            None => panic!("Profile.current must be Some(File(leaf)) post-Standard"),
        }

        // (3) Stable verdict ⇒ exactly one Effect fires.
        assert_eq!(out.effects().len(), 1, "stable verdict ⇒ exactly one Effect fires");

        // (4) The anchor's `watch_demand` is exactly 1 (Profile claim only).
        assert_eq!(
            e.tree.get(file_anchor).map(specter_core::Resource::watch_demand),
            Some(1),
            "no spurious watch_demand bump on the anchor",
        );
    }

    /// A window a change holds open at the deadline is cut short: the deadline's read is the burst's
    /// last, and its run is forced.
    #[test]
    fn standard_burst_force_fires_on_max_settle() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();
        let change =
            || Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) };
        e.step(change(), now);
        // A change inside the last settle before the deadline holds the window open through it.
        let held = now + MAX_SETTLE;
        e.step(change(), held);
        let deadline = held + Duration::from_millis(1);
        crate::testkit::drain_due(&mut e, deadline);
        let correlation = e.pending_probe_for(pid).expect("the deadline reads at once");

        let snap = dir_tree_snap(vec![("new.rs", EntryKind::File, 99)]);
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            deadline,
        );
        // Forced fire transitions to Awaiting (Effect in flight). The post-fire rebase happens when
        // the eventual EffectComplete drives the Awaiting → Rebasing transition.
        let phase = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => &post.phase,
            _ => panic!("expected Active(Awaiting)"),
        };
        assert!(
            matches!(phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1),
            "force-fired stable verdict transitions to Awaiting; got {phase:?}",
        );
        assert_eq!(out.effects().len(), 1);
        assert!(out.effects()[0].forced, "force-fired Effect must carry forced=true");
    }

    /// No event cancels a walk: a change during the Seed's walk is noted — the window opens at it,
    /// at its entry — and the walk stays in flight, its correlation and its phase as they were.
    #[test]
    fn an_event_during_a_walk_keeps_the_walk() {
        let (mut e, pid, _sid, root, _) = engine_with_attached_sub();
        assert_seed_verifying(&e);
        let in_flight = e.pending_probe_for(pid).expect("the Seed's walk is in flight");
        let at = Instant::now();
        let out = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) },
            at,
        );
        assert!(out.probe_ops().is_empty(), "no Cancel and no walk: {:?}", out.probe_ops());
        assert_eq!(e.pending_probe_for(pid), Some(in_flight), "the walk stays in flight");
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            other => panic!("expected Active(PreFire), got {other:?}"),
        };
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert_eq!(
            burst.opened,
            Some(Opened { at, by: Unsettled::Event, path: e.tree.path_of(root) })
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A walk that read all it was sent for is committed when it answers, before it is judged: the
    /// first sample of a structure-only burst concludes nothing, yet it is the view, and the
    /// directory it shows is watched. A walk that could not read what it was sent for changes
    /// nothing.
    #[test]
    fn an_answer_that_does_not_conclude_is_the_view_and_an_unread_one_is_not() {
        let mut e = Engine::new();
        let anchor = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(anchor, ResourceKind::Dir);
        let t0 = Instant::now();
        let (_sid, pid) = crate::testkit::attach_structure_only(&mut e, anchor, t0);
        complete_seed_burst(&mut e, pid);
        let _ = e.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            t0,
        );

        let respond = |e: &mut Engine, at: Instant, snapshot, authority| {
            crate::testkit::drain_due(e, at);
            let correlation = e.pending_probe_for(pid).expect("the settle's walk is in flight");
            let outcome = ProbeOutcome::SubtreeProven { snapshot, authority };
            e.step(Input::ProbeResponse(ProbeResponse { owner: pid, correlation, outcome }), at)
        };

        let read = dir_snap_nested(&[("d", covered_at(2, &[]))]);
        let t1 = t0 + SETTLE * 2;
        let out = respond(&mut e, t1, Arc::clone(&read), ProofAuthority::Authoritative);
        assert!(out.effects().is_empty(), "a first sample concludes nothing");
        assert_eq!(current_hash(&e, pid), Some(read.dir_hash()), "the answer is the view");
        let d = e.tree.lookup(Some(anchor), "d").expect("the commit makes the directory's slot");
        assert!(
            out.watch_ops
                .iter()
                .any(|op| matches!(op, WatchOp::Watch { resource, .. } if *resource == d)),
            "the directory the answer shows is watched from it; got {:?}",
            out.watch_ops,
        );

        let unread = dir_snap_nested(&[("d", covered_at(2, &[])), ("late", covered_at(3, &[]))]);
        let denied = Arc::from(std::path::Path::new("anchor/d"));
        let out = respond(
            &mut e,
            t1 + SETTLE * 2,
            unread,
            ProofAuthority::certify(BTreeSet::from([denied])),
        );
        assert!(
            out.watch_ops.is_empty(),
            "an unread answer asks for no watch: {:?}",
            out.watch_ops
        );
        assert_eq!(
            current_hash(&e, pid),
            Some(read.dir_hash()),
            "an unread answer is not the view"
        );
    }

    /// What `out` names unreadable ([`Diagnostic::QuiescenceUnreadable`]), in order.
    fn named_unreadable(out: &StepOutput) -> Vec<&std::path::Path> {
        out.diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::QuiescenceUnreadable { unread, .. } => Some(unread.as_ref()),
                _ => None,
            })
            .collect()
    }

    /// A walk that could not read a directory names it at the first answer that meets it, and again
    /// only for one that joins it, until a read that reads all it was sent for clears the set.
    #[test]
    fn an_unread_directory_is_named_once_until_a_full_read() {
        use std::path::Path;
        let (mut e, pid, _sid, root, _) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let structure =
            || Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) };
        let mut at = Instant::now();
        let _ = e.step(structure(), at);
        // Answer the walk in flight, `denied` the directories it could not read.
        let answer = |e: &mut Engine, at: Instant, denied: &[&str]| {
            let correlation = e.pending_probe_for(pid).expect("a walk in flight");
            let authority =
                ProofAuthority::certify(denied.iter().map(|d| Arc::from(Path::new(d))).collect());
            let outcome =
                ProbeOutcome::SubtreeProven { snapshot: dir_tree_snap(vec![]), authority };
            e.step(Input::ProbeResponse(ProbeResponse { owner: pid, correlation, outcome }), at)
        };

        let walks: [(&[&str], &[&str]); 3] = [
            (&["/anchor/a"], &["/anchor/a"]),
            (&["/anchor/a"], &[]),
            (&["/anchor/a", "/anchor/b"], &["/anchor/b"]),
        ];
        for (denied, named) in walks {
            at += SETTLE * 2;
            crate::testkit::drain_due(&mut e, at);
            let out = answer(&mut e, at, denied);
            let named: Vec<&Path> = named.iter().map(Path::new).collect();
            assert_eq!(named_unreadable(&out), named, "{denied:?} names {named:?}");
        }

        // A read of all it was sent for clears the set; an event inside it keeps the burst from
        // concluding on it.
        at += SETTLE * 2;
        crate::testkit::drain_due(&mut e, at);
        let _ = e.step(structure(), at);
        let out = answer(&mut e, at, &[]);
        assert!(out.effects().is_empty(), "the event inside the walk keeps its window open");
        at += SETTLE * 2;
        crate::testkit::drain_due(&mut e, at);
        let out = answer(&mut e, at, &["/anchor/a"]);
        assert_eq!(
            named_unreadable(&out),
            [Path::new("/anchor/a")],
            "named again after a full read"
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An answer is judged by the window its walk met between its send and its answer: an event
    /// inside the walk keeps the window open, however late the answer comes.
    #[test]
    fn an_event_inside_a_walk_keeps_its_window_open_however_late_it_answers() {
        let (mut e, pid, _sid, root, _) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let structure =
            || Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) };
        let t0 = Instant::now();
        let _ = e.step(structure(), t0);
        let sent = t0 + SETTLE;
        crate::testkit::drain_due(&mut e, sent);
        let correlation = e.pending_probe_for(pid).expect("the window's close sends a walk");
        let _ = e.step(structure(), sent + Duration::from_millis(1));

        let outcome = ProbeOutcome::SubtreeProven {
            snapshot: dir_tree_snap(vec![]),
            authority: ProofAuthority::Authoritative,
        };
        let out = e.step(
            Input::ProbeResponse(ProbeResponse { owner: pid, correlation, outcome }),
            sent + SETTLE * 3,
        );
        assert!(out.effects().is_empty(), "the window the walk met is open: no fire");
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state(),
                ProfileState::Active(ActiveBurst::PreFire(pre), _)
                    if matches!(pre.phase, PreFirePhase::Batching { .. })
            ),
            "the burst rests until its window closes",
        );
    }

    /// Field-discipline pin for `finalize_anchor_lost`: an anchor terminal event during Verifying
    /// cancels the in-flight probe and clears the channel.
    #[test]
    fn finalize_anchor_lost_during_verifying_clears_pending_probe() {
        let (mut e, pid, _sid, root, _) = engine_with_attached_sub();
        // The Seed's read at its birth is the in-flight probe an anchor-terminal event cancels.
        assert_seed_verifying(&e);
        assert!(e.pending_probe_for(pid).is_some(), "a Seed's read in flight from its birth");

        let out = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );

        assert!(
            e.pending_probe_for(pid).is_none(),
            "anchor terminal during Verifying disarms the slot",
        );
        let cancels = out
            .probe_ops()
            .iter()
            .filter(|op| matches!(op, ProbeOp::Cancel { owner: profile} if *profile == pid))
            .count();
        assert_eq!(cancels, 1, "exactly one Cancel emitted; got {:?}", out.probe_ops());
    }

    /// Single-diagnostic guarantee for stale `ProbeResponse`. The top-level `pending_probe ==
    /// Some(received)` check is the sole stale gate — exactly one diagnostic per stale response,
    /// with no second state-shape or inner-correlation layer to double-fire on degenerate inputs.
    #[test]
    fn stale_probe_response_emits_exactly_one_diagnostic() {
        let (mut e, pid, _sid, _root, _) = engine_with_attached_sub();
        // The Seed's read at its birth is a legitimate Seed probe, live when the stale response
        // lands.
        assert_seed_verifying(&e);
        let bogus = specter_core::ProbeCorrelation::from(99_999);
        let snap = dir_tree_snap(vec![]);

        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: bogus,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            Instant::now(),
        );

        let stale_count = out
            .diagnostics
            .iter()
            .filter(|d| matches!(d, Diagnostic::StaleProbeResponse { owner, .. } if *owner == pid))
            .count();
        assert_eq!(
            stale_count, 1,
            "exactly one StaleProbeResponse diagnostic; got {:?}",
            out.diagnostics,
        );
        // Live channel untouched: the legitimate Seed probe is still in flight.
        assert!(e.pending_probe_for(pid).is_some(), "live channel untouched by stale response");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A change at the anchor is read against the Profile's mask like any other. A content-only watch
    /// of a directory registers no listing of its own: where another claim on the slot registered
    /// `structure`, the anchor's listing reaches the Profile and drops with `EventClassDropped`,
    /// driving nothing. Its departure alone passes unread, for it is the anchor's loss.
    #[test]
    fn fs_event_at_the_anchor_is_read_against_its_mask() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::CONTENT,
        );
        let out = e.step(Input::AttachSub(req), Instant::now());
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        complete_seed_burst(&mut e, pid);

        let out = e.step(
            Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            Instant::now(),
        );
        assert!(
            out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::EventClassDropped { profile, .. } if *profile == pid)
            ),
            "a listing at the anchor drops for a mask without structure: {:?}",
            out.diagnostics,
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "and drives nothing"
        );

        let out = e.step(
            Input::FsEvent { resource: r, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );
        assert!(
            !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::EventClassDropped { .. })),
            "the anchor's departure passes the filter",
        );
        assert!(
            e.profiles.get(pid).unwrap().current().is_none(),
            "the departure is the anchor's loss, whatever the mask",
        );
    }

    /// Descendant events whose class is not in the covering Profile's `events_union` drop with
    /// `EventClassDropped` BEFORE driving the burst. The fixture's mask holds `structure` and
    /// `content`, so a `metadata` change on a covered descendant drops cleanly without state
    /// mutation.
    #[test]
    fn fs_event_metadatachanged_at_descendant_drops_with_event_class_dropped() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);

        // Materialize a covered descendant. Claim its watch so the event passes the
        // `EventOnUnwatchedResource` head guard; the Profile's unbounded scan covers it.
        let child =
            e.tree.ensure_child(root, "child.txt", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(child, ResourceKind::File);
        let _ = e.tree.claim(
            child,
            specter_core::ContribKey::ProfileDescendant(pid),
            ClassSet::CONTENT,
        );

        let out = e.step(
            Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::METADATA) },
            Instant::now(),
        );
        let has_class_drop = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                Diagnostic::EventClassDropped {
                    resource,
                    event: FsEvent::Changed(ClassSet::METADATA),
                    profile,
                } if *resource == child && *profile == pid,
            )
        });
        assert!(
            has_class_drop,
            "descendant metadata change drops with EventClassDropped on EMPTY mask",
        );
        // No `MetadataChangedIgnored` lingers — the variant was deleted. No state mutation: the
        // filter `continue`s before drive_burst.
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));
    }

    /// Identity events on a *descendant File* fold into the CONTENT class. A Profile excluding
    /// CONTENT (here: STRUCTURE-only on a Dir anchor) drops the descendant File `Removed` with
    /// `EventClassDropped`. The dropped event is not routed through `depart_anchor` — that routing
    /// is anchor-only.
    #[test]
    fn fs_event_terminal_on_descendant_file_folds_to_content_and_drops() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::STRUCTURE,
        );
        let out = e.step(Input::AttachSub(req), now);
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        complete_seed_burst(&mut e, pid);

        let child = e.tree.ensure_child(r, "f.txt", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(child, ResourceKind::File);
        let _ = e.tree.claim(
            child,
            specter_core::ContribKey::ProfileDescendant(pid),
            ClassSet::STRUCTURE,
        );

        let out = e.step(
            Input::FsEvent { resource: child, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );
        let has_class_drop = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                Diagnostic::EventClassDropped { event: FsEvent::Gone(Departure::Removed), .. }
            )
        });
        assert!(
            has_class_drop,
            "Removed on a descendant File folds to CONTENT and drops on STRUCTURE-only mask",
        );
        // Profile remains Idle: a dropped event tells no burst anything.
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));
        // Sanity: anchor's contribution is intact (we did NOT terminate).
        assert_eq!(e.profiles.get(pid).unwrap().anchor_claim(), AnchorClaim::Held);
        let _ = sid;
    }

    #[test]
    fn fs_event_for_unwatched_resource_emits_diagnostic() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("ghost", ResourceRole::User);
        let out = e.step(
            Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) },
            Instant::now(),
        );
        let has_diag = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::EventOnUnwatchedResource { .. }));
        assert!(has_diag);
    }

    #[test]
    fn fs_event_at_watched_resource_with_no_consumer_emits_event_no_consumer_not_unwatched() {
        // A WatchRootParent fires a `structure` change (e.g., a sibling directory was created /
        // renamed) and no Profile in the engine cares. The event must NOT be diagnosed as "unwatched
        // resource" — the Resource IS Watched. The new `EventNoConsumer` variant signals this benign
        // case so the bin can log it at TRACE rather than WARN.
        let mut e = Engine::new();
        // Materialize an unrelated Watched resource (e.g., a parent that someone else holds open).
        // watch_demand > 0 ensures the event isn't routed through the `EventOnUnwatchedResource`
        // path.
        let r = e.tree.ensure_root("lonely", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let _ = e.tree.claim(
            r,
            specter_core::ContribKey::ProfileAnchor(specter_core::ProfileId::default()),
            ClassSet::STRUCTURE,
        );

        let out = e.step(
            Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            Instant::now(),
        );

        let no_consumer =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::EventNoConsumer { .. }));
        let unwatched = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::EventOnUnwatchedResource { .. }));
        assert!(no_consumer, "should emit EventNoConsumer");
        assert!(!unwatched, "should NOT emit EventOnUnwatchedResource — the resource IS Watched");
    }

    #[test]
    fn fs_event_removed_at_anchor_active_terminates() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        // Drive a Standard burst.
        let now = Instant::now();
        e.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Active(_, _)));
        // Now Removed at anchor → terminate.
        let out = e
            .step(Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) }, now);
        let p = e.profiles.get(pid).unwrap();
        // Root anchor — no recovery parent, so the loss wrapper's fallback parks.
        assert!(matches!(p.state(), ProfileState::Parked));
        assert_eq!(
            p.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(dir_tree_snap(vec![]))),
            "baseline kept across the loss",
        );
        assert!(p.current().is_none());
        // watch_demand on anchor → 0; one Unwatch op emitted.
        assert_eq!(e.tree.get(root).unwrap().watch_demand(), 0);
        let unwatches =
            out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Unwatch { .. })).count();
        assert!(unwatches >= 1);
    }

    #[test]
    fn fs_event_removed_at_anchor_idle_releases_watch_and_keeps_baseline() {
        // A departure (Removed/Renamed/Revoked) on an idle-but-anchored profile transitions
        // idempotently. We additionally release the watch contribution, clearing the claim so that
        // a later reap releases nothing twice, and drop the view — it refers to a now-vanished slot
        // — while the baseline stays, for the anchor's return to be measured against. This root
        // anchor has no recovery parent, so the loss wrapper's fallback parks the Profile; the
        // `Parked` state is what the event-scan recovery arm selects on later activity at the slot.
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        assert_eq!(e.tree.get(root).unwrap().watch_demand(), 1);
        assert_eq!(e.profiles.get(pid).unwrap().anchor_claim(), AnchorClaim::Held);
        assert!(e.profiles.get(pid).unwrap().current().is_some());

        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );

        // Root anchor — no recovery parent, so the loss wrapper's fallback parks.
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Parked));
        // watch_demand and the claim released; the view dropped, the baseline kept.
        assert_eq!(e.tree.get(root).unwrap().watch_demand(), 0);
        let p = e.profiles.get(pid).unwrap();
        assert_eq!(p.anchor_claim(), AnchorClaim::None);
        assert_eq!(
            p.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(dir_tree_snap(vec![]))),
            "baseline kept across the loss",
        );
        assert!(p.current().is_none());
    }

    #[test]
    fn count_gate_zero_iff_no_carrier_and_anchor_loss_while_idle_balances_nonsteady() {
        // Oracle (b): the O(1) carrier gate is sound. `nonsteady() == 0` ⇒ `classify_event_carriers`
        // empty ∀ r — a healthy *anchored* Idle Profile is excluded by the pure state predicate
        // (`Pending ∨ Parked`), so a quiet watcher never pins the gate. And the count stays balanced
        // across the anchor-loss-while-Idle park (the loss wrapper's `Idle → Parked` edge through
        // the `ProfileMap` chokepoint). The debug count-vs-full-scan tripwire inside
        // `classify_event_carriers` runs on every covering scan here (and across the whole suite),
        // so a desync panics in debug regardless of the explicit asserts below — this test pins the
        // *implication* and the loss balance the tripwire alone does not state.
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);

        let empty = |e: &Engine, r: ResourceId| e.classify_event_carriers(r).is_empty();

        // Healthy anchored Idle ⇒ carrier-free steady state.
        {
            let p = e.profiles().get(pid).unwrap();
            assert!(p.current().is_some() && matches!(p.state(), ProfileState::Idle));
        }
        assert_eq!(
            e.profiles().nonsteady(),
            0,
            "a healthy anchored Idle Profile is excluded from the carrier count",
        );
        assert!(empty(&e, root), "gate zero ⇒ no carrier at the anchor");
        if let Some(par) = e.tree.parent(root) {
            assert!(empty(&e, par), "gate zero ⇒ no carrier at the parent");
        }

        // Anchor lost while Idle: `Removed @ anchor` ⇒ the observed-loss wrapper. This root anchor
        // has no recovery parent, so the fallback parks — a chokepointed `Idle → Parked` edge that
        // must move the count 0 → 1.
        e.step(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );

        {
            let p = e.profiles().get(pid).unwrap();
            assert!(matches!(p.state(), ProfileState::Parked) && p.current().is_none());
        }
        assert_eq!(
            e.profiles().nonsteady(),
            1,
            "the park's state edge recorded the carrier count (a zero here would \
             false-skip the recovery scan)",
        );
        // The gated scan finds the park through its anchor-slot channel: the slot is the Profile's
        // own anchor, so an event there is a recovery signal even with no watch_root_parent cached.
        assert!(
            !empty(&e, root),
            "the parked Profile is a recovery carrier at its own anchor slot"
        );
    }

    // ---- TimerExpired dispatch ----

    #[test]
    fn timer_expired_settle_in_batching_transitions_to_probing() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();
        e.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
        // Pop the settle timer.
        let entry = e.pop_expired(now + SETTLE).expect("settle timer ready");
        let out = e.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            now + SETTLE,
        );
        let p = e.profiles.get(pid).unwrap();
        assert!(matches!(
            p.state(),
            ProfileState::Active(_, _) // Verifying
        ));
        let probes =
            out.probe_ops().iter().filter(|op| matches!(op, ProbeOp::Probe { .. })).count();
        assert_eq!(probes, 1);
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An external `FsEvent` on the burst's own anchor, arriving mid-Batching, is processed (not
    /// silently dropped): the burst is told it and its window opens anew, so the next settle expiry
    /// **reschedules** the settle timer (debounce) instead of verifying. The two anchor events plus
    /// the reschedule collapse into a single fire — no double-fire. Deterministic via explicit clock
    /// control; no soak.
    #[test]
    fn pre_fire_anchor_event_rearms_settle_and_fires_once() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let t0 = Instant::now();

        // First anchor event opens the Standard burst (Idle → Batching), its window at the event.
        let out_a = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) },
            t0,
        );
        let root_path = e.tree.path_of(root).expect("anchor path resolves");
        let at_root =
            |at| Some(Opened { at, by: Unsettled::Event, path: Some(Arc::clone(&root_path)) });
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state(),
                ProfileState::Active(ActiveBurst::PreFire(pre), _)
                    if matches!(pre.phase, PreFirePhase::Batching { .. })
                        && pre.opened == at_root(t0)
            ),
            "first anchor event opens Batching, its window opened at the event",
        );
        assert!(out_a.effects().is_empty(), "no fire at burst open");

        // Second anchor event, still inside the settle window. Assert it is recorded — it enters
        // the burst accumulator and opens the window anew.
        let t1 = t0 + SETTLE / 2;
        let out_b = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) },
            t1,
        );
        {
            let pre = match e.profiles.get(pid).unwrap().state() {
                ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
                other => panic!("expected Active(PreFire) mid-burst, got {other:?}"),
            };
            assert!(
                matches!(pre.phase, PreFirePhase::Batching { .. }),
                "second anchor event keeps Batching (timer reused, not re-minted)",
            );
            assert!(
                pre.named.chains().contains(&root_path),
                "the burst is told the anchor event's path, a chain its closing read reads — not \
                 silently dropped",
            );
            assert_eq!(pre.opened, at_root(t1), "the anchor event opened the window anew");
        }
        assert!(out_b.effects().is_empty(), "no fire on the second event");

        // The original timer expires at t0 + SETTLE, but the window opened at t1 (< SETTLE ago): it
        // rests again, at the window's close.
        let ta = t0 + SETTLE;
        let entry = e.pop_expired(ta).expect("first settle timer ready");
        let out_c = e.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            ta,
        );
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state(),
                ProfileState::Active(ActiveBurst::PreFire(pre), _)
                    if matches!(pre.phase, PreFirePhase::Batching { .. })
            ),
            "debounce: still Batching after the first settle expiry",
        );
        assert!(e.pending_probe_for(pid).is_none(), "debounce did not verify — no probe in flight");
        assert!(
            out_c.probe_ops().is_empty() && out_c.effects().is_empty(),
            "debounce emitted neither probe nor effect",
        );

        // Quiet for ≥ SETTLE past the last event: the rescheduled timer expires and transitions to
        // Verifying with exactly one probe.
        let tb = t0 + SETTLE * 2;
        let entry = e.pop_expired(tb).expect("rescheduled settle timer ready — proves the re-arm");
        let out_d = e.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            tb,
        );
        assert!(e.pop_expired(tb).is_none(), "exactly one settle timer pending after the re-arm");
        let probes =
            out_d.probe_ops().iter().filter(|op| matches!(op, ProbeOp::Probe { .. })).count();
        assert_eq!(probes, 1, "rescheduled settle transitions to one verify");
        assert!(out_d.effects().is_empty(), "no fire before the verify responds");

        // The verify shows `a.rs` for the first time, which reopens the window; the read a `settle`
        // on finds nothing new and folds to `Stable(StableReason::Natural)`, whose view differs from
        // the baseline the Seed pinned: it fires the Effect.
        let snap = dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]);
        let crate::testkit::Verify { out: out_e, .. } = crate::testkit::conclude_with(
            &mut e,
            pid,
            || proven(Arc::clone(&snap)),
            tb + Duration::from_millis(1),
        );
        assert_eq!(
            out_e.effects().len(),
            1,
            "two anchor events + a debounce reschedule fire exactly once",
        );
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state(),
                ProfileState::Active(ActiveBurst::PostFire(post), _)
                    if matches!(&post.phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1)
            ),
            "single fire cycle — one outstanding Effect, no second burst",
        );
    }

    #[test]
    fn timer_expired_stale_id_emits_diagnostic() {
        let mut e = Engine::new();
        let bogus = specter_core::TimerId::from(99_999);
        let out = e.step(
            Input::TimerExpired {
                profile: specter_core::ProfileId::default(),
                kind: specter_core::TimerKind::Settle,
                id: bogus,
            },
            Instant::now(),
        );
        let stale = out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleTimer { .. }));
        assert!(stale);
    }

    // ---- EffectComplete dispatch ----
    //
    // The engine does not return to Idle after firing Effects: the burst stays `Active(Awaiting)`
    // until each completion reports back, and the post-Effect rebase happens in
    // `PostFirePhase::Rebasing` as a phase of the same burst. `EffectComplete` arrivals route by
    // phase: Awaiting decrements / transitions; non-Awaiting emits `EffectCompleteUnawaited`.

    #[test]
    fn effect_complete_ok_in_idle_is_said_unawaited() {
        // The burst stays Active(Awaiting) until its completions arrive: a completion landing in
        // Idle is one no run awaits (a refused anchor watch parked the Profile mid-run) — emit
        // `EffectCompleteUnawaited`, with its Effect and how its command ended, and drop without
        // state change.
        let (mut e, pid, sid, _root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let correlation = CorrelationId::from(7);
        let out = e.step(
            Input::EffectComplete(EffectCompletion {
                key: EffectKey::Subtree { sub: sid, profile: pid },
                correlation,
                outcome: EffectOutcome::Ok,
            }),
            Instant::now(),
        );
        let has_diag = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                Diagnostic::EffectCompleteUnawaited {
                    sub: SubRef { id: s, minted_by: None, .. },
                    profile: p,
                    correlation: c,
                    outcome: EffectOutcome::Ok,
                } if *s == sid && *p == pid && *c == correlation,
            )
        });
        assert!(has_diag, "EffectComplete::Ok in Idle is one no run awaits, and is said");
        // No probe emitted — the Profile stays Idle.
        assert!(out.probe_ops().is_empty());
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));
    }

    #[test]
    fn effect_complete_failed_in_idle_is_said_unawaited_and_keeps_baseline() {
        // In Idle a Failed completion is one no run awaits (the engine isn't tracking it): it is
        // said, EffectCompleteUnawaited with how its command failed, and leaves the baseline as it
        // is.
        let (mut e, pid, sid, _root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let pre_baseline = matches!(e.profiles.get(pid).unwrap().baseline(), Baseline::Snapshot(_));
        let out = e.step(
            Input::EffectComplete(EffectCompletion {
                key: EffectKey::Subtree { sub: sid, profile: pid },
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Failed(Termination::Exit(1)),
            }),
            Instant::now(),
        );
        let has_diag = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                Diagnostic::EffectCompleteUnawaited {
                    sub: SubRef { id: s, minted_by: None, .. },
                    profile: p,
                    outcome: EffectOutcome::Failed(Termination::Exit(1)),
                    ..
                } if *s == sid && *p == pid,
            )
        });
        assert!(has_diag, "Failed in Idle is said unawaited, with how its command failed");
        assert!(out.effects().is_empty());
        assert!(out.probe_ops().is_empty());
        assert_eq!(
            matches!(e.profiles.get(pid).unwrap().baseline(), Baseline::Snapshot(_)),
            pre_baseline,
            "baseline unchanged on Failed",
        );
    }

    // ---- Effect needs_diff carries Diff ----

    #[test]
    fn effect_emission_carries_diff_when_needs_diff() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "fmt".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            diff_program(), // references ${specter.created}
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let out = e.step(Input::AttachSub(req), now);
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert!(e.subs.get(sid).unwrap().spawn_spec().unwrap().needs_diff());

        // Seed burst → baseline = empty snapshot.
        complete_seed_burst(&mut e, pid);

        // Standard burst, first round: FsEvent → settle → probe → snapshot with a new entry. The
        // first response is *not stable* (current was empty), so the Engine reschedules another
        // settle cycle.
        e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
        let snap_with_entry = dir_tree_snap(vec![("new.rs", EntryKind::File, 5)]);

        // Iteratively drain settle timers and inject probe responses until the burst stabilizes (one
        // Effect emitted).
        let mut t = now;
        let mut effect_out = None;
        for _ in 0..6 {
            t += SETTLE * 4; // big enough to cover backoff
            while let Some(entry) = e.pop_expired(t) {
                e.step(
                    Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                    t,
                );
            }
            let correlation = e.pending_probe_for(pid).expect("Verifying probe in flight");
            let out = e.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: pid,
                    correlation,
                    outcome: ProbeOutcome::SubtreeProven {
                        snapshot: snap_with_entry.clone(),
                        authority: ProofAuthority::Authoritative,
                    },
                }),
                t,
            );
            if !out.effects().is_empty() {
                effect_out = Some(out);
                break;
            }
        }
        let out = effect_out.expect("burst stabilized and emitted an Effect");
        assert_eq!(out.effects().len(), 1);
        let effect = &out.effects()[0];
        assert!(effect.diff().is_some(), "needs_diff Effect carries the Diff");
        let diff = effect.diff().unwrap();
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].segment.as_str(), "new.rs");
    }

    // ---- Descent integration ----

    #[test]
    fn seed_burst_descendants_watched_via_first_probe() {
        // Uses a `STRUCTURE`-only Profile so the graft can be exercised on the first read without
        // per-file FDs landing on the File child — CONTENT in the mask would set `has_per_file_fds =
        // true`, doubling the Watch count.
        let mut e = Engine::new();
        let anchor = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(anchor, ResourceKind::Dir);
        let now = Instant::now();
        let (_sid, pid) = crate::testkit::attach_structure_only(&mut e, anchor, now);
        // A Seed reads at its birth: its probe is in flight directly after `attach_sub`.
        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("a Seed's read in flight from its birth");
        // First-probe response with one File and one Dir descendant. Only the Dir gets a Watch op;
        // the File materializes without an FD contribution. The graft (and thus the descendant Watch
        // ops) runs on the first response even though its verdict is Retry.
        let snap = specter_core::testkit::dir_snap_nested(&[
            ("a.rs", specter_core::testkit::leaf(EntryKind::File, 1)),
            ("subdir", specter_core::testkit::covered_at(2, &[])),
        ]);
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: snap,
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now + SETTLE,
        );
        // 1 Watch op (subdir Dir). File doesn't contribute Watch.
        let watches = out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
        assert_eq!(watches, 1);
    }

    // ---- Probe kind selection ----

    #[test]
    fn probe_op_for_file_anchor_is_file_kind() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("log.txt", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::File);
        let req = SubAttachRequest::for_anchor(
            "file-sub".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let now = Instant::now();
        let attach_out = e.step(Input::AttachSub(req), now);
        // A Seed reads at its birth: the probe emits during `attach_sub`, not on a timer's expiry.
        let probe_request = attach_out.probe_ops().iter().find_map(|op| match op {
            ProbeOp::Probe { request } => Some(request.clone()),
            _ => None,
        });
        assert!(
            matches!(probe_request, Some(ProbeRequest::AnchorFile { .. })),
            "File-anchored Profile's Seed must emit ProbeRequest::AnchorFile at attach",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---- refused ----

    #[test]
    fn watch_op_rejected_already_unwatched_emits_diagnostic_only() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("x", ResourceRole::User);
        let result = e.step(
            MockSensor::refused(r, specter_core::WatchFailure::Pressure { errno: 24 }),
            Instant::now(),
        );
        assert!(result.watch_ops.is_empty());
        assert!(result.diagnostics.iter().any(|d| matches!(d, Diagnostic::WatchOpRejected { .. })));
    }

    // ---- P11.0: WatchOpRejected purges descents at the rejected resource ----

    #[test]
    fn watch_op_rejected_purges_pending_descent_at_rejected_prefix() {
        // Set up: pre-existing /foo, attach `/foo/bar` (descent at /foo).
        let mut e = Engine::new();
        let foo = e
            .tree
            .ensure_path(&[FS_ROOT_SEGMENT, "foo"], ResourceRole::User)
            .expect("non-empty fixture");
        e.tree.set_kind(foo, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "guard".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/foo/bar")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let _ = e.step(Input::AttachSub(req), Instant::now());
        let pid = {
            let mut iter = e.profiles.iter();
            iter.next().expect("profile exists").0
        };
        assert!(e.descent_state(pid).is_some());
        let initial_corr = e.pending_probe_for(pid).expect("first probe in flight");
        let initial_demand = e.tree.get(foo).unwrap().watch_demand();
        assert_eq!(initial_demand, 1);

        // Inject WatchOpRejected (e.g., EMFILE) for the descent prefix.
        let result = e.step(
            MockSensor::refused(foo, specter_core::WatchFailure::Pressure { errno: 24 }),
            Instant::now(),
        );

        // The clamp zeroed watch_demand; the descent has been purged.
        assert_eq!(e.tree.get(foo).unwrap().watch_demand(), 0);
        assert!(e.descent_state(pid).is_none(), "descent purged on rejection");

        // A Cancel for the in-flight probe was emitted.
        assert!(
            result
                .probe_ops()
                .iter()
                .any(|op| matches!(op, ProbeOp::Cancel { owner: profile} if *profile == pid)),
            "ProbeOp::Cancel emitted for the in-flight descent probe",
        );

        // ProfileClaimPurged{DescentPrefix} surfaces (in addition to WatchOpRejected).
        assert!(
            result.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileClaimPurged {
                    profile, claim, resource, failure
                } if *profile == pid
                    && *claim == ClaimKind::DescentPrefix
                    && *resource == foo
                    && *failure == specter_core::WatchFailure::Pressure { errno: 24 })),
            "ProfileClaimPurged{{DescentPrefix}} diagnostic emitted",
        );

        // Late `ProbeResponse` for the cancelled correlation arrives — must be silently discarded
        // (descent removed, correlation no longer matches anything).
        let late = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: initial_corr,
                outcome: ProbeOutcome::Vanished,
            }),
            Instant::now(),
        );
        // Stale-response diagnostic, no panic.
        assert!(
            late.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. }))
        );
    }

    #[test]
    fn watch_op_rejected_for_anchored_profile_emits_anchor_claim_purged() {
        // Materialized Profile, WatchOpRejected at its anchor — emits ProfileClaimPurged{Anchor} +
        // WatchOpRejected.
        let (mut e, pid, _sid, r, _now) = engine_with_attached_sub();
        let result = e.step(
            MockSensor::refused(r, specter_core::WatchFailure::Pressure { errno: 24 }),
            Instant::now(),
        );
        assert!(
            result.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileClaimPurged {
                profile, claim, resource, ..
            } if *profile == pid && *claim == ClaimKind::Anchor && *resource == r)),
            "ProfileClaimPurged{{Anchor}} emitted for anchored Profile",
        );
        assert!(result.diagnostics.iter().any(|d| matches!(d, Diagnostic::WatchOpRejected { .. })));
        // Anchor claim cleared.
        assert_eq!(
            e.profiles.get(pid).unwrap().anchor_claim(),
            AnchorClaim::None,
            "anchor_claim cleared by purge",
        );
    }

    #[test]
    fn watch_op_rejected_purges_multiple_descents_at_same_prefix() {
        // Two Profiles share a descent prefix (e.g., two Subs anchored at siblings under the same
        // scaffold). WatchOpRejected purges both.
        let mut e = Engine::new();
        let foo = e
            .tree
            .ensure_path(&[FS_ROOT_SEGMENT, "foo"], ResourceRole::User)
            .expect("non-empty fixture");
        e.tree.set_kind(foo, ResourceKind::Dir);
        let req_a = SubAttachRequest::for_anchor(
            "a".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/foo/sib_a")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let req_b = SubAttachRequest::for_anchor(
            "b".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/foo/sib_b")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let attach_out = e.step(Input::AttachSub(req_a), Instant::now());
        let sid_a =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let attach_out = e.step(Input::AttachSub(req_b), Instant::now());
        let sid_b =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid_a = e.subs.get(sid_a).unwrap().profile();
        let pid_b = e.subs.get(sid_b).unwrap().profile();
        // Both descents at /foo (different anchors).
        assert!(e.descent_state(pid_a).is_some());
        assert!(e.descent_state(pid_b).is_some());
        assert_eq!(e.tree.get(foo).unwrap().watch_demand(), 2);

        let result = e.step(
            MockSensor::refused(foo, specter_core::WatchFailure::Pressure { errno: 24 }),
            Instant::now(),
        );

        assert!(e.descent_state(pid_a).is_none());
        assert!(e.descent_state(pid_b).is_none());
        let purged_count = result
            .diagnostics
            .iter()
            .filter(|d| {
                matches!(d, Diagnostic::ProfileClaimPurged { claim: ClaimKind::DescentPrefix, .. })
            })
            .count();
        assert_eq!(purged_count, 2, "one ProfileClaimPurged{{DescentPrefix}} per descent");
    }

    // ---- SensorOverflow reseeds in-scope Profiles ----

    #[test]
    fn sensor_overflow_global_idle_reseeds_to_active_seed() {
        // Idle Profile (post-`complete_seed_burst`): an overflow drives a direct `start_seed_burst`
        // call; the Profile transitions to `Active(Seed)`, its read sent at its birth.
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, Instant::now());

        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            s => panic!("expected Active(Seed) after overflow; got {s:?}"),
        };
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert!(
            burst.named.is_empty() && matches!(burst.owed, Owed::Whole),
            "the reseed is told nothing and owes the whole subtree",
        );
        assert!(e.pending_probe_for(pid).is_some(), "the reseed reads at its birth");
        assert!(
            out.diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::SensorOverflow { scope: OverflowScope::Global })),
            "Diagnostic::SensorOverflow{{Global}} emitted exactly once per overflow input",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An overflow reseeds a burst still proving its quiet in place: the same burst, its window and
    /// its deadline standing, owes the whole subtree and reads it at once.
    #[test]
    fn sensor_overflow_reseeds_a_settling_burst_in_place() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();
        e.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
        // Its closing read shows an entry no event announced: a surprise reopens the window.
        let at = now + SETTLE;
        crate::testkit::drain_due(&mut e, at);
        let correlation =
            e.pending_probe_for(pid).expect("the window's close sends its closing read");
        e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: proven(dir_tree_snap(vec![("x", EntryKind::File, 7)])),
            }),
            at,
        );
        let before = e
            .profiles
            .get(pid)
            .and_then(specter_core::Profile::pre_fire_burst)
            .expect("still settling");
        assert_eq!(
            before.opened.as_ref().and_then(|opened| opened.path.clone()),
            e.tree.path_of(root).map(|root| Arc::from(root.join("x"))),
            "at the entry it showed",
        );
        let (opened, deadline) = (before.opened.clone(), before.deadline);

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, at);

        let pre = e
            .profiles
            .get(pid)
            .and_then(specter_core::Profile::pre_fire_burst)
            .expect("the burst is kept");
        assert_eq!(
            (&pre.opened, pre.deadline),
            (&opened, deadline),
            "its window and deadline stand"
        );
        assert!(matches!(pre.owed, Owed::Whole));
        assert!(
            matches!(
                pre.phase,
                PreFirePhase::Verifying {
                    reach: Reach::Close,
                    obligation: ProofObligation::WholeSubtree,
                    ..
                }
            ),
            "it reads the whole subtree at once; got {:?}",
            pre.phase,
        );
        let ops: Vec<_> = out.probe_ops().iter().filter(|op| op.owner() == pid).collect();
        assert!(matches!(ops[..], [ProbeOp::Probe { .. }]), "one read and no Cancel; got {ops:?}");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Overflow over an armed verify slot disarms rather than drops it: overflow on a *genuinely
    /// armed* `Active(PreFire(Verifying))` — the verify slot is in flight and was NOT pre-consumed
    /// — must NOT panic. Dropping the armed slot through `finish_burst_to_idle` would trip
    /// `ProbeSlot`'s Drop tripwire, so the reseed must disarm it first. A Seed reads at its birth,
    /// so the genuinely-armed Verifying reproduction state is reached at attach (the probe is armed
    /// at burst construction, never pre-consumed). Reseed (no Reap): disarm-only via
    /// `take_owner_probe` (no wire `Cancel`), then `start_seed_burst` arms a fresh read — one fresh
    /// `Probe` emits this step. The guard is that overflow over the armed slot disarms rather than
    /// drops it; owner-scoped, exactly one `Probe`, zero `Cancel`.
    #[test]
    fn sensor_overflow_armed_verifying_reseeds_no_cancel() {
        let (mut e, pid, _sid, _root, _) = engine_with_attached_sub();
        // A Seed reads at its birth: the verify probe is in flight directly after attach. Asserting
        // it here is the whole point — a pre-consumed slot would not reproduce the armed-slot drop
        // hazard.
        assert_seed_verifying(&e);
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            s => panic!("fixture: expected Active(PreFire(Verifying)); got {s:?}"),
        };
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert!(
            e.pending_probe_for(pid).is_some(),
            "fixture: Verifying slot genuinely armed (NOT pre-consumed)",
        );

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, Instant::now());

        // (b) Owner-scoped probe ops: one Probe (the reseed's read at its birth), zero Cancel (reseed
        // disarms the engine slot only via take_owner_probe — no wire Cancel).
        let owner = pid;
        let probes = out
            .probe_ops()
            .iter()
            .filter(|op| op.owner() == owner && matches!(op, ProbeOp::Probe { .. }))
            .count();
        let cancels = out
            .probe_ops()
            .iter()
            .filter(|op| op.owner() == owner && matches!(op, ProbeOp::Cancel { .. }))
            .count();
        assert_eq!(probes, 1, "the reseed emits its read at its birth");
        assert_eq!(cancels, 0, "reseed disarms the engine slot only — no wire Cancel");

        // (c) Profile back in Active(PreFire(Verifying)), reading the whole subtree — a fresh
        // quiescence sequence. Reaching here without tripping ProbeSlot's Drop tripwire is the
        // armed-slot-drop guard.
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            s => panic!("expected Active(Seed) after overflow; got {s:?}"),
        };
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert!(
            burst.named.is_empty() && matches!(burst.owed, Owed::Whole),
            "the reseed is told nothing and owes the whole subtree",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Overflow while the command runs: the burst is past its conclusion, so the overflow keeps it,
    /// and the run absorbs the whole subtree — the residual owes nothing for it, and the rebase the
    /// run's last completion sends reads what the overflow lost.
    #[test]
    fn sensor_overflow_keeps_a_run_awaited_which_absorbs_the_whole_subtree() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let stable_out = drive_to_first_effect(&mut e, pid, root, now);

        let _ = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, now + SETTLE * 3);

        let post = e.profiles.get(pid).unwrap().post_fire_burst().expect("the run is kept");
        assert!(matches!(post.phase, PostFirePhase::Awaiting(_)));
        assert!(matches!(post.absorbed, Owed::Whole), "the run absorbs it: {:?}", post.absorbed);
        assert!(post.residual.is_empty(), "the residual owes nothing for it: {:?}", post.residual);
        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(
                &stable_out.effects()[0],
                EffectOutcome::Ok,
            )),
            now + SETTLE * 4,
        );
        assert!(crate::testkit::first_probe_correlation(&out).is_some(), "and its rebase reads it");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Armed-slot overflow, Rebasing: the burst is past its conclusion, so the overflow keeps it —
    /// its walk stays armed and no op goes out for it — and owes the burst it restarts the whole
    /// subtree, for the walk in flight may have read before the loss.
    #[test]
    fn sensor_overflow_keeps_a_rebase_in_flight_owing_its_restart_the_whole_subtree() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let stable_out = drive_to_first_effect(&mut e, pid, root, now);
        let effect = &stable_out.effects()[0];
        let _ = crate::testkit::complete_effect_to_rebasing(&mut e, effect, now + SETTLE * 3);
        let walk = e.pending_probe_for(pid).expect("fixture: the rebase's walk is out");

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, now + SETTLE * 4);

        assert!(
            out.probe_ops().iter().all(|op| op.owner() != pid),
            "no probe and no cancel for it"
        );
        assert_eq!(e.pending_probe_for(pid), Some(walk), "the walk in flight is kept");
        let post = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => post,
            s => panic!("expected the rebase kept; got {s:?}"),
        };
        assert!(matches!(post.phase, PostFirePhase::Rebasing { .. }));
        assert!(matches!(post.residual.owed, Owed::Whole), "the burst it restarts reads it whole");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A zombie's burst — its last Sub detached while its walk is in flight — is reseeded in place
    /// as any burst an overflow meets: its walk replaced by one read and no wire `Cancel`, and its
    /// reap left to the burst's end.
    #[test]
    fn sensor_overflow_reseeds_a_zombies_burst_in_place() {
        let (mut e, pid, sid, _root, _) = engine_with_attached_sub();
        let walk =
            e.pending_probe_for(pid).expect("fixture: a Seed's walk is in flight from its birth");
        let _ = e.step(Input::DetachSub(sid), Instant::now());
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state().burst_finish(),
                Some(BurstFinish::Reap { .. })
            ),
            "fixture: burst marked Reap by detaching the last Sub",
        );

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, Instant::now());

        let ops: Vec<_> = out.probe_ops().iter().filter(|op| op.owner() == pid).collect();
        assert!(matches!(ops[..], [ProbeOp::Probe { .. }]), "one read and no Cancel; got {ops:?}");
        assert!(e.pending_probe_for(pid).is_some_and(|read| read != walk), "the walk is replaced");
        assert!(
            matches!(
                e.profiles.get(pid).map(|p| p.state().burst_finish()),
                Some(Some(BurstFinish::Reap { .. }))
            ),
            "the zombie is kept, to be reaped at its burst's end",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn sensor_overflow_pending_descent_latches_and_repays() {
        // A Pending descent whose probe is still in flight when an overflow lands. The overflow
        // cannot be dropped: the in-flight walk may predate the overflow window, so its response
        // cannot witness the edges the kernel lost. `on_descent_event` latches a re-probe-owed debt
        // instead — no second probe at overflow time, the armed slot untouched — and the descent's
        // own response dispatch repays the debt with a fresh probe that reads the post-overflow tree.
        // Pins both halves: the latch (overflow step) and the repay (response step).
        let mut e = Engine::new();
        let req = SubAttachRequest::for_anchor(
            "guard".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/missing/anchor")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let _ = e.step(Input::AttachSub(req), Instant::now());
        let pid = {
            let mut iter = e.profiles.iter();
            iter.next().expect("profile exists").0
        };
        assert!(e.descent_state(pid).is_some(), "fixture: profile is in Pending(_)");
        let in_flight_corr = e.pending_probe_for(pid).expect("fixture: descent probe in flight");

        let pre_prefix = e.descent_state(pid).unwrap().current_prefix();
        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, Instant::now());

        let descent = e.descent_state(pid).expect("Pending preserved across overflow");
        assert_eq!(
            descent.current_prefix(),
            pre_prefix,
            "descent position preserved across overflow"
        );
        assert_eq!(
            descent.witness(),
            DescentWitness::Unobserved,
            "overflow never writes the appearance witness — dropped events prove churn \
             somewhere in scope, not that the awaited segment appeared; the in-flight \
             probe's own observations carry whatever witness is due",
        );
        assert!(
            !out.probe_ops().iter().any(|op| matches!(op, ProbeOp::Probe { .. })),
            "overflow latches the debt rather than emitting a second probe",
        );
        assert_eq!(
            e.pending_probe_for(pid),
            Some(in_flight_corr),
            "in-flight correlation preserved across overflow",
        );
        assert!(
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::SensorOverflow { .. })),
            "diagnostic still emitted regardless of per-Profile dispatch",
        );

        // The in-flight probe's (pre-overflow) response lands: the awaited segment is still absent,
        // so the descent parks. Without the latch the dropped overflow would wedge here — the
        // segment's creation edge is gone and nothing would re-probe. The latch repays it: a fresh
        // probe that postdates the overflow is emitted in this very dispatch step.
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: in_flight_corr,
                outcome: ProbeOutcome::SegmentObserved { kind: None },
            }),
            Instant::now(),
        );
        assert!(e.descent_state(pid).is_some(), "descent still live after the stale park");
        let repay_corr = e
            .pending_probe_for(pid)
            .expect("re-probe-owed debt repaid: a fresh descent probe is in flight");
        assert_ne!(
            repay_corr, in_flight_corr,
            "the repay probe carries a fresh correlation that postdates the overflow",
        );
        assert!(
            out.probe_ops()
                .iter()
                .any(|op| matches!(op, ProbeOp::Probe { request } if request.owner() == pid)),
            "the repay probe is emitted in the response-dispatch step",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn sensor_overflow_pending_profile_reprobes() {
        // Pending(_) Profile with a DISARMED descent slot (a prior probe found the next segment
        // absent / failed, so the descent is waiting on an IN_CREATE): overflow re-probes the current
        // prefix. Without the re-probe, an IN_CREATE lost to the unreliable window wedges the descent
        // forever — the stall this pins against.
        let mut e = Engine::new();
        let a = e
            .tree
            .ensure_path(&[FS_ROOT_SEGMENT, "a"], ResourceRole::User)
            .expect("non-empty fixture");
        e.tree.set_kind(a, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "guard".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/a/b")),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let _ = e.step(Input::AttachSub(req), Instant::now());
        let pid = {
            let mut iter = e.profiles.iter();
            iter.next().expect("profile exists").0
        };
        let corr = e.pending_probe_for(pid).expect("fixture: descent probe in flight at /a");

        // Failed response: descent retains state (current_prefix = /a) but the slot disarms — the
        // exact "awaiting an event the kernel may have dropped" shape the overflow re-probe exists
        // for.
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: corr,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
            }),
            Instant::now(),
        );
        assert!(e.pending_probe_for(pid).is_none(), "fixture: slot disarmed after Failed response");
        assert!(e.descent_state(pid).is_some(), "fixture: still descending");

        let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, Instant::now());

        let a_path = e.tree.path_of(a).expect("a path resolves");
        assert!(
            out.probe_ops().iter().any(|op| {
                matches!(
                    op,
                    ProbeOp::Probe { request }
                        if request.owner() == pid
                            && *request.target_path() == *a_path,
                )
            }),
            "fresh descent probe at the current prefix /a",
        );
        assert!(e.pending_probe_for(pid).is_some(), "descent slot re-armed post-overflow");
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn sensor_overflow_resource_scope_filters_profiles() {
        // OverflowScope::Resource(r) reseeds only Profiles whose anchor lies in the subtree rooted
        // at r — the FSEvents per-stream signal. Set up two siblings under one root; overflow at
        // the first sibling's resource reseeds only the first.
        let mut e = Engine::new();
        let parent = e.tree.ensure_root("parent", ResourceRole::User);
        e.tree.set_kind(parent, ResourceKind::Dir);
        let a = e.tree.ensure_child(parent, "a", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(a, ResourceKind::Dir);
        let b = e.tree.ensure_child(parent, "b", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(b, ResourceKind::Dir);
        let now = Instant::now();
        let req_a = SubAttachRequest::for_anchor(
            "sub-a".into(),
            SubAttachAnchor::Resource(a),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let req_b = SubAttachRequest {
            name: "sub-b".into(),
            target: SubAttachTarget::At(SubAttachAnchor::Resource(b)),
            ..req_a.clone()
        };
        let attach_out = e.step(Input::AttachSub(req_a), now);
        let sid_a =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let attach_out = e.step(Input::AttachSub(req_b), now);
        let sid_b =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid_a = e.subs.get(sid_a).unwrap().profile();
        let pid_b = e.subs.get(sid_b).unwrap().profile();
        complete_seed_burst(&mut e, pid_a);
        complete_seed_burst(&mut e, pid_b);
        assert!(matches!(e.profiles.get(pid_a).unwrap().state(), ProfileState::Idle));
        assert!(matches!(e.profiles.get(pid_b).unwrap().state(), ProfileState::Idle));

        // Overflow scoped to `a` — only Profile A reseeds.
        let _ = e.step(Input::SensorOverflow { scope: OverflowScope::Resource(a) }, Instant::now());

        assert!(
            matches!(
                e.profiles.get(pid_a).unwrap().state(),
                ProfileState::Active(ActiveBurst::PreFire(pre), _)
                    if matches!(pre.owed, Owed::Whole)
            ),
            "Profile A (anchor at a) reseeded",
        );
        assert!(
            matches!(e.profiles.get(pid_b).unwrap().state(), ProfileState::Idle),
            "Profile B (anchor at b, sibling of a) untouched",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An overflow asks again at once, by no claim, for each bound watch in its scope that no read
    /// would ask for — an anchor's, a parent's — and leaves a watch only views claim to the commit
    /// that still shows its entry, which asks after the reseed's read; a refused slot is asked by
    /// neither, and an overflow scoped to a slot asks at or under it.
    #[test]
    fn an_overflow_asks_again_for_each_bound_watch_in_its_scope() {
        let mut e = Engine::new();
        let w = crate::testkit::pre_place_dir(&mut e, &["w"]);
        let listing = specter_core::testkit::dir_snap_nested(&[
            ("viewed", specter_core::testkit::covered_at(2, &[])),
            ("departed", specter_core::testkit::covered_at(3, &[])),
            ("refused", specter_core::testkit::covered_at(4, &[])),
        ]);
        let (_, pid, at) = crate::testkit::attach_seeded(
            &mut e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &listing,
            Instant::now(),
        );
        let [viewed, departed, refused] = ["viewed", "departed", "refused"]
            .map(|name| e.tree.lookup(Some(w), name).expect("listed"));
        let parent = e.tree.parent(w).expect("w's parent, which its Profile claims");
        let gone = FsEvent::Gone(Departure::Removed);
        let _ = e.step(Input::FsEvent { resource: departed, event: gone }, at);
        let unwatchable = specter_core::WatchFailure::Unwatchable { errno: 13 };
        let _ = e.step(MockSensor::refused(refused, unwatchable), at);
        let asked = |out: &StepOutput| -> Vec<(ResourceId, Option<specter_core::ContribKey>)> {
            out.watch_ops
                .iter()
                .map(|op| match *op {
                    WatchOp::Watch { resource, asker, .. } => (resource, asker),
                    WatchOp::Unwatch { resource } => panic!("{resource:?} let go"),
                })
                .collect()
        };

        let overflow = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, at);
        let mut at_once = vec![(parent, None), (w, None)];
        at_once.sort();
        assert_eq!(asked(&overflow), at_once);

        let reseed = crate::testkit::verify(&mut e, pid, &listing, at);
        let view = Some(specter_core::ContribKey::ProfileDescendant(pid));
        let mut at_its_commit = vec![(viewed, view), (departed, view)];
        at_its_commit.sort();
        assert_eq!(asked(&reseed.out), at_its_commit);

        let scoped = e.step(Input::SensorOverflow { scope: OverflowScope::Resource(w) }, reseed.at);
        assert_eq!(asked(&scoped), [(w, None)]);
        let _ = e.cancel_all_in_flight_probes();
    }

    /// At an overflow the reseed's walk stands where the ask finds the anchor's watch kept; where
    /// it is placed on another object, the anchor is lost, and the walk is cancelled for a descent
    /// born a witness.
    #[test]
    fn an_anchor_found_another_object_at_an_overflow_is_lost_and_its_reseed_walk_cancelled() {
        let mut e = Engine::new();
        let w = crate::testkit::pre_place_dir(&mut e, &["w"]);
        let (_, pid, at) = crate::testkit::attach_seeded(
            &mut e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &specter_core::testkit::dir_snap_nested(&[]),
            Instant::now(),
        );
        let _ = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, at);
        let reseed = e.pending_probe_for(pid).expect("the reseed walks");
        let dir = |inode| {
            specter_core::EntryStat::Dir(DirMeta::synthetic(
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            ))
        };
        let answer = |outcome| MockSensor::watch_response(w, None, outcome);

        let _ = e.step(answer(specter_core::WatchOutcome::Kept(dir(0))), at);
        assert_eq!(e.pending_probe_for(pid), Some(reseed), "a kept watch leaves the walk standing");

        let _ = e.step(answer(specter_core::WatchOutcome::Placed(dir(9))), at);
        assert_eq!(
            e.descent_state(pid).map(specter_core::DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        assert!(e.pending_probe_for(pid).is_some_and(|walk| walk != reseed), "the descent walks");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// While its command runs, an anchor a bind finds another object at is the run's: the burst
    /// awaits its run, which absorbs the whole subtree, so its rebase reads the anchor's path — where
    /// at rest the same answer loses it.
    #[test]
    fn an_anchor_found_another_object_while_its_command_runs_is_the_runs() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let fired = drive_to_first_effect(&mut e, pid, root, now);
        assert_eq!(fired.effects().len(), 1, "fixture: the run is out");
        let other = specter_core::EntryStat::Dir(DirMeta::synthetic(
            UNIX_EPOCH,
            FsIdentity::synthetic(9, 0),
        ));

        let _ = e.step(
            MockSensor::watch_response(root, None, specter_core::WatchOutcome::Placed(other)),
            now + SETTLE * 3,
        );

        assert!(matches!(
            e.profiles.get(pid).unwrap().state(),
            ProfileState::Active(ActiveBurst::PostFire(post), _)
                if matches!(post.phase, PostFirePhase::Awaiting(_))
                    && matches!(post.absorbed, Owed::Whole)
        ));
    }

    // ---- P11.0: anchor_claim drives reap correctness ----

    #[test]
    fn seed_vanished_then_reap_releases_anchor_via_claim() {
        let (mut e, pid, sid, r, _) = engine_with_attached_sub();
        // Anchor watch_demand is 1, anchor_claim is Held.
        assert_eq!(e.tree.get(r).unwrap().watch_demand(), 1);
        assert_eq!(e.profiles.get(pid).unwrap().anchor_claim(), AnchorClaim::Held);

        // A Seed reads at its birth: its verify probe is in flight to drive the Vanished response
        // below.
        assert_seed_verifying(&e);

        // Detach the Sub mid-burst → reap_pending = true.
        let _ = e.step(Input::DetachSub(sid), Instant::now());
        assert!(matches!(
            e.profiles.get(pid).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. })
        ));

        // Drive Seed Vanished to fire the reap.
        let correlation = e.pending_probe_for(pid).expect("Verifying probe in flight");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            Instant::now(),
        );

        // Profile reaped; anchor's contribution released → Unwatch emitted.
        assert!(e.profiles.get(pid).is_none(), "Profile reaped");
        let saw_unwatch = out
            .watch_ops
            .iter()
            .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == r));
        assert!(
            saw_unwatch,
            "Unwatch for the anchor emitted on reap (anchor_claim drove the release)"
        );
    }

    // ---- detach_sub ----

    #[test]
    fn detach_sub_idle_profile_reaps_immediately() {
        let (mut e, pid, sid, r, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        // Profile is now Idle.
        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));
        let out = e.step(Input::DetachSub(sid), Instant::now());
        // Profile reaped; anchor unwatched.
        assert!(e.profiles.get(pid).is_none());
        assert!(
            out.watch_ops
                .iter()
                .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == r))
        );
        assert!(out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::ProfileReaped { via: specter_core::ReapTrigger::Immediate, .. }
        )));
    }

    #[test]
    fn detach_sub_active_profile_marks_reap_pending() {
        let (mut e, pid, sid, _r, _now) = engine_with_attached_sub();
        // Profile is Active(Seed Verifying) — Seed-burst still in flight.
        let _ = e.step(Input::DetachSub(sid), Instant::now());
        let p = e.profiles.get(pid).expect("profile alive until burst ends");
        assert!(matches!(p.state().burst_finish(), Some(BurstFinish::Reap { .. })));
        assert!(e.subs.at(pid).is_empty(), "no Subs remain after detaching the sole Sub");
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn reap_pending_burst_completion_skips_effects_and_reaps() {
        // Sub on Active(Standard, stable) Profile; detach mid-burst; finish burst — no Effect
        // emitted; Profile reaped.
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);

        // Drive Standard burst.
        let t1 = Instant::now();
        e.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

        // Detach the Sub mid-burst.
        let _ = e.step(Input::DetachSub(sid), Instant::now());
        assert!(matches!(
            e.profiles.get(pid).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. })
        ));

        // Drain the settle timer to advance to Verifying.
        let t2 = t1 + SETTLE * 2;
        while let Some(entry) = e.pop_expired(t2) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t2,
            );
        }
        let correlation = e.pending_probe_for(pid).expect("Verifying probe in flight");

        // The verify response folds to `Stable(StableReason::Natural)` on the first sample — single
        // dispatch. A reap-pending burst suppresses the Effect and finishes by reaping. No Effect
        // is emitted.
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_tree_snap(vec![]),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            t2,
        );
        assert!(out.effects().is_empty(), "reap_pending suppresses Effect");
        assert!(e.profiles.get(pid).is_none(), "Profile reaped at burst end");
    }

    /// A Profile under two Subs, `fast` (50 ms) then `slow` (200 ms), its cold Seed's walk in flight.
    fn engine_with_fast_and_slow_subs()
    -> (Engine, specter_core::ProfileId, specter_core::SubId, specter_core::SubId, ResourceId) {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let mut attach = |name: &str, settle: Duration| {
            let out = e.step(
                Input::AttachSub(SubAttachRequest::for_anchor(
                    name.into(),
                    SubAttachAnchor::Resource(r),
                    SubtreeScan::builder().build(),
                    MAX_SETTLE,
                    settle,
                    empty_program(),
                    EffectScope::SubtreeRoot,
                    DEFAULT_EVENTS,
                )),
                now,
            );
            specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded")
        };
        let fast = attach("fast", Duration::from_millis(50));
        let slow = attach("slow", Duration::from_millis(200));
        let pid = e.subs.get(fast).unwrap().profile();
        (e, pid, fast, slow, r)
    }

    #[test]
    fn detach_sub_leaves_the_next_window_to_the_subs_that_remain() {
        // Detach the faster of two Subs: the next window the Profile opens is the slower one's. It
        // opens at the event; the walk in flight's answer rests the burst for the listing's look,
        // and the look's for the window's close.
        let (mut e, pid, fast, _, r) = engine_with_fast_and_slow_subs();
        let _ = e.step(Input::DetachSub(fast), Instant::now());

        let t = Instant::now();
        let _ =
            e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(dir_tree_snap(vec![])), t);
        crate::testkit::drain_due(&mut e, t);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(dir_tree_snap(vec![])), t);
        assert_eq!(e.next_deadline(), Some(t + Duration::from_millis(200)));
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn zombie_burst_opens_its_windows_for_its_last_subs_settle() {
        // The last Sub to leave a running burst sets the floor it winds down at: here `fast`, the
        // slower Sub having left first. No Sub remains for the registry to fold one from.
        let (mut e, pid, fast, slow, r) = engine_with_fast_and_slow_subs();
        let _ = e.step(Input::DetachSub(slow), Instant::now());
        let _ = e.step(Input::DetachSub(fast), Instant::now());
        assert_eq!(
            e.profiles.get(pid).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { settle: Duration::from_millis(50) }),
        );

        let t = Instant::now();
        let _ =
            e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(dir_tree_snap(vec![])), t);
        crate::testkit::drain_due(&mut e, t);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(dir_tree_snap(vec![])), t);
        assert_eq!(e.next_deadline(), Some(t + Duration::from_millis(50)));
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---- on_config_diff ----

    #[test]
    fn config_diff_added_only_attaches_subs() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);

        let req = SubAttachRequest::for_anchor(
            "added".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let mut diff = specter_core::SubRegistryDiff::default();
        diff.added.push(req);

        let out = e.step(Input::ConfigDiff(diff), Instant::now());
        assert!(out.watch_ops.iter().any(|op| matches!(op, WatchOp::Watch { .. })));
        // A Seed reads at its birth: the attach starts the burst AND emits its probe.
        assert!(
            out.probe_ops().iter().any(|op| matches!(op, ProbeOp::Probe { .. })),
            "a Seed reads at its birth: the attach emits its probe",
        );
        let (_pid, p) = e.profiles.iter().next().expect("one Profile attached");
        assert!(
            matches!(
                p.state(),
                ProfileState::Active(ActiveBurst::PreFire(pre), _)
                    if matches!(pre.phase, PreFirePhase::Verifying { .. })
                        && matches!(pre.owed, Owed::Whole)
            ),
            "ConfigDiff.added attaches the Sub and starts its Seed burst, reading at its birth",
        );
        assert_eq!(e.subs().len(), 1);
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn config_diff_removed_then_added_atomic() {
        // Engine has Sub A at /anchor; ConfigDiff removes A and adds B (path-based, anchored at
        // /anchor — re-creates the slot if A's detach reaped it).
        let (mut e, pid_a, sid_a, _r, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid_a);

        // Path-based add — the engine re-materializes if needed.
        let req_b = SubAttachRequest::for_anchor(
            "B".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/anchor")),
            // different config_hash (non-recursive)
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let mut diff = specter_core::SubRegistryDiff::default();
        diff.removed.push(CompactString::from("test-sub"));
        diff.added.push(req_b);

        let out = e.step(Input::ConfigDiff(diff), Instant::now());
        // A reaped (sub registry no longer has it); B added.
        assert!(e.subs().get(sid_a).is_none());
        assert_eq!(e.subs().len(), 1);
        // Single sorted StepOutput; multiple watch_ops merged.
        assert!(!out.watch_ops.is_empty());
        let _ = e.cancel_all_in_flight_probes();
    }

    /// The name-keyed shim resolves `removed` / `modified_*` against the engine's own registry:
    ///
    /// - a `removed` name the engine never attached emits `Diagnostic::ConfigDiffUnknownSub` — not
    ///   a silent skip, and not a stale-id `DetachUnknownSub`;
    /// - a `modified_params` name the engine never attached degrades to an attach-only retry,
    ///   narrated by `ConfigDiffRebindFallbackAttach`. A watch whose earlier attach failed
    ///   (`AttachPathInvalid`) can recover on a later reload through this path rather than being
    ///   skipped forever.
    ///
    #[test]
    fn config_diff_unknown_removed_diagnoses_unknown_modified_retries_as_attach() {
        let mut e = Engine::new();

        let revenant = SubAttachRequest::for_anchor(
            "revenant".into(),
            SubAttachAnchor::Path(std::path::PathBuf::from("/revenant-anchor")),
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        );
        let mut subs = specter_core::SubRegistryDiff::default();
        subs.removed.push(CompactString::from("ghost")); // never attached
        subs.modified_params.push(revenant); // never attached ⇒ attach-only fallback

        let out = e.step(Input::ConfigDiff(subs), Instant::now());

        assert!(
            out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ConfigDiffUnknownSub { name } if name == "ghost"
            )),
            "unresolved `removed` name must emit ConfigDiffUnknownSub; got {:?}",
            out.diagnostics,
        );
        assert!(
            out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ConfigDiffRebindFallbackAttach { name } if name == "revenant"
            )),
            "modified_params name with no live Sub must narrate \
             ConfigDiffRebindFallbackAttach; got {:?}",
            out.diagnostics,
        );
        assert!(
            !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::DetachUnknownSub { .. })),
            "the shim must not route an unknown removed name through the \
             stale-id detach path",
        );
        assert!(
            e.subs().find_by_name("revenant").is_some(),
            "a `modified_params` name the engine never attached retries as \
             a fresh attach (registered, not skipped forever)",
        );
        assert!(
            e.subs().find_by_name("ghost").is_none(),
            "the unknown `removed` name attached nothing",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---- PerStableFile emission ----

    #[test]
    fn per_stable_file_fires_one_effect_per_created_entry() {
        // Profile with PerStableFile Sub; burst stabilizes with 2 created file entries.
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "fmt".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            diff_program(),
            EffectScope::PerStableFile,
            ClassSet::DEFAULT_PER_FILE,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();

        // Complete Seed with empty baseline.
        complete_seed_burst(&mut e, pid);

        // FsEvent → Standard burst.
        let t1 = now + Duration::from_millis(10);
        e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

        // Drain settle.
        let t2 = t1 + SETTLE * 2;
        while let Some(entry) = e.pop_expired(t2) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t2,
            );
        }
        assert!(e.pending_probe_for(pid).is_some(), "Verifying probe in flight");

        // Answer with 2 file entries: seen for the first time, they reopen the window, and the read
        // a `settle` on folds to `Stable(Natural)` and fires.
        let snap = dir_tree_snap(vec![("a.rs", EntryKind::File, 1), ("b.rs", EntryKind::File, 2)]);
        let crate::testkit::Verify { out, .. } =
            crate::testkit::conclude_with(&mut e, pid, || proven(Arc::clone(&snap)), t2);
        // Stable; baseline is empty, current has 2 files → diff.created has 2.
        let per_file_effects: Vec<&specter_core::Effect> = out
            .effects()
            .iter()
            .filter(|e| matches!(&e.key(), EffectKey::PerFile { sub, .. } if *sub == sid))
            .collect();
        assert_eq!(per_file_effects.len(), 2, "one Effect per created file");
        for eff in &per_file_effects {
            // Engine carries the unresolved ActionProgram; the resolver runs in the actuator. Assert
            // the template references the diff-derived `${specter.created}` placeholder (the test
            // fixture's `diff_program()`).
            let SpawnBody::Exec(exec) = &eff.program.ops()[0].body() else {
                panic!("expected SpawnBody::Exec");
            };
            assert!(
                exec.argv().iter().any(|a| a.parts().iter().any(|p| matches!(
                    p,
                    specter_core::ArgPart::Placeholder(specter_core::Placeholder::Created)
                ))),
                "diff_program's template references ${{specter.created}}"
            );
            // anchor_path + anchor_kind ⇒ actuator's compute_cwd("anchor", Dir) = "anchor".
            assert_eq!(eff.anchor_path.as_os_str(), "anchor");
            assert_eq!(eff.anchor_kind, specter_core::ResourceKind::Dir);
            // relative() ⇒ SPECTER_RELATIVE_PATH source. The resolver derives SPECTER_PATH =
            // anchor_path.join(relative()) at spawn time; this assertion implicitly pins target_path
            // to "anchor/a.rs" or "anchor/b.rs".
            assert!(
                eff.relative() == "a.rs" || eff.relative() == "b.rs",
                "relative() = {:?}",
                eff.relative(),
            );
            // SPECTER_EVENT_KIND="file" derives from the PerFile target.
            assert!(matches!(eff.target, specter_core::EffectTarget::PerFile { .. }));
        }
    }

    /// A rename inside the tree reaches the diff as `renamed` alone, neither created nor modified,
    /// so the file runs under its new name through `renamed.to`.
    #[test]
    fn per_stable_file_fires_on_a_file_renamed_into_place() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "fmt".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            diff_program(),
            EffectScope::PerStableFile,
            ClassSet::DEFAULT_PER_FILE,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        complete_seed_burst_with(
            &mut e,
            pid,
            dir_tree_snap(vec![("a.rs.tmp", EntryKind::File, 7)]),
        );

        let out = drive_standard_verdict(
            &mut e,
            pid,
            r,
            dir_tree_snap(vec![("a.rs", EntryKind::File, 7)]),
            now + Duration::from_millis(10),
        );
        let fired: Vec<&str> = out
            .effects()
            .iter()
            .filter(|eff| matches!(&eff.key(), EffectKey::PerFile { sub, .. } if *sub == sid))
            .map(specter_core::Effect::relative)
            .collect();
        assert_eq!(fired, ["a.rs"], "the renamed file runs once, under its new name");
    }

    #[test]
    fn per_stable_file_skips_dir_entries() {
        // Mixed Diff: a created File beside a created Dir and a Dir the baseline already lists.
        // PerStableFile must fire ONE Effect (the File).
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "fmt".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            diff_program(),
            EffectScope::PerStableFile,
            ClassSet::DEFAULT_PER_FILE,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();

        // Seed completes against a snapshot already containing one Dir (`subdir`). After Seed,
        // `subdir` is in the baseline and won't re-appear as `created` later.
        let subdir = || ("subdir", specter_core::testkit::covered_at(10, &[]));
        complete_seed_burst_with(&mut e, pid, specter_core::testkit::dir_snap_nested(&[subdir()]));

        // FsEvent → Standard burst.
        let t1 = now + Duration::from_millis(10);
        e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
        let t2 = t1 + SETTLE * 2;
        while let Some(entry) = e.pop_expired(t2) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t2,
            );
        }
        assert!(e.pending_probe_for(pid).is_some(), "Verifying probe in flight");

        // Mixed snapshot: subdir (in the baseline), newdir (new Dir), main.rs (new File). Diff =
        // created=[main.rs, newdir]; a Dir never diffs as modified. Only main.rs should fire.
        let mixed_snap = specter_core::testkit::dir_snap_nested(&[
            ("main.rs", specter_core::testkit::leaf(EntryKind::File, 1)),
            ("newdir", specter_core::testkit::covered_at(11, &[])),
            subdir(),
        ]);
        // `main.rs` and `newdir`, seen for the first time, reopen the window; the read a `settle`
        // on folds to `Stable(StableReason::Natural)` and fires the per-file Effects.
        let crate::testkit::Verify { out, .. } =
            crate::testkit::conclude_with(&mut e, pid, || proven(Arc::clone(&mixed_snap)), t2);

        let per_file_effects: Vec<&specter_core::Effect> = out
            .effects()
            .iter()
            .filter(|e| matches!(&e.key(), EffectKey::PerFile { sub, .. } if *sub == sid))
            .collect();
        assert_eq!(
            per_file_effects.len(),
            1,
            "exactly ONE Effect for the File entry; Dir entries skipped"
        );
        // SPECTER_RELATIVE_PATH source.
        assert_eq!(per_file_effects[0].relative(), "main.rs");
    }

    // ---------- A Standard burst that runs ----------

    /// Drive a complete attach + Seed-Ok + FsEvent + the Standard burst's reads and return the
    /// StepOutput that contains the Effect emission.
    ///
    /// The first read shows `a.rs` for the first time, which reopens the window; the read a `settle`
    /// on folds through `quiescence_verdict` to `Stable(StableReason::Natural)` and fires, its view
    /// differing from the empty baseline the Seed pinned.
    fn drive_to_first_effect(
        e: &mut Engine, pid: specter_core::ProfileId, root: ResourceId, now: Instant,
    ) -> StepOutput {
        // Complete Seed.
        complete_seed_burst(e, pid);
        // Inject FsEvent → Standard burst at root.
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        // The window's close reads `a.rs` for the first time, which reopens the window; the read a
        // `settle` on finds nothing new and fires.
        let snap = dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]);
        let read = |e: &mut Engine, at: Instant| {
            crate::testkit::drain_due(e, at);
            let correlation = e.pending_probe_for(pid).expect("Verifying probe in flight");
            e.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: pid,
                    correlation,
                    outcome: ProbeOutcome::SubtreeProven {
                        snapshot: Arc::clone(&snap),
                        authority: ProofAuthority::Authoritative,
                    },
                }),
                at,
            )
        };
        let first = read(e, now + SETTLE);
        assert!(first.effects().is_empty(), "a first-seen entry reopens the window");
        read(e, now + SETTLE * 2)
    }

    /// `Effect.target` for a `Subtree`-keyed Effect is the Profile anchor — captured from
    /// `Profile.resource` at emit time. The sort-key extractor pulls `target` directly without a
    /// `&Engine` lookup; this pins the emission-side capture so a future refactor that drops the
    /// `target` assignment surfaces here.
    #[test]
    fn subtree_effect_target_is_anchor_at_emission() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        let now = Instant::now();
        let out = drive_to_first_effect(&mut e, pid, root, now);

        assert_eq!(out.effects().len(), 1, "Subtree-Ok fires one Effect");
        assert!(
            matches!(
                &out.effects()[0].key(),
                EffectKey::Subtree { profile, .. } if *profile == pid
            ),
            "Effect is keyed Subtree at the burst's Profile",
        );
        assert_eq!(
            out.effects()[0].sort_key().1,
            root,
            "Subtree.target is the Profile anchor at emission time",
        );
        assert_eq!(
            e.profiles.get(pid).unwrap().resource(),
            root,
            "anchor is unchanged post-emit (sanity)",
        );
    }

    /// The run's last completion moves the baseline over the run's input with no read: `Awaiting`
    /// commits nothing, so the view is the tree the fire was decided on, and a walk's answer stepped
    /// while the command runs is stale.
    #[test]
    fn the_last_completion_moves_the_baseline_to_the_tree_the_fire_was_decided_on() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        let now = Instant::now();
        let out = drive_to_first_effect(&mut e, pid, root, now);
        let fired_on =
            e.profiles.get(pid).and_then(specter_core::Profile::current).expect("the fire's view");
        assert_ne!(
            e.profiles.get(pid).map(specter_core::Profile::baseline),
            Some(&Baseline::Snapshot(fired_on.clone()))
        );

        let stale = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: specter_core::ProbeCorrelation::from(99_999),
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_tree_snap(vec![("b.rs", EntryKind::File, 2)]),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now,
        );
        assert!(
            stale.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. }))
        );

        let _ = e.step(
            Input::EffectComplete(EffectCompletion::of(&out.effects()[0], EffectOutcome::Ok)),
            now,
        );
        assert_eq!(
            e.profiles.get(pid).map(specter_core::Profile::baseline),
            Some(&Baseline::Snapshot(fired_on))
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn fresh_seed_without_activity_does_not_fire() {
        // Fresh attach, **no FsEvents witnessed**: the first read is the baseline, so the Seed pins
        // (restart-safe: Specter persists no baseline, so a daemon restart over an unchanged tree
        // must not re-fire). `complete_seed_burst` returns the pinning response's StepOutput.
        let (mut e, pid, _sid, _root, _now) = engine_with_attached_sub();
        let out = complete_seed_burst(&mut e, pid);
        assert!(out.effects().is_empty(), "fresh Seed that witnessed no activity fires no Effect");
    }

    #[test]
    fn has_per_file_fds_is_invariant_for_profile_lifetime() {
        // The events mask folds into `config_hash`, so every Sub on a Profile shares the same events
        // by construction. `has_per_file_fds` is derived once at `Profile::new` from the events mask
        // and never flips during the Profile's lifetime.
        //
        // This test pins the new invariant: a Profile constructed with a mask containing CONTENT
        // (or METADATA) starts with the flag set, and a Sub attaching via the same `(resource,
        // config_hash)` does not change it.
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "formatter".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::PerStableFile,
            ClassSet::CONTENT,
        );
        let out = e.step(Input::AttachSub(req), Instant::now());
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert!(
            e.profiles.get(pid).unwrap().has_per_file_fds(),
            "CONTENT-mask Profile has has_per_file_fds = true at construction",
        );

        // A Sub with the same `(resource, max_settle, scan, events)` shares the existing Profile;
        // the flag stays true.
        let req2 = SubAttachRequest::for_anchor(
            "formatter-2".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::PerStableFile,
            ClassSet::CONTENT,
        );
        let _ = e.step(Input::AttachSub(req2), Instant::now());
        assert!(e.profiles.get(pid).unwrap().has_per_file_fds());

        // Detaching the second Sub leaves the Profile alive (a Sub still remains before detach);
        // the flag still doesn't flip because the Profile's events mask is invariant.
        let _ = e.step(Input::DetachSub(sid), Instant::now());
        assert!(e.profiles.get(pid).unwrap().has_per_file_fds());
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn structure_only_profile_has_per_file_fds_false() {
        // Inverse case: a STRUCTURE-only mask leaves `has_per_file_fds` false. The reconciler
        // (`claim_created`) then doesn't bump per-leaf watch_demand for covered files.
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let req = SubAttachRequest::for_anchor(
            "ls-only".into(),
            SubAttachAnchor::Resource(r),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::STRUCTURE,
        );
        let attach_out = e.step(Input::AttachSub(req), Instant::now());
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();
        assert!(!e.profiles.get(pid).unwrap().has_per_file_fds());
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---------- A walk whose root is below the anchor ----------

    /// A watch at `/w` whose view lists `d/e/f`, its burst opened by a write at `f`, and the walk
    /// its verify roots at `f`'s listing, `w/d/e`: the watch's Profile, and the instant the walk is
    /// in flight.
    fn walking_below_the_anchor(e: &mut Engine) -> (specter_core::ProfileId, Instant) {
        use specter_core::testkit::{covered_at, dir_snap_nested, file_leaf};
        let w = crate::testkit::pre_place_dir(e, &["w"]);
        let f = ChildEntry::Leaf(file_leaf(EntryKind::File, 4));
        let listing =
            dir_snap_nested(&[("d", covered_at(2, &[("e", covered_at(3, &[("f", f)]))]))]);
        let (_, pid, at) = crate::testkit::attach_seeded(
            e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &listing,
            Instant::now(),
        );
        let f = ["d", "e", "f"]
            .into_iter()
            .fold(w, |slot, name| e.tree.lookup(Some(slot), name).expect("the view lists d/e/f"));
        let _ =
            e.step(Input::FsEvent { resource: f, event: FsEvent::Changed(ClassSet::CONTENT) }, at);
        let walking = at + SETTLE * 2;
        let walked = crate::testkit::verify_walk(e, walking);
        assert_eq!(
            walked.as_deref(),
            Some(std::path::Path::new("/w/d/e")),
            "rooted at f's listing"
        );
        (pid, walking)
    }

    /// A walk whose root below the anchor is gone — an `rm -rf` racing it — reads again at the
    /// listing that held the root, and climbs no further than the removal reached: at depth two,
    /// then at depth one, the anchor standing throughout, its claim never released, nothing narrated.
    #[test]
    fn a_walk_whose_root_below_the_anchor_is_gone_reads_the_listing_that_held_it() {
        let mut e = Engine::new();
        let (pid, mut at) = walking_below_the_anchor(&mut e);
        for listing in ["/w/d", "/w"] {
            let out = crate::testkit::answer_walk(&mut e, pid, ProbeOutcome::Vanished, at);
            assert!(out.watch_ops.is_empty(), "no claim let go: {:?}", out.watch_ops);
            assert!(
                !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. })),
                "a root below the anchor narrates nothing: {:?}",
                out.diagnostics,
            );
            at += SETTLE * 2;
            let walked = crate::testkit::verify_walk(&mut e, at);
            assert_eq!(walked.as_deref(), Some(std::path::Path::new(listing)));
        }
        assert!(e.profiles.get(pid).is_some_and(|p| p.anchor_claim() == AnchorClaim::Held));
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A walk whose root below the anchor may not be read could not read that directory: it is named
    /// once, read again a window later, and at the deadline the burst's evidence is set aside: the
    /// watch neither parks nor lets a claim go.
    #[test]
    fn a_walk_whose_root_below_the_anchor_may_not_be_read_retries_and_never_parks() {
        let mut e = Engine::new();
        let (pid, at) = walking_below_the_anchor(&mut e);
        let denied = || ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
        let root = std::path::Path::new("/w/d/e");

        let out = crate::testkit::answer_walk(&mut e, pid, denied(), at);
        assert!(out.watch_ops.is_empty(), "no claim let go: {:?}", out.watch_ops);
        assert_eq!(named_unreadable(&out), [root], "named as a directory the walk could not read");
        assert!(
            !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeFailed { .. })),
            "it says nothing of the anchor: {:?}",
            out.diagnostics,
        );
        let walked = crate::testkit::verify_walk(&mut e, at + SETTLE * 2);
        assert_eq!(walked.as_deref(), Some(root), "the same root, again");

        let deadline = at + MAX_SETTLE;
        let out = crate::testkit::answer_walk(&mut e, pid, denied(), at + SETTLE * 2);
        assert!(named_unreadable(&out).is_empty(), "named once a burst");
        let walked = crate::testkit::verify_walk(&mut e, deadline);
        assert_eq!(walked.as_deref(), Some(root), "in flight at the deadline");
        let out = crate::testkit::answer_walk(&mut e, pid, denied(), deadline);
        assert!(out.watch_ops.is_empty(), "no claim let go: {:?}", out.watch_ops);
        assert!(
            out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::QuiescenceCeilingUnreadable { first_unread, .. }
                    if first_unread.as_ref() == root
            )),
            "the deadline names what it still could not read: {:?}",
            out.diagnostics,
        );
        let p = e.profiles.get(pid).expect("the watch's Profile");
        assert!(matches!(p.state(), ProfileState::Idle), "set aside, not parked: {:?}", p.state());
        assert_eq!(p.anchor_claim(), AnchorClaim::Held);
    }

    // ---------- Anchor-loss kind-cache invalidation ----------
    //
    // Per-origin assertions that every anchor-loss dispatch path through
    // `Engine::discard_anchor_state` clears the cached `Profile.kind`. The helper unit tests in
    // `claims.rs` pin the contract in isolation; these tests pin the integration at every dispatch
    // origin — a Seed's walk and a Standard one through each pre-fire helper
    // (`dispatch_pre_fire_{vanished,failed}`), both rebase routes
    // (`dispatch_rebase_{vanished,failed}`), and the anchor-terminal event — so the kind-clear cannot
    // regress at any one of them without a test failure.

    /// Drive a Profile from fresh-attach into `Active(Standard, Verifying)` with
    /// `pending_probe.is_some()`. Returns the live correlation.
    fn drive_to_standard_verifying(
        e: &mut Engine, pid: specter_core::ProfileId, root: ResourceId, now: Instant,
    ) -> specter_core::ProbeCorrelation {
        complete_seed_burst(e, pid);
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        let settle_timer = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => match &pre.phase {
                PreFirePhase::Batching { timer: settle_timer, .. } => *settle_timer,
                _ => panic!("expected Standard Batching"),
            },
            _ => panic!("expected Active"),
        };
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: settle_timer },
            now + SETTLE,
        );
        e.pending_probe_for(pid).expect("Verifying probe in flight")
    }

    /// Drive into `Active(_, Rebasing)`: a Standard burst's stable verdict fires its Effect, whose
    /// command writes its tree ([`crate::testkit::complete_effect_to_rebasing`]), so its completion
    /// sends the rebase. Returns the rebase probe correlation so the caller can drive the rebase
    /// response.
    fn drive_to_rebasing(
        e: &mut Engine, pid: specter_core::ProfileId, root: ResourceId, now: Instant,
    ) -> specter_core::ProbeCorrelation {
        let stable_out = drive_to_first_effect(e, pid, root, now);
        assert_eq!(
            stable_out.effects().len(),
            1,
            "Standard stable verdict fires one Effect; got {:?}",
            stable_out.effects(),
        );
        let effect = &stable_out.effects()[0];
        let _ = crate::testkit::complete_effect_to_rebasing(e, effect, now + SETTLE * 3);
        match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => assert!(
                matches!(post.phase, PostFirePhase::Rebasing { .. }),
                "expected Active(PostFire(Rebasing)) after the run's last completion, got {:?}",
                post.phase,
            ),
            other => {
                panic!("expected Active(PostFire) after the run's last completion, got {other:?}")
            }
        }
        e.pending_probe_for(pid).expect("rebase probe in flight after the run's last completion")
    }

    #[test]
    fn dispatch_pre_fire_vanished_seed_clears_profile_kind() {
        let (mut e, pid, _sid, _r, _) = engine_with_attached_sub();
        assert_eq!(
            e.profiles.get(pid).unwrap().kind(),
            Some(ResourceKind::Dir),
            "fresh attach caches anchor's classified kind",
        );
        // The Seed's read at its birth is in flight; answer it Vanished.
        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("Seed Verifying probe");
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            Instant::now(),
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Seed-Vanished must clear the cached anchor kind",
        );
    }

    #[test]
    fn dispatch_pre_fire_failed_seed_clears_profile_kind() {
        let (mut e, pid, _sid, _r, _) = engine_with_attached_sub();
        // The Seed's read at its birth is in flight; answer it Failed.
        assert_seed_verifying(&e);
        let correlation = e.pending_probe_for(pid).expect("Seed Verifying probe");
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }),
            }),
            Instant::now(),
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Seed-Failed must clear the cached anchor kind",
        );
    }

    #[test]
    fn dispatch_pre_fire_vanished_standard_clears_profile_kind() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let correlation = drive_to_standard_verifying(&mut e, pid, root, now);
        assert_eq!(
            e.profiles.get(pid).unwrap().kind(),
            Some(ResourceKind::Dir),
            "kind cached pre-dispatch",
        );
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            now + SETTLE,
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Standard-Vanished must clear the cached anchor kind",
        );
    }

    #[test]
    fn dispatch_pre_fire_failed_standard_clears_profile_kind() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let correlation = drive_to_standard_verifying(&mut e, pid, root, now);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
            }),
            now + SETTLE,
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Standard-Failed must clear the cached anchor kind",
        );
    }

    #[test]
    fn dispatch_rebase_vanished_clears_profile_kind() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let correlation = drive_to_rebasing(&mut e, pid, root, now);
        assert_eq!(
            e.profiles.get(pid).unwrap().kind(),
            Some(ResourceKind::Dir),
            "kind cached pre-rebase",
        );
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            now + SETTLE * 4,
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Rebase-Vanished must clear the cached anchor kind",
        );
    }

    #[test]
    fn dispatch_rebase_failed_clears_profile_kind() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let correlation = drive_to_rebasing(&mut e, pid, root, now);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }),
            }),
            now + SETTLE * 4,
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "Rebase-Failed must clear the cached anchor kind",
        );
    }

    // ---- ProbeFailure::Pressure fork ----
    //
    // A `Pressure` probe failure (a descriptor or a kernel resource wanted — `EMFILE`, errno 24) is
    // the epistemic twin of an `Undischarged` proof: the probe observed nothing, so the engine takes
    // the same consequence the verdict floor gives `Undischarged` — retry the window while the
    // deadline holds, finish to Idle once it is reached — never tearing the anchor down. Only
    // `Denied`-class failures tear the anchor down, pinned by the `*_clears_profile_kind` tests
    // above.

    /// (Standard, Pressure). FD pressure on a Standard verify re-batches for another window, its
    /// deadline not reached — the anchor watch and baseline retained, the pressure surfaced — then,
    /// once the deadline is reached, parks what the burst owed a read and finishes to Idle with the
    /// anchor watch and baseline **still** retained, so the anchor's own next event re-bursts without
    /// waiting on the parent (a `Denied`-class failure would instead tear it down). Pins both
    /// Standard-route Pressure arms in one lifecycle; the retained baseline is the central regression
    /// guard a baseline-less Seed cannot assert.
    #[test]
    fn standard_pressure_retries_then_forced_finishes_retaining_anchor() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let correlation = drive_to_standard_verifying(&mut e, pid, root, now);
        let baseline = baseline_hash(&e, pid);
        assert!(baseline.is_some(), "the Standard burst inherits the Seed baseline");

        // Before the deadline: re-batch for another window; baseline + anchor watch retained,
        // pressure surfaced.
        let retry_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }),
            }),
            now + SETTLE,
        );
        match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => assert!(
                matches!(pre.phase, PreFirePhase::Batching { .. }),
                "Pressure before the deadline re-batches for another window; got {:?}",
                pre.phase,
            ),
            other => panic!("expected Active(PreFire(Batching)); got {other:?}"),
        }
        assert_eq!(baseline_hash(&e, pid), baseline, "the retry never tears down the baseline");
        assert_eq!(
            e.tree.get(root).unwrap().watch_demand(),
            1,
            "FD pressure is not anchor loss — the anchor watch is retained",
        );
        assert!(
            retry_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ProbeFailed { profile, failure }
                    if *profile == pid

                        && matches!(failure, ProbeFailure::Pressure { errno: 24 }),
            )),
            "the pressure signal is surfaced on the retry window; got {:?}",
            retry_out.diagnostics,
        );

        // At the deadline: reached while the walk the settle expiry sent is in flight, which makes
        // that walk's answer the burst's last — here a failure, the bounded terminal.
        let deadline = now + MAX_SETTLE + Duration::from_millis(1);
        while let Some(entry) = e.pop_expired(deadline) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                deadline,
            );
        }
        let correlation =
            e.pending_probe_for(pid).expect("the walk the settle expiry sent is in flight");
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }),
            }),
            deadline,
        );

        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "Pressure at a reached deadline is the bounded terminal — the burst finishes",
        );
        assert_eq!(
            baseline_hash(&e, pid),
            baseline,
            "the terminal retains the baseline — FD pressure said nothing about the tree",
        );
        assert_eq!(
            e.tree.get(root).unwrap().watch_demand(),
            1,
            "the terminal retains the anchor watch — recovery is the anchor's own next event",
        );
        assert!(
            !e.profiles.get_mut(pid).unwrap().take_standing_obligation().is_empty(),
            "what the burst owed a read is parked for the next burst",
        );
    }

    /// (Seed, Pressure). A cold Seed under FD pressure re-batches with no baseline established, its
    /// deadline not reached, then — once it is reached — finishes to Idle still baseline-less but
    /// with the anchor watch retained: the next event at the anchor re-seeds. Pins both Seed-route
    /// Pressure arms in one lifecycle.
    #[test]
    fn seed_pressure_retries_then_forced_finishes_without_baseline() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        // A Seed reads at its birth: a probe in flight, no baseline yet.
        let correlation = e.pending_probe_for(pid).expect("cold Seed Verifying probe");
        assert_eq!(baseline_hash(&e, pid), None, "a fresh Seed has no baseline");

        // Before the deadline: re-batch, still baseline-less, anchor watch retained.
        let retry_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }),
            }),
            now,
        );
        match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => {
                assert!(
                    matches!(pre.phase, PreFirePhase::Batching { .. }),
                    "Seed Pressure before the deadline re-batches; got {:?}",
                    pre.phase,
                );
            }
            other => panic!("expected Active(PreFire(Batching)); got {other:?}"),
        }
        assert_eq!(baseline_hash(&e, pid), None, "the retry establishes no baseline");
        assert!(
            retry_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ProbeFailed { profile, .. }
                    if *profile == pid,
            )),
            "the Seed retry surfaces the pressure signal; got {:?}",
            retry_out.diagnostics,
        );

        // At the deadline: the walk in flight is the burst's last, and its failure the terminal.
        let deadline = now + MAX_SETTLE + Duration::from_millis(1);
        while let Some(entry) = e.pop_expired(deadline) {
            e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                deadline,
            );
        }
        let correlation =
            e.pending_probe_for(pid).expect("the walk the settle expiry sent is in flight");
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }),
            }),
            deadline,
        );

        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "Pressure at a reached deadline finishes the Seed burst",
        );
        assert_eq!(baseline_hash(&e, pid), None, "a Seed that never observed pins no baseline");
        assert_eq!(
            e.tree.get(root).unwrap().watch_demand(),
            1,
            "the anchor watch is retained — the anchor's next event re-seeds",
        );
    }

    #[test]
    fn finalize_anchor_lost_clears_profile_kind() {
        // Anchor terminal event during a materialised burst.
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        assert_eq!(
            e.profiles.get(pid).unwrap().kind(),
            Some(ResourceKind::Dir),
            "kind cached post-Seed-Ok",
        );
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            Instant::now(),
        );
        assert!(
            e.profiles.get(pid).unwrap().kind().is_none(),
            "anchor terminal event must clear the cached anchor kind",
        );
    }

    /// Pin `finalize_anchor_lost`'s ordering invariant: `was_active` is captured BEFORE
    /// `discard_anchor_state` runs. Exercises the Active-burst path and asserts the burst is finished
    /// to Idle (i.e. the `was_active = true` branch ran). A future helper change that flips `state`
    /// mid-helper would otherwise silently break the burst-end pathway.
    #[test]
    fn finalize_anchor_lost_was_active_pre_helper_ordering() {
        let (mut e, pid, _sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        // Re-enter Active by injecting an FsEvent → Standard Batching.
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            Instant::now(),
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Active(_, _)),
            "harness pre-condition: Profile is Active",
        );

        let mut out = StepOutput::default();
        e.finalize_anchor_lost(pid, &mut out);

        let p = e.profiles.get(pid).expect("Profile lives");
        assert!(
            matches!(p.state(), ProfileState::Idle),
            "was_active=true ⇒ finish_burst_to_idle ran ⇒ state is Idle; got {:?}",
            p.state(),
        );
        assert!(p.kind().is_none(), "kind cleared by discard_anchor_state");
        assert_eq!(
            p.anchor_claim(),
            AnchorClaim::None,
            "anchor claim released by discard_anchor_state",
        );
    }

    // ---------- an event while the command runs is the run's ----------

    /// An event while the command runs may be the command's own write: it is the run's, narrated
    /// and kept out of the residual, and the rebase reads its chain afresh, rooted where a closing
    /// read would be — an in-place edit need not move any directory's `lstat`, so off the chain the
    /// walker would stand on the stale listing.
    ///
    /// Sub uses `ClassSet::CONTENT` so the descendant `content` change passes both gates: (1) a
    /// per-file FD is wired up by the standard burst's reconcile (`has_per_file_fds = true`), bumping
    /// the leaf's `watch_demand` past `on_fs_event`'s zero-gate, and (2) the per-Profile class filter
    /// admits the CONTENT-classed event.
    #[test]
    fn an_event_while_the_command_runs_is_the_runs_and_the_rebase_reads_its_chain() {
        let mut e = Engine::new();
        let root = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(root, ResourceKind::Dir);
        let now = Instant::now();
        let req = SubAttachRequest::for_anchor(
            "test-sub".into(),
            SubAttachAnchor::Resource(root),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let attach_out = e.step(Input::AttachSub(req), now);
        let sid =
            specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
        let pid = e.subs.get(sid).unwrap().profile();

        let stable_out = drive_to_first_effect(&mut e, pid, root, now);
        assert_eq!(stable_out.effects().len(), 1, "stable verdict fires Effect");
        let effect = &stable_out.effects()[0];

        // Look up the descendant the standard burst's reconcile created. `drive_to_first_effect`
        // ships `[("a.rs", File, 1)]` as the probe response; the engine's graft creates an `a.rs`
        // Resource under root and bumps its watch_demand (per-file FD) because the Profile carries
        // CONTENT in its events_union.
        let descendant =
            e.tree.lookup(Some(root), "a.rs").expect("standard burst's reconcile created a.rs");
        assert!(
            e.tree.get(descendant).is_some_and(|r| r.watch_demand() > 0),
            "per-file FD must be wired up for the descendant — otherwise \
             the content change drops at on_fs_event's watch_demand gate \
             before reaching the burst",
        );

        // Inject an FsEvent during Awaiting. A `content` change is the in-place content-edit class
        // — the same FsEvent kqueue emits for a `write(2)` against a per-file FD, which is the
        // carve-out scenario this test pins (the parent dir's mtime is unchanged).
        let absorb_out = e.step(
            Input::FsEvent { resource: descendant, event: FsEvent::Changed(ClassSet::CONTENT) },
            now + SETTLE * 2,
        );
        assert!(
            absorb_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::EventAbsorbedByRun { resource, .. } if *resource == descendant,
            )),
            "Awaiting absorb must emit EventAbsorbedByRun",
        );
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => post,
            _ => panic!("expected Active(Awaiting)"),
        };
        assert!(burst.residual.is_empty(), "the run's, not the residual's: {:?}", burst.residual);

        // EffectComplete::Ok drives Awaiting → Rebasing directly (probe-first), minting the rebase
        // probe in the same step.
        let rebase_out = e.step(
            Input::EffectComplete(EffectCompletion::of(effect, EffectOutcome::Ok)),
            now + SETTLE * 3,
        );

        let req = rebase_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Rebase probe minted on EffectComplete (Awaiting → Rebasing)");
        let (anchor, written) =
            (e.tree.path_of(root).unwrap(), e.tree.path_of(descendant).unwrap());
        match req {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => {
                assert_eq!(*target_path, anchor, "a file's chain roots at its listed directory");
                assert!(chains.iter().eq([&written]), "it reads the event's chain: {chains:?}");
            }
            other => panic!("the rebase reads the chain of what the run absorbed; got {other:?}"),
        }

        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => post,
            _ => panic!("expected Active(Rebasing)"),
        };
        assert!(matches!(burst.phase, PostFirePhase::Rebasing { .. }));
        assert!(burst.residual.is_empty(), "nothing crosses to the burst the rebase restarts");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A run that left nothing to read ends at its last completion: no rebase is sent, and the watch
    /// rests in that step.
    #[test]
    fn a_run_that_left_nothing_to_read_ends_at_its_last_completion() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let stable_out = drive_to_first_effect(&mut e, pid, root, now);
        let effect = &stable_out.effects()[0];

        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(effect, EffectOutcome::Ok)),
            now + SETTLE * 3,
        );

        assert!(out.probe_ops().is_empty(), "no read is taken: {:?}", out.probe_ops());
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "the burst ends in the completion's step",
        );
    }

    /// A run that absorbed nothing and left nothing owed still has what no kernel watch speaks for
    /// to read: an entry whose watch was refused is read by the rebase, its chain alone.
    #[test]
    fn a_run_whose_view_holds_an_entry_with_no_watch_sends_its_rebase_for_it() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let stable_out = drive_to_first_effect(&mut e, pid, root, now);
        let effect = &stable_out.effects()[0];
        let refused = e.tree.lookup(Some(root), "a.rs").expect("the fire's view holds a.rs");
        e.tree.refuse(refused);

        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(effect, EffectOutcome::Ok)),
            now + SETTLE * 3,
        );

        let req = out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("the rebase is sent for the entry no watch speaks for");
        let (anchor, unwatched) = (e.tree.path_of(root).unwrap(), e.tree.path_of(refused).unwrap());
        match req {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => {
                assert_eq!(*target_path, anchor, "a file's chain roots at its listed directory");
                assert!(chains.iter().eq([&unwatched]), "it reads that entry's chain: {chains:?}");
            }
            other => panic!("the rebase reads the entry's chain; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    /// What a fire left owed is read by its run's rebase, though the run absorbed nothing: a
    /// conclusion a surprise forced keeps all its burst owes, which no event will name.
    ///
    /// Read 1, the look the listing's event owes, shows `draft`, first seen and announced. The
    /// deadline, reached mid-Batching, takes the closing read at once; it shows `late`, first seen
    /// and announced by nothing, so the fire is forced on a window a surprise holds open.
    #[test]
    fn a_run_whose_fire_left_something_owed_sends_its_rebase() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let start = Instant::now();
        e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            start,
        );
        let answer = |e: &mut Engine, listing: Arc<DirSnapshot>, at: Instant| {
            let correlation = e.pending_probe_for(pid).expect("a walk in flight");
            e.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: pid,
                    correlation,
                    outcome: ProbeOutcome::SubtreeProven {
                        snapshot: listing,
                        authority: ProofAuthority::Authoritative,
                    },
                }),
                at,
            )
        };
        crate::testkit::drain_due(&mut e, start);
        let _ = answer(&mut e, dir_tree_snap(vec![("draft", EntryKind::File, 1)]), start);
        let reached = start + MAX_SETTLE;
        let _ = e.step(
            Input::TimerExpired {
                profile: pid,
                kind: TimerKind::BurstDeadline,
                id: crate::testkit::burst_deadline_id(&e, pid),
            },
            reached,
        );
        let surprised =
            dir_tree_snap(vec![("draft", EntryKind::File, 1), ("late", EntryKind::File, 5)]);
        let fired = answer(&mut e, surprised, reached);
        assert_eq!(fired.effects().len(), 1, "fixture: the forced fire runs");
        let post = e.profiles.get(pid).unwrap().post_fire_burst().expect("fixture: past its fire");
        assert!(
            !post.residual.owed.is_empty() && post.absorbed.is_empty(),
            "fixture: the fire left something owed, and the run absorbed nothing",
        );

        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(&fired.effects()[0], EffectOutcome::Ok)),
            reached + SETTLE,
        );

        assert!(
            crate::testkit::first_probe_correlation(&out).is_some(),
            "the rebase is sent for what the residual owes",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A run that left nothing to read restarts at its last completion where its residual names
    /// anything — here what the fire's own bind found — with no read: the burst it restarts is told
    /// what was named, its window opens at the completion, and it folds under an `absorb` window
    /// live there.
    #[test]
    fn a_quiet_run_restarts_at_its_completion_on_what_its_residual_names() {
        let (mut e, pid, sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let fired = drive_to_first_effect(&mut e, pid, root, now);
        let a = e.tree.lookup(Some(root), "a.rs").expect("the fire's commit claims a.rs");
        let moved = specter_core::EntryStat::File {
            fs_id: FsIdentity::synthetic(1, 0),
            stamp: specter_core::Stamp::synthetic(1, UNIX_EPOCH),
        };
        let own = Some(specter_core::ContribKey::ProfileDescendant(pid));
        let _ = e.step(
            MockSensor::watch_response(a, own, specter_core::WatchOutcome::Kept(moved)),
            now + SETTLE * 2,
        );
        e.step(Input::ArmAbsorb { sub: sid, duration: None }, now + SETTLE * 2);

        let done_at = now + SETTLE * 2 + Duration::from_millis(1);
        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(&fired.effects()[0], EffectOutcome::Ok)),
            done_at,
        );

        assert!(out.probe_ops().is_empty(), "what the residual names is the restart's to read");
        let p = e.profiles.get(pid).unwrap();
        let pre = p.pre_fire_burst().expect("the burst restarts in place");
        assert!(pre.named.files.contains(&e.tree.path_of(a).expect("a.rs resolves")));
        assert_eq!(
            pre.opened,
            Some(specter_core::Opened { at: done_at, by: Unsettled::Event, path: None }),
            "its window opens at the completion, at no one entry",
        );
        assert!(p.state().burst_fold_latched(), "born under the window live at the completion");
    }

    /// What a bind another claim asked for, or none, finds against the fire-time view is the run's:
    /// it is absorbed while the command runs and while its rebase reads, as the chain a walk reads
    /// for it, and is never the residual's.
    #[test]
    fn what_another_claims_bind_finds_past_the_fire_is_absorbed() {
        let (mut e, pid, _sid, root, _now0) = engine_with_attached_sub();
        let now = Instant::now();
        let fired = drive_to_first_effect(&mut e, pid, root, now);
        let a = e.tree.lookup(Some(root), "a.rs").expect("the fire's commit claims a.rs");
        let (anchor, file) = (e.tree.path_of(root).unwrap(), e.tree.path_of(a).unwrap());
        let found = |inode, size| {
            let stat = specter_core::EntryStat::File {
                fs_id: FsIdentity::synthetic(inode, 0),
                stamp: specter_core::Stamp::synthetic(size, UNIX_EPOCH),
            };
            MockSensor::watch_response(a, None, specter_core::WatchOutcome::Placed(stat))
        };
        let absorbed = |e: &Engine| -> Vec<Arc<std::path::Path>> {
            let post = e.profiles.get(pid).unwrap().post_fire_burst().expect("past its fire");
            assert!(post.residual.is_empty(), "never the residual's: {:?}", post.residual);
            match &post.absorbed {
                Owed::Paths(paths) => paths.iter().cloned().collect(),
                Owed::Whole => panic!("the run absorbed the whole subtree"),
            }
        };

        // While the command runs: `a.rs` moved since its read, the file itself.
        let _ = e.step(found(1, 1), now + SETTLE * 2);
        assert_eq!(absorbed(&e), [Arc::clone(&file)]);

        // While its rebase reads: another object under the name, read at the listing that held it.
        let _ = e.step(
            Input::EffectComplete(EffectCompletion::of(&fired.effects()[0], EffectOutcome::Ok)),
            now + SETTLE * 3,
        );
        let _ = e.step(found(2, 0), now + SETTLE * 3);
        assert_eq!(absorbed(&e), [anchor, file]);
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---------- the rebase: one read ----------

    fn baseline_hash(e: &Engine, pid: specter_core::ProfileId) -> Option<u128> {
        match e.profiles.get(pid).unwrap().baseline() {
            Baseline::Snapshot(tree) => Some(tree.hash()),
            Baseline::Absent | Baseline::Unset => None,
        }
    }

    fn current_hash(e: &Engine, pid: specter_core::ProfileId) -> Option<u128> {
        e.profiles.get(pid).unwrap().current().map(|s| s.hash())
    }

    /// An answer the rebase's walk could not read: `anchor/opaque` denied it.
    fn unread_rebase_answer() -> ProbeOutcome {
        ProbeOutcome::SubtreeProven {
            snapshot: dir_tree_snap(vec![("ghost", EntryKind::File, 9)]),
            authority: ProofAuthority::certify(BTreeSet::from([Arc::from(std::path::Path::new(
                "anchor/opaque",
            ))])),
        }
    }

    /// A rebase that read all it was sent for commits the snapshot, rebases the baseline, and
    /// finishes.
    #[test]
    fn rebase_authoritative_commits_baseline_and_finishes() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let rebase_corr = drive_to_rebasing(&mut e, pid, root, now);

        let observed =
            dir_tree_snap(vec![("a.rs", EntryKind::File, 1), ("b.rs", EntryKind::File, 2)]);
        e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: rebase_corr,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: observed.clone(),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now + SETTLE * 4,
        );

        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "a rebase that read concludes — finish to Idle",
        );
        assert_eq!(
            baseline_hash(&e, pid),
            Some(observed.dir_hash()),
            "it commits the snapshot and rebases the baseline",
        );
    }

    /// A rebase that could not read names the directory it could not, commits nothing and is not
    /// read again: the view stays the tree the fire was decided on, the baseline where the run's
    /// end left it, and, nothing said since it was sent, the watch rests. What its run absorbed is
    /// parked — the anchor's listing, said while the command ran, and `a.rs`, which another claim's
    /// bind found moved while the rebase read — and the next burst owes it, its closing read reading
    /// those chains.
    #[test]
    fn an_unread_rebase_names_its_directory_commits_nothing_and_parks_what_its_run_absorbed() {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let rebase_corr = drive_to_rebasing(&mut e, pid, root, now);
        let a = e.tree.lookup(Some(root), "a.rs").expect("the fire's commit claims a.rs");
        let moved = specter_core::EntryStat::File {
            fs_id: FsIdentity::synthetic(1, 0),
            stamp: specter_core::Stamp::synthetic(1, UNIX_EPOCH),
        };
        let _ = e.step(
            MockSensor::watch_response(a, None, specter_core::WatchOutcome::Placed(moved)),
            now + SETTLE * 3,
        );
        let (baseline_before, current_before) = (baseline_hash(&e, pid), current_hash(&e, pid));

        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: rebase_corr,
                outcome: unread_rebase_answer(),
            }),
            now + SETTLE * 4,
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "not read again: the watch rests",
        );
        assert_eq!(current_hash(&e, pid), current_before, "an unread answer is not committed");
        assert_eq!(
            baseline_hash(&e, pid),
            baseline_before,
            "the baseline stays where the run left it"
        );
        let named: Vec<&std::path::Path> = out
            .diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::QuiescenceUnreadable { profile, unread, .. } if *profile == pid => {
                    Some(&**unread)
                }
                _ => None,
            })
            .collect();
        assert_eq!(named, [std::path::Path::new("anchor/opaque")], "the directory is named once");

        let (anchor, file) = (e.tree.path_of(root).unwrap(), e.tree.path_of(a).unwrap());
        let said_at = now + SETTLE * 5;
        let _ = e.step(
            Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) },
            said_at,
        );
        let pre = e.profiles.get(pid).unwrap().pre_fire_burst().expect("the change opens a burst");
        assert!(
            matches!(&pre.owed, Owed::Paths(owed) if owed.iter().eq([&anchor, &file])),
            "it owes what the rebase parked: {:?}",
            pre.owed,
        );
        let close = e.step(
            Input::TimerExpired {
                profile: pid,
                kind: TimerKind::Settle,
                id: crate::testkit::batching_settle_id(&e, pid),
            },
            said_at + SETTLE,
        );
        assert!(
            close.probe_ops().iter().any(|op| matches!(
                op,
                ProbeOp::Probe {
                    request: ProbeRequest::Subtree {
                        obligation: ProofObligation::Chains(chains), ..
                    },
                } if chains.iter().eq([&anchor, &file])
            )),
            "the next burst's closing read reads the parked chains; got {:?}",
            close.probe_ops(),
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Drive `a.rs`'s watch to a rebase, say a change at `a.rs` while it reads, and answer it with
    /// `answer`: the step the answer took, and `a.rs`'s path.
    fn rebase_told_something(
        answer: ProbeOutcome,
    ) -> (Engine, specter_core::ProfileId, std::sync::Arc<std::path::Path>, StepOutput) {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        let rebase_corr = drive_to_rebasing(&mut e, pid, root, now);
        let a = e.tree.lookup(Some(root), "a.rs").expect("the fire's commit claims a.rs");
        let said_at = now + SETTLE * 3 + Duration::from_millis(1);
        let _ = e.step(
            Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) },
            said_at,
        );
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: rebase_corr,
                outcome: answer,
            }),
            said_at + Duration::from_millis(1),
        );
        let path = e.tree.path_of(a).expect("a.rs resolves");
        (e, pid, path, out)
    }

    /// A rebase that could not read ends as one that read does: what was said since it was sent
    /// restarts a burst, told what was said and owing what the rebase parked, what its run absorbed
    /// — here the anchor's listing, which the command wrote.
    #[test]
    fn an_unread_rebase_told_something_restarts_a_burst_owing_what_its_run_absorbed() {
        let (e, pid, said, out) = rebase_told_something(unread_rebase_answer());
        assert!(
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::QuiescenceUnreadable { .. })),
            "the directory is named; got {:?}",
            out.diagnostics,
        );
        let pre = e.profiles.get(pid).unwrap().pre_fire_burst().expect("a burst restarts");
        let anchor = said.parent().expect("a.rs lies under the anchor");
        assert!(
            matches!(&pre.owed, Owed::Paths(owed) if owed.iter().map(AsRef::as_ref).eq([anchor])),
            "it owes what the rebase parked: {:?}",
            pre.owed,
        );
        assert!(
            pre.named.files.contains(&said),
            "it is told what was said since the rebase was sent"
        );
    }

    /// A rebase that lacked a resource is one that could not read: named once, and what its run
    /// absorbed parked for the burst it restarts.
    #[test]
    fn a_rebase_that_lacked_a_resource_parks_what_its_run_absorbed() {
        let (e, pid, said, out) =
            rebase_told_something(ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }));
        assert_eq!(
            out.diagnostics
                .iter()
                .filter(|d| matches!(
                    d,
                    Diagnostic::ProbeFailed { failure: ProbeFailure::Pressure { errno: 24 }, .. }
                ))
                .count(),
            1,
            "the want of a resource is named once; got {:?}",
            out.diagnostics,
        );
        let pre = e.profiles.get(pid).unwrap().pre_fire_burst().expect("a burst restarts");
        let anchor = said.parent().expect("a.rs lies under the anchor");
        assert!(
            matches!(&pre.owed, Owed::Paths(owed) if owed.iter().map(AsRef::as_ref).eq([anchor])),
            "it owes what the rebase parked: {:?}",
            pre.owed,
        );
    }

    /// Drive a watch whose view lists `d/f` to a run that wrote `d/f`, and to the rebase its last
    /// completion sends: rooted at `d`, the deepest directory the view lists on the way to the chain,
    /// reading `d/f` afresh. Returns the engine, the Profile, `d`'s and `d/f`'s paths, and the
    /// instant the rebase was sent.
    fn rebasing_below_the_anchor() -> (
        Engine,
        specter_core::ProfileId,
        std::sync::Arc<std::path::Path>,
        std::sync::Arc<std::path::Path>,
        Instant,
    ) {
        let (mut e, pid, _sid, root, now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        let view = dir_snap_nested(&[(
            "d",
            covered_at(2, &[("f", specter_core::testkit::leaf(EntryKind::File, 3))]),
        )]);
        let read = |e: &mut Engine, at: Instant| {
            crate::testkit::drain_due(e, at);
            let correlation = e.pending_probe_for(pid).expect("a walk in flight");
            e.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: pid,
                    correlation,
                    outcome: proven(Arc::clone(&view)),
                }),
                at,
            )
        };
        let _ = read(&mut e, now + SETTLE);
        let fired = read(&mut e, now + SETTLE * 2);
        let d = e.tree.lookup(Some(root), "d").expect("the fire's commit claims d");
        let f = e.tree.lookup(Some(d), "f").expect("the fire's commit claims d/f");
        let _ = e.step(
            Input::FsEvent { resource: f, event: FsEvent::Changed(ClassSet::CONTENT) },
            now + SETTLE * 2,
        );
        let sent = now + SETTLE * 3;
        let out = e.step(
            Input::EffectComplete(EffectCompletion::of(&fired.effects()[0], EffectOutcome::Ok)),
            sent,
        );
        let (d, f) = (e.tree.path_of(d).unwrap(), e.tree.path_of(f).unwrap());
        assert!(
            out.probe_ops().iter().any(|op| matches!(
                op,
                ProbeOp::Probe {
                    request: ProbeRequest::Subtree {
                        target_path,
                        obligation: ProofObligation::Chains(chains),
                        ..
                    },
                } if *target_path == d && chains.iter().eq([&f])
            )),
            "fixture: the rebase roots at d to read d/f; got {:?}",
            out.probe_ops(),
        );
        (e, pid, d, f, sent)
    }

    /// A rebase whose root below the anchor is gone when it reads found a departure, not the anchor's
    /// loss: nothing is narrated or parked, the anchor stands, and the burst it restarts is told
    /// the root's departure, its first read a look at the listing that held it.
    #[test]
    fn a_rebase_whose_root_below_the_anchor_is_gone_restarts_on_its_departure() {
        let (mut e, pid, d, _f, sent) = rebasing_below_the_anchor();
        let correlation = e.pending_probe_for(pid).expect("the rebase in flight");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            sent,
        );

        assert!(
            !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. })),
            "a root below the anchor gone is no loss; got {:?}",
            out.diagnostics,
        );
        let p = e.profiles.get(pid).unwrap();
        assert_eq!(p.kind(), Some(ResourceKind::Dir), "the anchor stands");
        let pre = p.pre_fire_burst().expect("a burst restarts on the departure");
        assert!(pre.named.gone.contains(&d), "it is told the root left its name");
        assert!(pre.owed.is_empty(), "nothing is parked: {:?}", pre.owed);
        assert!(
            matches!(pre.phase, PreFirePhase::Batching { reach: Reach::Look, .. }),
            "its first read looks at the listing that held the root; got {:?}",
            pre.phase,
        );
    }

    /// A rebase whose root below the anchor refuses its own `lstat` could not read: the root is named
    /// unread, no probe failure, the anchor stands, and what its run absorbed is parked.
    #[test]
    fn a_rebase_denied_its_root_below_the_anchor_parks_what_its_run_absorbed() {
        let (mut e, pid, d, f, sent) = rebasing_below_the_anchor();
        let correlation = e.pending_probe_for(pid).expect("the rebase in flight");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
            }),
            sent,
        );

        let named: Vec<&std::path::Path> = out
            .diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::QuiescenceUnreadable { unread, .. } => Some(&**unread),
                _ => None,
            })
            .collect();
        assert_eq!(named, [&*d], "the root is named unread, once");
        assert!(
            !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeFailed { .. })),
            "a root below the anchor says nothing of the anchor; got {:?}",
            out.diagnostics,
        );
        let p = e.profiles.get_mut(pid).unwrap();
        assert_eq!(p.kind(), Some(ResourceKind::Dir), "the anchor stands");
        assert!(matches!(p.state(), ProfileState::Idle), "nothing said since: the watch rests");
        let parked = p.take_standing_obligation();
        assert!(
            matches!(&parked, Owed::Paths(paths) if paths.iter().eq([&f])),
            "what the run absorbed is parked: {parked:?}",
        );
    }

    /// A zombie's rebase that could not read ends its burst in the reap, though something was said
    /// while it read: no burst restarts on a Profile whose last Sub left.
    #[test]
    fn a_zombies_unread_rebase_ends_in_the_reap() {
        let (mut e, pid, sid, root, now) = engine_with_attached_sub();
        let rebase_corr = drive_to_rebasing(&mut e, pid, root, now);
        let a = e.tree.lookup(Some(root), "a.rs").expect("the fire's commit claims a.rs");
        let said_at = now + SETTLE * 3 + Duration::from_millis(1);
        let _ = e.step(
            Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) },
            said_at,
        );
        let _ = e.step(Input::DetachSub(sid), said_at);
        assert!(
            matches!(
                e.profiles.get(pid).unwrap().state().burst_finish(),
                Some(BurstFinish::Reap { .. })
            ),
            "fixture: detaching the last Sub mid-rebase marks the burst for the reap",
        );

        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: rebase_corr,
                outcome: unread_rebase_answer(),
            }),
            said_at + Duration::from_millis(1),
        );

        assert!(
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::QuiescenceUnreadable { .. })),
            "the directory is named; got {:?}",
            out.diagnostics,
        );
        assert!(e.profiles.get(pid).is_none(), "the zombie is reaped at its burst's end");
    }

    /// A rebase is a cut of the post-command tree and proves nothing: on a mask whose events cannot
    /// witness quiescence it concludes on its first fully read answer as on any other — that answer
    /// is the baseline, with no second read.
    #[test]
    fn rebase_concludes_on_its_first_fully_read_answer_on_every_mask() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let (_sid, pid) = crate::testkit::attach_structure_only(&mut e, r, now);
        let seed_done = crate::testkit::seed_to_idle(&mut e, pid, &dir_tree_snap(vec![]), now);

        let fire_snap = dir_tree_snap(vec![("draft", EntryKind::File, 1)]);
        let fire_start = seed_done + Duration::from_millis(1);
        let stable_out = crate::testkit::drive_standard_until_fired(
            &mut e,
            pid,
            r,
            &[Arc::clone(&fire_snap), Arc::clone(&fire_snap)],
            fire_start,
        );
        let effect = &stable_out.effects()[0];
        let after_fire = fire_start + SETTLE * 4 + Duration::from_millis(1);
        e.step(Input::EffectComplete(EffectCompletion::of(effect, EffectOutcome::Ok)), after_fire);
        let correlation =
            e.pending_probe_for(pid).expect("the rebase in flight after EffectComplete");

        // The command left the tree other than the fire read it.
        let written =
            dir_tree_snap(vec![("draft", EntryKind::File, 1), ("out", EntryKind::File, 2)]);
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: Arc::clone(&written),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            after_fire + SETTLE,
        );

        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "the first fully read rebase concludes the burst",
        );
        assert_eq!(baseline_hash(&e, pid), Some(written.dir_hash()), "that answer is the baseline");
        assert!(out.probe_ops().is_empty(), "no second read: {:?}", out.probe_ops());
    }

    /// A run the deadline forced on a window a surprise held open names, on its fire's line, the
    /// entry the read showed that no event had said.
    ///
    /// Drives a structure-only Profile through read 1 (`draft` first seen, its listing's event
    /// announcing it → Retry), then reaches the `BurstDeadline` mid-Batching, which takes the read
    /// at once; read 2 (`late` first seen, announced by nothing) folds to `Stable(Forced(Surprise))`,
    /// and the burst fires.
    #[test]
    fn a_run_forced_on_a_surprise_names_its_entry_on_its_fire_line() {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let now = Instant::now();
        let (_sid, pid) = crate::testkit::attach_structure_only(&mut e, r, now);
        let baseline = dir_tree_snap(vec![]);
        let seed_done = crate::testkit::seed_to_idle(&mut e, pid, &baseline, now);

        // Open Standard burst; `start_standard_burst` schedules the `BurstDeadline` at `burst_start +
        // MAX_SETTLE`.
        let burst_start = seed_done + Duration::from_millis(1);
        e.step(
            Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            burst_start,
        );

        // Read 1: Settle expires → Verifying probe → response (snap A), committed: `draft`, first
        // seen and announced by the anchor's event, reopens the window as an event does ⇒ Retry ⇒
        // Batching.
        let a = dir_tree_snap(vec![("draft", EntryKind::File, 1)]);
        let s1_at = burst_start + SETTLE * 2;
        crate::testkit::drain_due(&mut e, s1_at);
        let corr1 =
            e.pending_probe_for(pid).expect("Verifying probe in flight after settle expiry");
        let s1_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: corr1,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: Arc::clone(&a),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            s1_at,
        );
        assert!(
            s1_out.effects().is_empty(),
            "read 1: a first-seen entry ⇒ Retry ⇒ no fire (re-Batching)",
        );

        // Fire the BurstDeadline mid-Batching: `reach_deadline` marks it reached, and
        // `handle_burst_deadline` takes the read at once (Batching phase: no probe in flight).
        let bd_id = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(_), _) => {
                crate::testkit::burst_deadline_id(&e, pid)
            }
            other => panic!("expected Active(PreFire) after read 1; got {other:?}"),
        };
        let bd_out = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::BurstDeadline, id: bd_id },
            burst_start + MAX_SETTLE + Duration::from_millis(1),
        );
        let corr2 = bd_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request.correlation()),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("the reached deadline takes the read at once");

        // Read 2, at the reached deadline: `late`, first seen and announced by nothing — a surprise
        // holds the window open ⇒ Stable(Forced(Surprise)) + fire.
        let b = dir_tree_snap(vec![("draft", EntryKind::File, 1), ("late", EntryKind::File, 5)]);
        let s2_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: corr2,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: Arc::clone(&b),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            burst_start + MAX_SETTLE + Duration::from_millis(2),
        );

        assert_eq!(s2_out.effects().len(), 1, "Stable(Forced) fires");
        let fired = s2_out.diagnostics.iter().find_map(|d| match d {
            Diagnostic::SubFired { forced, .. } => Some(forced),
            _ => None,
        });
        let late: Arc<std::path::Path> = Arc::from(std::path::Path::new("anchor/late"));
        assert_eq!(
            fired,
            Some(&Some(Forced { by: Unsettled::Surprise, path: Some(late) })),
            "the fire's line names the entry the surprise showed",
        );
    }

    // ---------- dispatch_pre_fire_verdict on a pre-staged burst ----------

    /// Construct an `Active(PreFire)` state populated with default empty per-burst sets and the
    /// supplied phase / probe target. Used by tests that drive `dispatch_pre_fire_verdict` directly
    /// with a pre-staged Profile.
    fn active_pre_fire_burst(
        e: &mut Engine, pid: specter_core::ProfileId, phase: PreFirePhase, now: Instant,
    ) -> ProfileState {
        let deadline = e.timers.schedule(now + MAX_SETTLE, pid, TimerKind::BurstDeadline);
        let mut rested = PreFireBurst::new(
            deadline,
            Named::default(),
            Owed::default(),
            None,
            now,
            false,
            SETTLE,
            |at| e.timers.schedule(at, pid, TimerKind::Settle),
        );
        rested.phase = phase;
        ProfileState::Active(ActiveBurst::PreFire(Box::new(rested)), BurstFinish::ReturnToIdle)
    }

    /// `dispatch_pre_fire_verdict` contract — a run the deadline forces, its answer's commit having
    /// reopened the window by an event or by a surprise, says on its fire's line what the deadline
    /// cut short: what reopened the window, and at which entry. The Seed pins an empty baseline
    /// first, so the answer differs from it and runs.
    #[test]
    fn dispatch_pre_fire_verdict_says_on_the_fire_line_what_a_forced_run_cut_short() {
        for by in [Unsettled::Event, Unsettled::Surprise] {
            let (mut e, pid, _sid, anchor, now) = engine_with_attached_sub();
            complete_seed_burst(&mut e, pid);

            let state = active_pre_fire_burst(
                &mut e,
                pid,
                PreFirePhase::Verifying {
                    reach: Reach::Close,
                    slot: ProbeSlot::empty(),
                    target: anchor,
                    covers: Named::default(),
                    obligation: ProofObligation::WholeSubtree,
                    sent: now,
                },
                now,
            );
            if let Some(p) = e.profiles.get_mut(pid) {
                p.transition_state(state);
            }
            e.reach_deadline(pid);

            let snap = dir_tree_snap(vec![("a", EntryKind::File, 1)]);
            let mut out = StepOutput::default();
            e.commit(pid, anchor, TreeSnapshot::Dir(snap), &mut out)
                .expect("the view takes the answer");
            let entry: Arc<std::path::Path> = Arc::from(std::path::Path::new("anchor/a"));
            let reopened = Reopened { by, owed: PathSet::new(), path: Some(Arc::clone(&entry)) };
            e.walked(pid, Some(reopened), now);
            e.dispatch_pre_fire_verdict(pid, &ProofAuthority::Authoritative, now, now, &mut out);

            assert!(
                !out.effects().is_empty() && out.effects().iter().all(|effect| effect.forced),
                "{by:?}: the deadline cut the window short, so the run is forced",
            );
            let fired = out.diagnostics.iter().find_map(|d| match d {
                Diagnostic::SubFired { forced, .. } => Some(forced),
                _ => None,
            });
            assert_eq!(
                fired,
                Some(&Some(Forced { by, path: Some(entry) })),
                "{by:?}: the fire's line says what the deadline cut short, and where",
            );
            assert!(
                !out.diagnostics
                    .iter()
                    .any(|d| matches!(d, Diagnostic::QuiescenceCeilingUnreadable { .. })),
                "{by:?}: Stable(Forced) never emits QuiescenceCeilingUnreadable; got {:?}",
                out.diagnostics,
            );
        }
    }

    /// `dispatch_pre_fire_unread` contract — pre-fire `Abandon` arm. The deadline is reached and
    /// the walker still could not read `first_unread`; the dispatch must emit exactly one
    /// [`Diagnostic::QuiescenceCeilingUnreadable`] carrying the unread path and finish the burst to
    /// Idle.
    #[test]
    fn dispatch_pre_fire_unread_at_the_deadline_abandons_and_finishes() {
        let (mut e, pid, _sid, anchor, now) = engine_with_attached_sub();
        let _ = e.cancel_all_in_flight_probes();

        let state = active_pre_fire_burst(
            &mut e,
            pid,
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::empty(),
                target: anchor,
                covers: Named::default(),
                obligation: ProofObligation::WholeSubtree,
                sent: now,
            },
            now,
        );
        if let Some(p) = e.profiles.get_mut(pid) {
            p.transition_state(state);
        }

        e.reach_deadline(pid);
        let unread: Arc<std::path::Path> = Arc::from(std::path::Path::new("anchor/sealed"));
        let mut out = StepOutput::default();
        let denied = NonEmptyPathSet::new(BTreeSet::from([Arc::clone(&unread)])).expect("one path");
        e.dispatch_pre_fire_unread(pid, denied, Reach::Close, now, now, &mut out);

        let unreadable: Vec<_> = out
            .diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::QuiescenceCeilingUnreadable { first_unread, .. } => Some(first_unread),
                _ => None,
            })
            .collect();
        assert_eq!(
            unreadable.len(),
            1,
            "Abandon emits exactly one QuiescenceCeilingUnreadable; got {:?}",
            out.diagnostics,
        );
        assert_eq!(
            unreadable[0].as_ref(),
            unread.as_ref(),
            "Abandon's diagnostic carries the verdict's first_unread verbatim",
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "Abandon finishes the burst to Idle",
        );
    }

    // ---------- absorb: runtime fold-without-fire ----------

    /// Drive an already-Idle Profile through one Standard burst to its quiescence verdict, pinning
    /// against `snap`: FsEvent at `root`, then the closing read — and, where it shows an entry for
    /// the first time, the read a `settle` on. Returns the verdict `StepOutput` (the fire/fold
    /// emission) so callers assert effects + diagnostics. Births the burst at `fs_event_at`; the
    /// caller arms the window before this call (birth-latch). The retro-latch path arms mid-Batching
    /// and drives the steps inline.
    fn drive_standard_verdict(
        e: &mut Engine, pid: specter_core::ProfileId, root: ResourceId, snap: Arc<DirSnapshot>,
        fs_event_at: Instant,
    ) -> StepOutput {
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            fs_event_at,
        );
        crate::testkit::conclude_with(e, pid, || proven(Arc::clone(&snap)), fs_event_at).out
    }

    /// `baseline().hash() == current().hash()` for a Dir-anchored Profile — the post-fold evidence
    /// that the fold's pin moved the baseline onto the folded sample.
    fn baseline_equals_current(e: &Engine, pid: specter_core::ProfileId) -> bool {
        let p = e.profiles.get(pid).unwrap();
        match (p.baseline(), p.current()) {
            (Baseline::Snapshot(b), Some(c)) => b.hash() == c.hash(),
            _ => false,
        }
    }

    /// A Standard burst born under a live `absorb` window folds instead of running: its view differs
    /// from its baseline, and the latch folds the conclusion that would run. No Effect; one
    /// `QuiescenceAbsorbed`; the baseline advances onto the (drifted) folded sample; the Sub runs
    /// nothing; the Profile's `absorb_count` bumps to 1.
    #[test]
    fn standard_burst_born_under_window_folds_without_firing() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();

        // Arm the window BEFORE the FsEvent births the Standard burst, so the birth consult latches
        // it.
        e.step(Input::ArmAbsorb { sub: sid, duration: None }, now);

        // A drifted snapshot — a new child the baseline lacks. Unlatched, this burst would run; the
        // fold advances the baseline onto the drift without emitting.
        let drift = dir_tree_snap(vec![("echo.rs", EntryKind::File, 7)]);
        let out = drive_standard_verdict(&mut e, pid, root, Arc::clone(&drift), now);

        assert!(
            out.effects().is_empty(),
            "fold-latched burst emits no Effect; got {:?}",
            out.effects(),
        );
        assert!(
            out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::QuiescenceAbsorbed { profile } if *profile == pid)
            ),
            "fold emits QuiescenceAbsorbed",
        );
        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "fold pins and finishes the burst to Idle",
        );
        assert!(
            baseline_equals_current(&e, pid),
            "fold advances the baseline onto the folded drift (rebase family)",
        );
        let post_baseline = match e.profiles.get(pid).unwrap().baseline() {
            Baseline::Snapshot(TreeSnapshot::Dir(arc)) => arc.dir_hash(),
            _ => panic!("baseline is a Dir snapshot post-fold"),
        };
        assert_eq!(
            post_baseline,
            drift.dir_hash(),
            "the advanced baseline is the drifted sample, not the pre-fold empty tree",
        );
        let sub = e.subs.get(sid).unwrap();
        assert_eq!(sub.fire_history().unwrap().fire_count, 0, "a fold does not bump fire_count");
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_count(),
            1,
            "the fold bumps the Profile's absorb_count",
        );
    }

    /// Reverse race: the window is armed AFTER the events arrive (the burst is already in Batching).
    /// `arm_absorb` retro-latches the in-flight pre-fire burst, so it folds at its verdict rather
    /// than firing.
    #[test]
    fn arming_window_retro_latches_in_flight_batching_burst() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();

        // FsEvent births the Standard burst (in Batching) BEFORE any window.
        let _ = e.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        assert!(
            !e.profiles.get(pid).unwrap().state().burst_fold_latched(),
            "burst is unlatched before the arm (born without a window)",
        );
        let settle_timer = crate::testkit::batching_settle_id(&e, pid);

        // Arm the window while the burst is in Batching — the retro-latch.
        e.step(Input::ArmAbsorb { sub: sid, duration: None }, now);
        assert!(
            e.profiles.get(pid).unwrap().state().burst_fold_latched(),
            "arm_absorb retro-latches the in-flight Batching burst",
        );

        // Drive the retro-latched burst to its verdict → folds: `echo.rs`, seen for the first time,
        // reopens the window, and the read a `settle` on folds.
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: settle_timer },
            now + SETTLE,
        );
        let drift = dir_tree_snap(vec![("echo.rs", EntryKind::File, 7)]);
        let crate::testkit::Verify { out, .. } =
            crate::testkit::conclude_with(&mut e, pid, || proven(Arc::clone(&drift)), now + SETTLE);

        assert!(out.effects().is_empty(), "retro-latched burst folds, no Effect");
        assert!(
            out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::QuiescenceAbsorbed { profile } if *profile == pid)
            ),
            "retro-latched fold emits QuiescenceAbsorbed",
        );
        assert_eq!(e.profiles.get(pid).unwrap().absorb_count(), 1);
        assert_eq!(
            e.subs.get(sid).and_then(specter_core::Sub::fire_history).map(|h| h.fire_count),
            Some(0)
        );
    }

    /// `ConsumeOnFirst` (the `None`-duration default) retires the window on the first fold. A second,
    /// separate episode then fires normally — the one-shot cover is spent.
    #[test]
    fn consume_on_first_folds_once_then_fires() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let t0 = Instant::now();

        e.step(Input::ArmAbsorb { sub: sid, duration: None }, t0);
        let drift1 = dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]);
        let fold_out = drive_standard_verdict(&mut e, pid, root, drift1, t0);
        assert!(fold_out.effects().is_empty(), "first episode folds");
        assert!(
            e.profiles.get(pid).unwrap().absorb_window().is_none(),
            "ConsumeOnFirst retires the window on the first fold",
        );
        assert_eq!(e.profiles.get(pid).unwrap().absorb_count(), 1);
        assert_eq!(
            e.subs.get(sid).and_then(specter_core::Sub::fire_history).map(|h| h.fire_count),
            Some(0),
            "fold did not fire"
        );

        // Second, separate episode — no live window ⇒ fires normally.
        let t1 = t0 + SETTLE * 10;
        let drift2 =
            dir_tree_snap(vec![("a.rs", EntryKind::File, 1), ("b.rs", EntryKind::File, 2)]);
        let fire_out = drive_standard_verdict(&mut e, pid, root, drift2, t1);
        assert_eq!(
            fire_out.effects().len(),
            1,
            "the consumed window does not cover the next episode — it fires",
        );
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_count(),
            1,
            "a real fire does not bump absorb_count",
        );
        assert!(
            e.subs
                .get(sid)
                .and_then(specter_core::Sub::fire_history)
                .is_some_and(|h| h.fire_count > 0),
            "second episode fired"
        );
    }

    /// `PersistUntil` (a `Some(duration)` window) survives folds: two separate episodes within the
    /// window both fold. Once the clock passes `expiry`, the window reads inert and a burst fires.
    #[test]
    fn persist_until_folds_repeatedly_then_fires_after_expiry() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let t0 = Instant::now();
        // A window wide enough to span both fold episodes but expire before the third. Each episode
        // consumes ~SETTLE of clock in the helper.
        let window = SETTLE * 5;

        e.step(Input::ArmAbsorb { sub: sid, duration: Some(window) }, t0);

        let drift1 = dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]);
        let fold1 = drive_standard_verdict(&mut e, pid, root, drift1, t0);
        assert!(fold1.effects().is_empty(), "first episode folds under PersistUntil");
        assert!(
            e.profiles.get(pid).unwrap().absorb_window().is_some(),
            "PersistUntil survives the first fold",
        );

        // Second episode, still inside the window (t0 + SETTLE < expiry).
        let t1 = t0 + SETTLE + Duration::from_millis(1);
        let drift2 =
            dir_tree_snap(vec![("a.rs", EntryKind::File, 1), ("b.rs", EntryKind::File, 2)]);
        let fold2 = drive_standard_verdict(&mut e, pid, root, drift2, t1);
        assert!(fold2.effects().is_empty(), "second episode folds under PersistUntil");
        assert_eq!(e.profiles.get(pid).unwrap().absorb_count(), 2, "both folds bumped the count");
        assert_eq!(
            e.subs.get(sid).and_then(specter_core::Sub::fire_history).map(|h| h.fire_count),
            Some(0),
            "no fold fired"
        );

        // Third episode, born after expiry ⇒ window inert ⇒ fires.
        let t2 = t0 + window + Duration::from_millis(1);
        let drift3 =
            dir_tree_snap(vec![("a.rs", EntryKind::File, 1), ("c.rs", EntryKind::File, 3)]);
        let fire_out = drive_standard_verdict(&mut e, pid, root, drift3, t2);
        assert_eq!(fire_out.effects().len(), 1, "a burst born past the PersistUntil expiry fires");
        assert!(
            e.subs
                .get(sid)
                .and_then(specter_core::Sub::fire_history)
                .is_some_and(|h| h.fire_count > 0),
            "post-expiry episode fired"
        );
    }

    /// Cold-Seed redundancy: a fold-latched Cold Seed (no driving event) over an unchanged tree
    /// concludes on its baseline and pins — only a conclusion that would run folds. The window is
    /// therefore NOT consumed and survives for the first genuinely-fireable burst, which then
    /// consumes it.
    #[test]
    fn cold_seed_over_an_unchanged_tree_pins_and_preserves_window() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();

        // Arm a one-shot window on the now-Idle Profile.
        e.step(Input::ArmAbsorb { sub: sid, duration: None }, now);

        // SensorOverflow reseeds the Idle Profile into a cold Seed burst, reading at its birth, born
        // fold-latched (the window is live at its birth).
        let _ = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, now);
        assert!(
            e.profiles.get(pid).unwrap().state().burst_fold_latched(),
            "the cold Seed is born fold-latched under the live window",
        );

        // Answer the cold Seed's probe Authoritative with the baseline's tree: the view equals its
        // baseline, so it pins and the fold is inert.
        let correlation = e.pending_probe_for(pid).expect("cold Seed Verifying probe in flight");
        let seed_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_tree_snap(vec![]),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            now,
        );
        assert!(seed_out.effects().is_empty(), "a reseed over an unchanged tree runs nothing");
        assert!(
            !seed_out
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::QuiescenceAbsorbed { .. })),
            "a redundant Cold Seed pins silently — no QuiescenceAbsorbed",
        );
        assert!(
            e.profiles.get(pid).unwrap().absorb_window().is_some(),
            "the pin did NOT consume the window",
        );
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_count(),
            0,
            "a redundant Cold Seed records no fold",
        );

        // The surviving window now covers the first genuinely-fireable burst: a Standard drift burst
        // folds and consumes it.
        let drift = dir_tree_snap(vec![("echo.rs", EntryKind::File, 9)]);
        let fold_out = drive_standard_verdict(&mut e, pid, root, drift, now);
        assert!(
            fold_out.effects().is_empty(),
            "the preserved window folds the first fireable burst"
        );
        assert_eq!(e.profiles.get(pid).unwrap().absorb_count(), 1);
        assert!(
            e.profiles.get(pid).unwrap().absorb_window().is_none(),
            "the first fireable fold finally consumes the ConsumeOnFirst window",
        );
        assert_eq!(
            e.subs.get(sid).and_then(specter_core::Sub::fire_history).map(|h| h.fire_count),
            Some(0),
            "the fireable burst folded, not fired"
        );
    }

    /// Residual-restart latch: a window armed during post-fire applies to the burst the rebase
    /// restarts. The restarted Standard burst (born via `restart_or_finish` →
    /// `Residual::into_pre_fire`) freezes the live window at its birth and folds at its verdict.
    #[test]
    fn residual_restart_under_window_folds() {
        let (mut e, pid, sid, root, _now) = engine_with_attached_sub();
        let now = Instant::now();
        // Fire once (real Effect), then drive the burst into Rebasing with an event said there, so
        // the rebase response restarts a fresh Standard burst.
        let stable_out = drive_to_first_effect(&mut e, pid, root, now);
        assert_eq!(stable_out.effects().len(), 1, "first burst fires a real Effect");
        let effect = &stable_out.effects()[0];

        // The descendant the fire created — an event on it after the exit is the residual's.
        let child =
            e.tree.lookup(Some(root), "a.rs").expect("the standard burst's reconcile created a.rs");

        // The command wrote its tree, so its completion sends the rebase (probe in flight).
        let rebasing_at = now + SETTLE * 2;
        let rearm_out = crate::testkit::complete_effect_to_rebasing(&mut e, effect, rebasing_at);
        let rebase_corr = crate::testkit::first_probe_correlation(&rearm_out)
            .expect("Rebasing probe in flight after the run's last completion");

        // Arm the window DURING post-fire (Rebasing) — it cannot retro-latch a PostFire burst
        // (no-op), but it stands for the next pre-fire birth, including the residual restart.
        e.step(Input::ArmAbsorb { sub: sid, duration: None }, rebasing_at);

        // FsEvent during the Rebasing round-trip → absorbed into the final-window residual.
        let _ = e.step(
            Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) },
            rebasing_at + Duration::from_millis(1),
        );

        // Authoritative rebase response with a non-empty residual ⇒ restart.
        let restart_at = rebasing_at + Duration::from_millis(2);
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: rebase_corr,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_tree_snap(vec![("a.rs", EntryKind::File, 1)]),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            restart_at,
        );

        // The restarted burst is a fresh Standard Batching burst, born under the live window ⇒
        // fold-latched. The latch read is sealed to core; assert it through the public
        // `burst_fold_latched()` accessor before destructuring the burst.
        assert!(
            e.profiles.get(pid).unwrap().state().burst_fold_latched(),
            "the restarted burst froze the live window at its birth",
        );
        let settle_timer = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => match &pre.phase {
                PreFirePhase::Batching { timer: settle_timer, .. } => *settle_timer,
                other => panic!("residual restart re-enters Batching; got {other:?}"),
            },
            other => panic!("expected a restarted Active(PreFire) burst; got {other:?}"),
        };
        let absorb_count_before = e.profiles.get(pid).unwrap().absorb_count();
        let fire_count_before = e.subs.get(sid).unwrap().fire_history().unwrap().fire_count;

        // Drive the restarted burst to its verdict over `a.rs` grown in place — a move its event
        // announced, over a tree the rebase pinned without it — so it folds.
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: settle_timer },
            restart_at + SETTLE,
        );
        let restart_probe =
            e.pending_probe_for(pid).expect("restarted burst's Verifying probe in flight");
        let fold_out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: restart_probe,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_snap_nested(&[(
                        "a.rs",
                        ChildEntry::Leaf(file_tree_snap(EntryKind::File, 1, UNIX_EPOCH, 1)),
                    )]),
                    authority: ProofAuthority::Authoritative,
                },
            }),
            restart_at + SETTLE + Duration::from_millis(1),
        );
        assert!(
            fold_out.effects().is_empty(),
            "the fold-latched residual restart emits no Effect; got {:?}",
            fold_out.effects(),
        );
        assert!(
            fold_out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::QuiescenceAbsorbed { profile } if *profile == pid)
            ),
            "the residual-restart fold emits QuiescenceAbsorbed",
        );
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_count(),
            absorb_count_before + 1,
            "the residual-restart fold bumps absorb_count",
        );
        assert_eq!(
            e.subs.get(sid).unwrap().fire_history().unwrap().fire_count,
            fire_count_before,
            "the fold did not fire — fire_count unchanged across the restart fold",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// `on_arm_absorb` window math, asserted via `Profile::absorb_window()` and the `AbsorbArmed`
    /// diagnostic. `None` ⇒ `(now + settle, ConsumeOnFirst)`; `Some(d)` ⇒ `(now + d, PersistUntil)`.
    #[test]
    fn on_arm_absorb_derives_window_from_duration() {
        let (mut e, pid, sid, _root, _now) = engine_with_attached_sub();
        complete_seed_burst(&mut e, pid);
        let now = Instant::now();

        // None ⇒ default one-shot, expiry = now + settle.
        let none_out = e.step(Input::ArmAbsorb { sub: sid, duration: None }, now);
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_window(),
            Some(&specter_core::AbsorbWindow {
                expiry: now + SETTLE,
                mode: specter_core::AbsorbMode::ConsumeOnFirst,
            }),
            "None ⇒ (now + settle, ConsumeOnFirst)",
        );
        assert!(
            none_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::AbsorbArmed { profile, mode: specter_core::AbsorbMode::ConsumeOnFirst }
                    if *profile == pid,
            )),
            "None arm emits AbsorbArmed{{ConsumeOnFirst}}",
        );

        // Some(d) ⇒ time-boxed, expiry = now + d, PersistUntil (last-writer-wins).
        let d = Duration::from_secs(30);
        let some_out = e.step(Input::ArmAbsorb { sub: sid, duration: Some(d) }, now);
        assert_eq!(
            e.profiles.get(pid).unwrap().absorb_window(),
            Some(&specter_core::AbsorbWindow {
                expiry: now + d,
                mode: specter_core::AbsorbMode::PersistUntil,
            }),
            "Some(d) ⇒ (now + d, PersistUntil)",
        );
        assert!(
            some_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::AbsorbArmed { profile, mode: specter_core::AbsorbMode::PersistUntil }
                    if *profile == pid,
            )),
            "Some(d) arm emits AbsorbArmed{{PersistUntil}}",
        );
    }

    /// A chain verdict reconciles whatever its Profile holds: the shape pre-check runs ahead of the
    /// fold override, so a burst born fold-latched on a chain Profile folds nothing and the pass
    /// mints. No input arms a chain Profile — an absorb addressed to a template arms its matches'
    /// Profiles — so the window is armed here through the core edge.
    #[test]
    fn absorb_window_is_inert_for_discovery() {
        let mut e = Engine::new();
        let data = crate::testkit::pre_place_dir(&mut e, &["data"]);
        let now = Instant::now();
        let (sid, pid) = crate::testkit::attach_discovery(&mut e, "disc", "/data/*", now);
        let t1 =
            crate::testkit::seed_to_idle(&mut e, pid, &specter_core::testkit::dir_snap(&[]), now);
        e.profiles
            .get_mut(pid)
            .unwrap()
            .arm_absorb(t1 + Duration::from_mins(1), specter_core::AbsorbMode::PersistUntil);

        let _ = e.step(
            Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            t1,
        );
        assert!(
            e.profiles.get(pid).unwrap().state().burst_fold_latched(),
            "premise: the burst is born fold-latched under the window",
        );
        // `x`, seen for the first time, reopens the pass; the read a `DISCOVERY_SETTLE` on mints it.
        let verified = crate::testkit::conclude_with(
            &mut e,
            pid,
            || proven(specter_core::testkit::dir_snap(&[("x", EntryKind::Dir, 1)])),
            t1,
        );
        assert_eq!(e.subs.minted(sid).len(), 1, "the pass mints under the window");
        assert!(
            !verified
                .out
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::QuiescenceAbsorbed { .. })),
            "a chain verdict folds nothing",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    // ---------- Property tests ----------

    mod props {
        use super::*;
        use proptest::prelude::*;

        /// Each property generates a sequence of opaque "actions" for the engine to dispatch, then
        /// asserts a global invariant. We don't generate random `ResourceIds` — the resource always
        /// exists from a fresh attach.
        #[derive(Clone, Debug)]
        enum Action {
            FsEvent(FsEvent),
            AdvanceTime(u32), // ms to advance
            Probe,            // accept whatever probe is in flight, return Ok
            ProbeVanished,
            ProbeFailed(i32),
            EffectComplete,
        }

        fn arb_fsevent() -> impl Strategy<Value = FsEvent> {
            prop_oneof![
                Just(FsEvent::Changed(ClassSet::CONTENT)),
                Just(FsEvent::Changed(ClassSet::STRUCTURE)),
                Just(FsEvent::Gone(Departure::Removed)),
                Just(FsEvent::Gone(Departure::Renamed)),
            ]
        }

        fn arb_action() -> impl Strategy<Value = Action> {
            prop_oneof![
                arb_fsevent().prop_map(Action::FsEvent),
                (1u32..200).prop_map(Action::AdvanceTime),
                Just(Action::Probe),
                Just(Action::ProbeVanished),
                (1i32..5).prop_map(Action::ProbeFailed),
                Just(Action::EffectComplete),
            ]
        }

        /// What the engine last emitted that an action answers: the probe a `Probe*` action responds
        /// to, and the Effect an `EffectComplete` completes.
        #[derive(Debug, Default)]
        struct Last {
            probe: Option<specter_core::ProbeCorrelation>,
            effect: Option<Effect>,
        }

        /// Apply `action` to a freshly-attached single-Profile engine; collect the `StepOutput` from
        /// each step, and note in `last` what it emitted for the next action to answer.
        fn run_action(
            e: &mut Engine, sid: specter_core::SubId, r: ResourceId, action: Action,
            t: &mut Instant, last: &mut Last,
        ) -> StepOutput {
            let pid = e.subs.get(sid).unwrap().profile();
            let out = match action {
                Action::FsEvent(event) => e.step(Input::FsEvent { resource: r, event }, *t),
                Action::AdvanceTime(ms) => {
                    *t += Duration::from_millis(u64::from(ms));
                    let mut combined = StepOutput::default();
                    while let Some(entry) = e.pop_expired(*t) {
                        let s = e.step(
                            Input::TimerExpired {
                                profile: entry.profile,
                                kind: entry.kind,
                                id: entry.id,
                            },
                            *t,
                        );
                        for c in s.probe_ops().iter().filter_map(|op| match op {
                            ProbeOp::Probe { request } => Some(request.correlation()),
                            _ => None,
                        }) {
                            last.probe = Some(c);
                        }
                        combined.extend([s]);
                    }
                    combined
                }
                Action::Probe => {
                    let snap = dir_tree_snap(vec![]);
                    let corr = last.probe.unwrap_or_default();
                    e.step(
                        Input::ProbeResponse(ProbeResponse {
                            owner: pid,
                            correlation: corr,
                            outcome: ProbeOutcome::SubtreeProven {
                                snapshot: snap,
                                authority: ProofAuthority::Authoritative,
                            },
                        }),
                        *t,
                    )
                }
                Action::ProbeVanished => {
                    let corr = last.probe.unwrap_or_default();
                    e.step(
                        Input::ProbeResponse(ProbeResponse {
                            owner: pid,
                            correlation: corr,
                            outcome: ProbeOutcome::Vanished,
                        }),
                        *t,
                    )
                }
                Action::ProbeFailed(errno) => {
                    let corr = last.probe.unwrap_or_default();
                    e.step(
                        Input::ProbeResponse(ProbeResponse {
                            owner: pid,
                            correlation: corr,
                            outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno }),
                        }),
                        *t,
                    )
                }
                Action::EffectComplete => {
                    let completion = match &last.effect {
                        Some(effect) => EffectCompletion::of(effect, EffectOutcome::Ok),
                        // Nothing fired yet: a completion no run awaits.
                        None => EffectCompletion {
                            key: EffectKey::Subtree { sub: sid, profile: pid },
                            correlation: CorrelationId::default(),
                            outcome: EffectOutcome::Ok,
                        },
                    };
                    e.step(Input::EffectComplete(completion), *t)
                }
            };

            for c in out.probe_ops().iter().filter_map(|op| match op {
                ProbeOp::Probe { request } => Some(request.correlation()),
                _ => None,
            }) {
                last.probe = Some(c);
            }
            if let Some(effect) = out.effects().last() {
                last.effect = Some(effect.clone());
            }

            out
        }

        fn fresh_engine_with_sub() -> (Engine, specter_core::SubId, ResourceId, Instant, Last) {
            let mut e = Engine::new();
            let r = e.tree.ensure_root("anchor", ResourceRole::User);
            e.tree.set_kind(r, ResourceKind::Dir);
            let now = Instant::now();
            let req = SubAttachRequest::for_anchor(
                "test".into(),
                SubAttachAnchor::Resource(r),
                SubtreeScan::builder().build(),
                MAX_SETTLE,
                SETTLE,
                empty_program(),
                EffectScope::SubtreeRoot,
                NO_EVENTS,
            );
            let out = e.step(Input::AttachSub(req), now);
            let sid =
                specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
            let probe = out.probe_ops().iter().find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request.correlation()),
                _ => None,
            });
            (e, sid, r, now, Last { probe, effect: None })
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 64,
                ..ProptestConfig::default()
            })]

            /// Every StepOutput is sorted canonically. Run a random sequence of inputs and verify
            /// after each step.
            #[test]
            fn prop_step_output_sorted_after_every_step(
                actions in prop::collection::vec(arb_action(), 0..16),
            ) {
                let (mut e, sid, r, mut t, mut last) =
                    fresh_engine_with_sub();

                for action in actions {
                    let out = run_action(&mut e, sid, r, action, &mut t, &mut last);

                    // watch_ops sorted by ResourceId.
                    let watch_keys: Vec<_> = out
                        .watch_ops
                        .iter()
                        .map(WatchOp::resource)
                        .collect();
                    let mut sorted = watch_keys.clone();
                    sorted.sort();
                    prop_assert_eq!(watch_keys, sorted);

                    // probe_ops sorted by ProfileId.
                    let probe_keys: Vec<_> = out
                        .probe_ops()
                        .iter()
                        .map(ProbeOp::owner)
                        .collect();
                    let mut sorted_p = probe_keys.clone();
                    sorted_p.sort();
                    prop_assert_eq!(probe_keys, sorted_p);
                }
                let _ = e.cancel_all_in_flight_probes();
            }

            /// I5: at most one outstanding ProbeRequest per Profile. Track outstanding probes via
            /// emit/cancel/respond; assert ≤ 1.
            #[test]
            fn prop_at_most_one_outstanding_probe(
                actions in prop::collection::vec(arb_action(), 0..16),
            ) {
                let (mut e, sid, r, mut t, mut last) =
                    fresh_engine_with_sub();
                let pid = e.subs.get(sid).unwrap().profile();

                // attach_sub's Seed reads at its birth: its probe is outstanding before any action.
                let mut outstanding = u32::from(last.probe.is_some());

                for action in actions {
                    let was_probe = matches!(
                        action,
                        Action::Probe | Action::ProbeVanished | Action::ProbeFailed(_)
                    );
                    let out = run_action(&mut e, sid, r, action, &mut t, &mut last);

                    // Each Probe op increments; each Cancel and each accepted ProbeResponse
                    // decrements. (We treat "any Probe op emitted" as +1 and "any Cancel emitted"
                    // as -1; the test doesn't care about the difference, only that the running count
                    // stays ≤ 1.)
                    let probes_emitted = out
                        .probe_ops()
                        .iter()
                        .filter(|op| matches!(op, ProbeOp::Probe { .. }))
                        .count();
                    let cancels_emitted = out
                        .probe_ops()
                        .iter()
                        .filter(|op| matches!(op, ProbeOp::Cancel { .. }))
                        .count();

                    outstanding = outstanding
                        .saturating_add(u32::try_from(probes_emitted).unwrap_or(0))
                        .saturating_sub(u32::try_from(cancels_emitted).unwrap_or(0));

                    // If a ProbeResponse action was injected and didn't cause a stale-diagnostic,
                    // the outstanding probe is consumed.
                    if was_probe {
                        let stale = out.diagnostics.iter().any(|d| {
                            matches!(d, Diagnostic::StaleProbeResponse { .. })
                        });
                        if !stale {
                            outstanding = outstanding.saturating_sub(1);
                        }
                    }

                    prop_assert!(
                        outstanding <= 1,
                        "I5: outstanding probes per profile = {} > 1",
                        outstanding,
                    );

                    // Slot-discipline I5: at most one outstanding probe per Profile, expressed as a
                    // single state-resident probe slot reachable via `pid`. `pending_probe_for`
                    // returns `Option<ProbeCorrelation>` so `<= 1` is trivially true; the assertion
                    // is a regression guard against a future widening of the per-owner slot shape.
                    let probing_count =
                        u32::from(e.pending_probe_for(pid).is_some());
                    prop_assert!(
                        probing_count <= 1,
                        "I5 representability: a Profile's single state-resident ProbeSlot \
                         carries at most one in-flight probe",
                    );
                }
                let _ = e.cancel_all_in_flight_probes();
            }

            /// `prop_seed_burst_without_activity_emits_no_effects`: from a fresh attach with **no
            /// FsEvents witnessed**, the Seed-burst's eventual ProbeResponse path never produces an
            /// Effect: a first read is the baseline, and a lost or failed read runs nothing.
            #[test]
            fn prop_seed_burst_without_activity_emits_no_effects(
                seed_outcome in prop_oneof![
                    Just(0),  // Ok
                    Just(1),  // Vanished
                    Just(2),  // Failed
                ],
            ) {
                let (mut e, sid, _r, now, _last) =
                    fresh_engine_with_sub();
                let pid = e.subs.get(sid).unwrap().profile();
                // The Seed's read at its birth is in flight; answer it with the random outcome.
                assert_seed_verifying(&e);
                let corr = e
                    .pending_probe_for(pid)
                    .expect("a Seed's read in flight from its birth");
                let outcome = match seed_outcome {
                    0 => ProbeOutcome::SubtreeProven {
                        snapshot: dir_tree_snap(vec![]),
                        authority: ProofAuthority::Authoritative,
                    },
                    1 => ProbeOutcome::Vanished,
                    _ => ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
                };
                let out = e.step(
                    Input::ProbeResponse(ProbeResponse { owner: pid,
                        correlation: corr,
                        outcome,
                    }),
                    now + SETTLE,
                );
                prop_assert!(
                    out.effects().is_empty(),
                    "a fresh Seed that witnessed no activity emits no Effects"
                );
            }

            /// `prop_single_profile_never_has_holding_descendant` — the derived I4 floor. A
            /// single-Profile engine has no covered descendant, so the fresh reconfirm query that
            /// gates `Engine::conclude`'s run (`coverage::has_holding_descendant`) must stay false
            /// after *any* input sequence. This also pins the query's self-exclusion: the lone
            /// Profile is the ancestor under test and must never count itself, through every burst
            /// phase the random actions drive it into.
            #[test]
            fn prop_single_profile_never_has_holding_descendant(
                actions in prop::collection::vec(arb_action(), 0..16),
            ) {
                let (mut e, sid, r, mut t, mut last) =
                    fresh_engine_with_sub();
                let pid = e.subs.get(sid).unwrap().profile();
                for action in actions {
                    let _ = run_action(&mut e, sid, r, action, &mut t, &mut last);
                    if e.profiles.get(pid).is_some() {
                        prop_assert!(!crate::coverage::has_holding_descendant(
                            &e.tree,
                            &e.profiles,
                            pid,
                            &mut std::path::PathBuf::new(),
                        ));
                    }
                }
                let _ = e.cancel_all_in_flight_probes();
            }

            /// `prop_step_is_total` — for any input sequence on a fresh engine, no panic in release.
            /// Implicit by reaching this assertion. Keep as a smoke test for the random-input fuzzer.
            #[test]
            fn prop_step_is_total(
                actions in prop::collection::vec(arb_action(), 0..32),
            ) {
                let (mut e, sid, r, mut t, mut last) =
                    fresh_engine_with_sub();
                for action in actions {
                    let _ = run_action(&mut e, sid, r, action, &mut t, &mut last);
                }
                prop_assert!(true);
                let _ = e.cancel_all_in_flight_probes();
            }
        }
    }
}
