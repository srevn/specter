//! Per-input dispatch handlers.
//!
//! Each `on_*` method handles one [`specter_core::Input`] variant for one Profile. Logic that fits
//! in one row of the transition table stays inline; logic shared across rows (e.g., emit Effects on
//! Standard stable verdict) is factored into private helpers within this module.

use crate::Engine;
use crate::coverage::CoverageClass;
use crate::engine::is_timer_referenced;
use crate::graft::{Committed, Over, graft};
use crate::probe::{DescentOutcome, ProfileProbeRoute, ProofOutcome, WalkerContractViolation};
use crate::watch::reask_watch;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    AbsorbMode, ActiveBurst, AwaitVerdict, BurstFinish, BurstIntent, ClassSet, CorrelationId,
    Deadline, DedupKey, Denial, DescentRemaining, DescentWitness, DetachReason, Diagnostic,
    EffectCompletion, EffectOutcome, FsEvent, NonEmptyPathSet, Noted, OverflowScope, Owed, PathSet,
    PostFirePhase, PreFirePhase, ProbeFailure, ProbeResponse, Profile, ProfileId, ProfileState,
    ProofAuthority, QuiescenceVerdict, Reach, Reopened, ResourceId, ResourceKind, StableReason,
    StepOutput, SubId, SubRegistryDiff, TimerId, TimerKind, TreeSnapshot, Unsettled, diff_leaf,
    quiescence_verdict, reopens,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Consecutive-surprise floor at which a forced conclusion upgrades from the generic despite-change
/// diagnostic to [`Diagnostic::ChangeOutsideEventMask`], held against the commits that reopened the
/// window by a surprise since the burst's last event, the forced one among them. Below the floor
/// the change keeps its generic story — one or two near-deadline surprises are consistent with a
/// slow writer the deadline happened to catch mid-flight. At the floor, repeated settle windows that
/// were each event-silent (any in-mask event zeroes the count) yet each found the tree moved witness
/// motion the `events` mask structurally cannot see. Three is the smallest count a single write
/// straddling two adjacent samples cannot produce, and small enough to be reachable within a typical
/// `settle : max_settle` ratio before the deadline.
pub(crate) const CHANGE_OUTSIDE_MASK_RETRY_FLOOR: u32 = 3;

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
    ///    - A departure at the anchor is the anchor's loss, whatever its mask
    ///      ([`Self::finalize_anchor_lost_and_descend`]) — uniform across static, mixed, and minted
    ///      Profiles.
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

            // An anchor's departure is its loss, which no mask opts out of.
            if is_anchor && matches!(event, FsEvent::Gone(_)) {
                self.finalize_anchor_lost_and_descend(profile_id, out);
                continue;
            }

            // An event whose classes the Profile's `events` hold none of drops here, before
            // `drive_burst` tells the pre-fire or post-fire burst — at the anchor as below it: a
            // slot two claims share reports the classes either registered.
            if !profile_events.intersects(classes) {
                out.diagnostics.push(Diagnostic::EventClassDropped {
                    resource,
                    event,
                    profile: profile_id,
                });
                continue;
            }

            // Proof-relevance guard: of a boundary — a directory the shape lists but does not descend
            // into; never the anchor, which is Interior — the proof object folds only its identity,
            // where its parent lists it, so no change at one can move it. Such a change drops before
            // `drive_burst`: it neither opens a burst, which could only conclude on its baseline,
            // nor extends one. A departure moves that identity, and drives: a discovery terminus's
            // deletion drives the discovery burst beside its parent chain directory's own STRUCTURE
            // event.
            if matches!(event, FsEvent::Changed(_)) && matches!(class, CoverageClass::Boundary) {
                out.diagnostics.push(Diagnostic::EventOutsideProofObject {
                    resource,
                    event,
                    profile: profile_id,
                });
                continue;
            }

            // A change that passes the filter, or a covered descendant's departure, drives the burst;
            // the next probe response reconciles a departed slot through the diff-against-prior pass.
            if self.drive_burst(profile_id, &noted, now, out) == Driven::Folded {
                out.diagnostics.push(Diagnostic::EventAbsorbedByFireTail {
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
        self.enter_anchor_recovery_descent(profile_id, parent, DescentWitness::Unobserved, out);
    }

    /// Shared single-segment descent entry for anchor recovery: the anchor's segment becomes the
    /// sole remaining component and `parent` the descent prefix. Both recovery producers funnel here
    /// — the park exit ([`Self::start_pending_recovery`]: parent / anchor-slot event, overflow,
    /// re-attach — unwitnessed) and the observed-loss wrapper
    /// ([`Self::finalize_anchor_lost_and_descend`], witnessed) — differing only in the latch's birth
    /// value.
    ///
    /// The early returns are structural no-recovery cases, not races: a reaped Profile has nothing
    /// to recover, and an anchor with no segment name (the FS root) has no parent to descend from.
    fn enter_anchor_recovery_descent(
        &mut self, profile_id: ProfileId, parent: ResourceId, witness: DescentWitness,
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
        self.enter_pending_descent(profile_id, parent, remaining, witness, out);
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
    /// the route-appropriate recovery — the burst recovery finishes the burst to Idle
    /// (anchor/baseline survive; a walker defect is not an anchor-identity change), the descent
    /// recovery abandons the descent prefix — each emitting one honest `WalkerContractViolated` and
    /// self-healing on the next `FsEvent`. The match is total over `ProfileProbeRoute`'s three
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
            ProfileProbeRoute::Verifying { intent, reach, target, sent } => {
                match ProofOutcome::try_from(response.outcome) {
                    Ok(proof) => {
                        self.dispatch_burst_outcome(
                            profile_id, intent, reach, target, sent, proof, now, out,
                        );
                    }
                    Err(WalkerContractViolation) => {
                        self.walker_contract_violated_burst(profile_id, out);
                    }
                }
            }

            ProfileProbeRoute::Rebasing { forced, target } => {
                match ProofOutcome::try_from(response.outcome) {
                    // Same certifier as the Verifying choke; the rebase then reads the certificate
                    // against its ceiling itself. `Vanished` / `Failed` route to the rebase-specific
                    // cleanup; `Degraded` was already resolved inside the certifier.
                    Ok(proof) => {
                        match self
                            .certify_probe_response(profile_id, target, proof, forced, now, out)
                        {
                            CertifiedResponse::Read(_) => {
                                self.dispatch_rebase_read(profile_id, forced, now, out);
                            }
                            CertifiedResponse::Unread(denied) => {
                                self.dispatch_rebase_unread(profile_id, &denied, forced, now, out);
                            }
                            CertifiedResponse::Vanished => {
                                self.dispatch_rebase_vanished(profile_id, out);
                            }
                            CertifiedResponse::Failed(failure) => {
                                self.dispatch_rebase_failed(profile_id, failure, forced, now, out);
                            }
                            CertifiedResponse::Degraded => {}
                        }
                    }
                    Err(WalkerContractViolation) => {
                        self.walker_contract_violated_burst(profile_id, out);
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
    /// [`Diagnostic::WalkerContractViolated`] and routes through [`Self::finish_burst_to_idle`] —
    /// **not** [`Self::finalize_anchor_lost`]: a walker defect is not an anchor-identity change, so
    /// the anchor watch and the prior baseline / current are preserved. The probe slot was disarmed
    /// by `take_owner_probe` before dispatch, so `finish_burst_to_idle`'s cancel-first precondition
    /// holds (this is the tested post-disarm path), and the helper accepts both `PreFire(Verifying)`
    /// and `PostFire(Rebasing)` carriers. Self-healing: the next `FsEvent` opens a fresh burst.
    fn walker_contract_violated_burst(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        debug_assert!(
            false,
            "walker contract violated: a Verifying/Rebasing (proof) probe received \
             a non-proof outcome (SegmentObserved) — a structural answer is not a \
             quiescence observation (owner = {profile_id:?})",
        );
        out.diagnostics.push(Diagnostic::WalkerContractViolated { owner: profile_id });
        self.finish_burst_to_idle(profile_id, out);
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
    ///   makes the `last` — a closing read's at a reached deadline, a rebase's at its ceiling — goes
    ///   on over what was read: [`Engine::narrate_denied`] names each directory it went on without,
    ///   and the certificate lowers to `Authoritative`. A [`Denial::Hole`] shape's stays unread.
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
        // nothing, so nothing is concluded over it: the burst parks what it was told, for the next
        // to re-prove.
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
                self.finish_verdict_terminal(
                    profile_id,
                    EvidenceDisposition::ParkResidue,
                    now,
                    out,
                );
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
            return Some(Reopened { by: Unsettled::Event, owed: PathSet::new() });
        };
        reopens(
            &committed.diff,
            &base,
            prior,
            &committed.answer,
            [covers, &pre.named],
            &pre.owed,
            p.config().quiescence_witness_classes(),
        )
    }

    /// The single Verifying-phase choke: certify the response through
    /// [`Self::certify_probe_response`], then hand it to the pre-fire consequence of what it is.
    /// The certifier owns the lower→kind-check→commit spine (shared with the Rebase arm); this
    /// routine owns only the pre-fire consequence. `reach` is which read the walk is, `target` where
    /// it was rooted and `sent` when, all read off its `Verifying` phase by the gate. Only a closing
    /// read's answer is ever the burst's last, so only its answer is lowered at the bound.
    ///
    /// `Read` ⇒ [`Self::dispatch_pre_fire_read`], `Unread` ⇒ [`Self::dispatch_pre_fire_unread`],
    /// one router each for both intents (`intent` only selects the consequence split and labels the
    /// diagnostics). `Vanished` / `Failed` ⇒ their pre-fire cleanups, which part a root below the
    /// anchor from the anchor itself (the Rebase arm maps the same variants to its own). `Degraded`
    /// ⇒ nothing: the certifier already resolved the terminal.
    fn dispatch_burst_outcome(
        &mut self, profile_id: ProfileId, intent: BurstIntent, reach: Reach, target: ResourceId,
        sent: Instant, proof: ProofOutcome, now: Instant, out: &mut StepOutput,
    ) {
        let last = reach == Reach::Close && self.deadline_reached(profile_id);
        match self.certify_probe_response(profile_id, target, proof, last, now, out) {
            CertifiedResponse::Read(reopened) => {
                self.dispatch_pre_fire_read(profile_id, reopened, reach, sent, intent, now, out);
            }
            CertifiedResponse::Unread(denied) => {
                self.dispatch_pre_fire_unread(profile_id, denied, reach, sent, intent, now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_pre_fire_vanished(profile_id, target, intent, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_pre_fire_failed(
                    profile_id, target, reach, sent, intent, failure, now, out,
                );
            }
            CertifiedResponse::Degraded => {}
        }
    }

    /// Commit `answer`, a walk's answer at `target` that read all it was sent for, to `profile_id`'s
    /// view: a directory's through [`graft`], which brings the claims under `target` to it; a file
    /// anchor's leaf in place ([`specter_core::Profile::install_file_current`]), its diff of the
    /// two leaves, or of the leaf alone where the view held none. Returns what it committed; `None`
    /// where the splice could not reach `target`, which changes nothing.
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
                Some(Committed { diff, over, answer: TreeSnapshot::File(leaf) })
            }
        }
    }

    /// Dispatch a [`specter_core::Input::TimerExpired`].
    ///
    /// `kind` tells us which transition this timer drives — a resting pre-fire burst's next read,
    /// burst-deadline expiry, gate-deadline expiry (actuator-hang recovery), or the post-fire rebase
    /// loop's spacing / ceiling. The `id` epoch survives the validation re-check that
    /// [`is_timer_referenced`] performs against the live burst slot for that `kind`; `pop_expired`
    /// already ran the same check before `step` was called, so the production path runs it twice
    /// (cheap), and any direct `step(Input::TimerExpired)` from a test or fuzzer falls through the
    /// same gate.
    ///
    /// `now` flows through to every handler that reads or schedules a follow-up:
    /// [`Engine::on_settle_expired`] and [`Engine::handle_burst_deadline`] (the read they send),
    /// [`Engine::handle_post_fire_settle_expired`]'s reschedule fork,
    /// [`Engine::handle_gate_deadline`] (drives `Awaiting → Rebasing` skip), and
    /// [`Engine::handle_rebase_ceiling`] (latches the ceiling and drives `Settling → Rebasing` now
    /// if no probe is in flight).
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
            TimerKind::AwaitGateDeadline => self.handle_gate_deadline(profile, out),
            TimerKind::PostFireSettle => self.handle_post_fire_settle_expired(profile, now, out),
            TimerKind::RebaseCeiling => self.handle_rebase_ceiling(profile, out),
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
    /// The Profile is resolved from the completion's key ([`DedupKey::profile`] is O(1)); the Sub
    /// registry is consulted only for the late-completion diagnostic.
    ///
    /// What a completion its run counts failed joins what the run failed
    /// ([`specter_core::PostFireBurst::failed`]), over which the baseline does not move: nothing
    /// where its Effect exited Ok, the whole subtree where a subtree Effect failed, and a failed
    /// per-file Effect's file, the path of the slot its key names.
    ///
    /// Two passes for borrow shapes (single-threaded `step` ⇒ no change between them): pass 1
    /// resolves the route (read borrow), pass 2 applies the completion (`&mut`). The awaited run
    /// owns its count and its zero-edge ([`specter_core::Profile::note_effect_completion`]); this
    /// only routes the verdict:
    /// - `LastReached` ⇒ route on [`BurstFinish`]: `ReturnToIdle` → move the baseline over the run's
    ///   input, but for what failed ([`Engine::rebase_baseline`]), so a rebase that cannot read
    ///   leaves that input consumed; then arm the rebase-loop ceiling at the `Awaiting → Rebasing`
    ///   edge ([`Engine::arm_rebase_loop_ceiling`], scheduled at `now + max_settle`), and
    ///   [`Engine::transition_to_rebasing`] to probe the post-command tree immediately — probe-first,
    ///   no driving FS event to debounce (the Cold-Seed invariant); `Reap` → `finish_burst_to_idle`.
    /// - `Decremented` ⇒ stay Awaiting.
    /// - else (no Awaiting, or a run that did not emit this Effect) ⇒ a completion no run awaits:
    ///   `EffectCompleteForUnknownSub` / `EffectCompleteOutsideAwaiting`.
    ///
    /// `now` is the wall-clock instant of this completion — the actual `Awaiting → Rebasing` edge.
    /// The ceiling timer's deadline (`now + max_settle`) anchors on it; the immediate rebase probe
    /// itself needs no `now` (the `WholeSubtree` walk reckons from its response, not from a window
    /// deadline).
    pub(crate) fn on_effect_complete(
        &mut self, completion: EffectCompletion, now: Instant, out: &mut StepOutput,
    ) {
        let EffectCompletion { key, correlation, outcome } = completion;
        // The Sub registry is consulted only for the unknown-Sub diagnostic: a Sub detached
        // mid-Awaiting (the reap-pending case) is gone from the registry by the time its Effects'
        // completions arrive, but the Profile is still alive and waiting for its run to drain — we
        // must NOT short-circuit here, or the run would never end.
        let profile_id = key.profile();

        // Pass 1 (read borrow): route only. Capture the `Copy` `BurstFinish` here — a Sub detaching
        // mid-Awaiting flips it via `mark_active_for_reap`, so the captured value is post-flip;
        // capturing keeps pass 2 a single `&mut` borrow.
        let route = match self.profiles.get(profile_id).map(specter_core::Profile::state) {
            Some(ProfileState::Active(ActiveBurst::PostFire(post), finish)) => match &post.phase {
                PostFirePhase::Awaiting { .. } => CompletionRoute::CountDown(*finish),
                // The run ended at the `Awaiting → Rebasing` edge; a completion arriving anywhere
                // in the rebase loop (an in-flight Rebasing probe, or the Settling wait before a
                // read again) is one no run awaits.
                PostFirePhase::Rebasing(_) | PostFirePhase::Settling { .. } => {
                    CompletionRoute::Diagnose
                }
            },
            // PreFire phases (Batching / Verifying / Draining), Idle, Pending, stale Profile (None):
            // no run awaits it.
            _ => CompletionRoute::Diagnose,
        };

        // Pass 2 (`&mut` borrow): the run owns the count and the zero-edge; this dispatcher only
        // routes the verdict.
        match route {
            CompletionRoute::CountDown(finish) => {
                let failed = match (outcome, key) {
                    (EffectOutcome::Ok, _) => Owed::default(),
                    (EffectOutcome::Failed(_), DedupKey::Subtree { .. }) => Owed::Whole,
                    // A slot another watch's release reaped while the run was in flight resolves no
                    // path: the whole subtree, so the baseline moves less, never more.
                    (EffectOutcome::Failed(_), DedupKey::PerFile { resource, .. }) => self
                        .tree
                        .path_of(resource)
                        .map_or(Owed::Whole, |file| Owed::Paths(std::iter::once(file).collect())),
                };
                match self
                    .profiles
                    .get_mut(profile_id)
                    .map(|profile| profile.note_effect_completion(correlation, failed))
                {
                    Some(AwaitVerdict::Decremented) => {}
                    Some(AwaitVerdict::LastReached) => match finish {
                        BurstFinish::ReturnToIdle => {
                            // `Awaiting` commits nothing, so the view is still the tree the fire
                            // was decided on. No driving FS event — the command's own writes were
                            // absorbed during Awaiting and the WholeSubtree rebase re-observes them
                            // regardless, so go probe-first (the Cold-Seed invariant). Arm the loop
                            // ceiling at its start (the sole natural arming site), then drive the
                            // rebase now. NOT reach_rebase_loop_ceiling — that is the gate-deadline
                            // forced variant; on the natural path a rebase that could not read waits
                            // and reads again.
                            self.rebase_baseline(profile_id);
                            self.arm_rebase_loop_ceiling(profile_id, now);
                            self.transition_to_rebasing(profile_id, out);
                        }
                        // No Subs left to rebase for; finish_burst_to_idle runs the burst-end
                        // Draining-sweep reconfirm then the deferred reap (a direct reap_profile
                        // would skip the sweep).
                        BurstFinish::Reap { .. } => self.finish_burst_to_idle(profile_id, out),
                    },
                    // An Effect the awaited run did not emit: an earlier run's, the Profile having
                    // fired again since.
                    Some(AwaitVerdict::Unawaited) | None => {
                        self.diagnose_late_completion(key, correlation, out);
                    }
                }
            }
            CompletionRoute::Diagnose => self.diagnose_late_completion(key, correlation, out),
        }
    }

    /// Diagnostic for a completion no run awaits. Unknown Sub (detached + reaped) → Sub-keyed
    /// [`Diagnostic::EffectCompleteForUnknownSub`]; still-registered → Profile-keyed
    /// [`Diagnostic::EffectCompleteOutsideAwaiting`], naming the Effect.
    fn diagnose_late_completion(
        &self, key: DedupKey, correlation: CorrelationId, out: &mut StepOutput,
    ) {
        let sub = key.sub();
        out.diagnostics.push(match self.subs.get(sub) {
            None => Diagnostic::EffectCompleteForUnknownSub { sub },
            Some(held) => Diagnostic::EffectCompleteOutsideAwaiting {
                sub,
                profile: key.profile(),
                correlation,
                minted_by: held.minted_by(),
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
    /// takes its route ([`Self::on_watch_response`]). No Profile in scope stands on its view after
    /// it: a draining burst is owed the whole subtree, and every other is reseeded, so a whole read
    /// re-establishes its baseline against the disk and runs drift detection. Active-mode drift
    /// (`baseline.hash() != current.hash()`) fires once for every SubtreeRoot Sub on the Profile
    /// that has fired, then rebases.
    ///
    /// # Per-Profile dispatch
    ///
    /// - **`Idle`** — [`Engine::start_seed_burst`], whose read at its birth is the whole subtree;
    ///   its answer rebases or fires on drift.
    /// - **`Active(_)`, draining** — kept: it has concluded, and holds its fire back until its
    ///   covered descendants settle. The overflow owes it the whole subtree
    ///   ([`Engine::owe_whole_subtree`]), so the closing read its release takes is a whole read.
    /// - **`Active(_)`, any other** — its walk in flight disarmed, the burst is finished
    ///   ([`Engine::finish_burst_to_idle`], whose sweep may release a draining ancestor) and a Seed
    ///   started over it: what the burst was told and owes is discarded, and the Seed's whole read
    ///   reads the post-overflow tree. `reap_pending` Profiles reaped inside `finish_burst_to_idle`
    ///   skip the seed (no Profile to seed).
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

        // The in-scope Profiles, taken before any mutation: the reseed below moves Profiles through
        // Idle and back into a Seed, and a fresh `iter()` mid-loop would see them half moved.
        //
        // A draining burst is kept, not reseeded: it has concluded, and a Seed over it would discard
        // the fire it holds back until its covered descendants settle. Its closing read is coming,
        // and is owed the whole subtree. The two sets part here, not by a phase guard in the loop:
        // a prior iteration's `finish_burst_to_idle` sweep can release a draining ancestor to
        // `Batching`, on a timer already due, before the loop reaches it, and the loop would then
        // reseed it over the read that timer takes.
        let draining: SmallVec<[ProfileId; 2]> = self
            .profiles
            .iter()
            .filter(|(_, p)| in_scope(p.resource()) && p.state().is_draining())
            .map(|(pid, _)| pid)
            .collect();
        let profiles_to_reseed: SmallVec<[ProfileId; 8]> = self
            .profiles
            .iter()
            .filter(|(_, p)| in_scope(p.resource()) && !p.state().is_draining())
            .map(|(pid, _)| pid)
            .collect();

        for r in bound {
            reask_watch(&mut self.tree, r, out);
        }
        for pid in draining {
            self.owe_whole_subtree(pid);
        }
        for pid in profiles_to_reseed {
            // The Profile may have been reaped between snapshot and this iteration via a prior
            // iteration's `finish_burst_to_idle` (a `reap_pending` Profile reaps when its burst
            // transitions to Idle). Stale id ⇒ skip.
            let Some(p) = self.profiles.get(pid) else {
                continue;
            };
            match p.state() {
                ProfileState::Idle => {
                    self.start_seed_burst(pid, None, now, out);
                }
                ProfileState::Active(_, finish) => {
                    // Overflow on an Active burst is reseed-XOR-reap, not a pure teardown. The
                    // in-flight probe's wire `Cancel` is a syscall-skip optimization only —
                    // `on_profile_probe_response`'s staleness gate is the sole correctness authority
                    // for a late response; the `Cancel` merely spares a not-yet-dequeued worker a
                    // wasted recursive walk. Whether it is needed turns on whether a superseding
                    // `submit` follows in THIS step:
                    //
                    //  reseed (will_reap == false): finish_burst_to_idle returns the Profile to Idle,
                    //  then start_seed_burst emits a fresh Probe{P,C2}. The sensor's per-owner
                    //  expectation map is a last-writer-wins upsert keyed by owner, so submit(P,C2)
                    //  alone supersedes C1: a not-yet-dequeued C1 worker self-skips on expected[P]
                    //  != C1. A wire Cancel{P} here would be strictly redundant AND the only
                    //  same-owner Cancel+Probe pair the engine can emit — so disarm the engine slot
                    //  only (take_owner_probe, no wire op), exactly as the response path does.
                    //
                    //  reap (will_reap == true): finish_burst_to_idle reaps the Profile and
                    //  start_seed_burst then no-ops (require_idle finds it detached). No superseding
                    //  submit follows, so the worker would run a full doomed walk — emit the wire
                    //  Cancel via cancel_owner_probe, the same syscall-skip the pure-teardown sites
                    //  rely on.
                    //
                    // The disarm MUST precede finish_burst_to_idle: that helper swaps the Profile
                    // to Idle and destructures the prior burst, so an armed Verifying/Rebasing slot
                    // would reach drop *there* and trip ProbeSlot's tripwire — before
                    // finish_burst_to_idle's own deferred reap_profile, whose cancel_owner_probe
                    // would by then see an already-Idle Profile (too late). This pre-finish disarm
                    // is the only consume that reaches the slot in time; it is not redundant with
                    // reap_profile's own.
                    //
                    // A Seed in `Batching` (or any burst in Batching/Draining/Awaiting) holds no
                    // probe slot — the slot lives on the Verifying/Rebasing phase variant. Both
                    // take_owner_probe and cancel_owner_probe are idempotent no-ops there, so the
                    // disarm above is harmless on a slot-less burst and the only states it does real
                    // work on are exactly the slot-bearing ones the tripwire argument covers.
                    //
                    // `will_reap` is read off the matched `finish` (BurstFinish is Copy) before any
                    // &mut self call, so NLL ends the &Profile borrow here — the shape
                    // handle_gate_deadline already compiles.
                    let will_reap = matches!(finish, BurstFinish::Reap { .. });
                    if will_reap {
                        self.cancel_owner_probe(pid, out);
                    } else {
                        let _ = self.take_owner_probe(pid);
                    }
                    self.finish_burst_to_idle(pid, out);
                    self.start_seed_burst(pid, None, now, out);
                }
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

    /// Note what `noted` says for `profile_id`'s next read, as what the Profile is doing takes it:
    /// at rest a burst opens on it — over a view, a Standard burst resting for its first read; with
    /// none (a first read that could not read), a Seed reading whole at its birth; pre-fire `Active`
    /// is told it ([`Self::note`]: named, its window opened, a walk in flight kept); post-fire
    /// `Active` (`Awaiting`, `Rebasing` or `Settling`) defers it via `absorb_event_into_fire_tail`.
    /// Each caller narrates its own cause, by where the entry went.
    ///
    /// Post-fire it goes into the fire-tail residual: the next `WholeSubtree` rebase read re-observes
    /// it by construction, and a non-empty residual restarts a fresh Standard burst instead of
    /// finishing to Idle — the post-command self-trigger guard.
    pub(crate) fn drive_burst(
        &mut self, profile_id: ProfileId, noted: &Noted, now: Instant, out: &mut StepOutput,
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
            // The post-fire absorb arm is *the* typed-disjoint path from the pre-fire note: the
            // residual belongs to `PostFireBurst` alone, and the helper owns the mutation in
            // `burst.rs` so `transitions.rs` never reaches for burst internals.
            ProfileState::Active(ActiveBurst::PostFire(_), _) => {
                self.absorb_event_into_fire_tail(profile_id, noted, now, out);
                Driven::Folded
            }
            ProfileState::Active(ActiveBurst::PreFire(_), _) => {
                self.note(profile_id, noted, now, out);
                Driven::Joined
            }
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
    /// `watch_demand` contribution, drop the stale `baseline` / `current` snapshots, and finish the
    /// burst to Idle if Active.
    ///
    /// **The single anchor-loss coordinator, reachable only through the two loss wrappers.** Every
    /// loss route funnels here: the five observed-loss sites through
    /// [`Self::finalize_anchor_lost_and_descend`] (which re-enters descent after this returns), the
    /// three probe-`Failed` dispatches and `refused`'s anchor purge through
    /// [`Self::finalize_anchor_lost_and_park`] (no descent — their failure modes would loop it; the
    /// park is the honest terminal). The probe-dispatch callers reach this with their slot already
    /// disarmed (`take_owner_probe` ran before dispatch), so the `cancel_owner_probe` below is a
    /// no-op there — no wire Cancel; for the event/rejection routes it cancels a genuinely in-flight
    /// Verifying/Rebasing probe.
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
    /// Callers are the five observed-loss sites: the anchor-terminal event path, the kind-mismatch
    /// certifier arm, and the three probe-`Vanished` dispatches. The three probe-`Failed` dispatches
    /// and `refused`'s anchor purge take the sibling wrapper [`Self::finalize_anchor_lost_and_park`]
    /// — descending there would loop tightly (probe → fail; materialize → watch → reject) against a
    /// condition the descent cannot fix.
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
        self.enter_anchor_recovery_descent(profile_id, parent, DescentWitness::Appeared, out);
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
        intent: BurstIntent, now: Instant, out: &mut StepOutput,
    ) {
        self.walked(profile_id, reopened, now);
        match reach {
            Reach::Look => self.rest_or_close(profile_id, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile_id,
                &ProofAuthority::Authoritative,
                sent,
                intent,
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
        intent: BurstIntent, now: Instant, out: &mut StepOutput,
    ) {
        self.unwalked(profile_id, denied.iter(), now, out);
        match reach {
            Reach::Look => self.rest_or_close(profile_id, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile_id,
                &ProofAuthority::Undischarged { denied },
                sent,
                intent,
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
    /// read, `sent` then, met ([`quiescence_verdict`]), and act on the verdict — one router for both
    /// intents, `intent` labelling the diagnostics:
    ///
    /// - [`QuiescenceVerdict::Stable`] — [`Engine::conclude`] runs or pins over the view the answer
    ///   was committed to. A run the deadline forced rides `forced` on its Effect, so only a window
    ///   a surprise held open is narrated: [`Diagnostic::QuiescenceCeilingForcedDespiteChange`], or
    ///   [`Diagnostic::ChangeOutsideEventMask`] where at least [`CHANGE_OUTSIDE_MASK_RETRY_FLOOR`]
    ///   commits since the last event reopened it by a surprise.
    /// - [`QuiescenceVerdict::Retry`] — the burst rests for its next read, a look or its window's
    ///   close ([`Engine::transition_to_batching`]).
    /// - [`QuiescenceVerdict::Abandon`] — [`Diagnostic::QuiescenceCeilingUnreadable`] names the
    ///   directory, and the burst finishes: its walk read nothing into the view. Its evidence parks
    ///   rather than re-batching against a region that stays unreadable, and the next burst re-proves
    ///   it.
    fn dispatch_pre_fire_verdict(
        &mut self, profile_id: ProfileId, authority: &ProofAuthority, sent: Instant,
        intent: BurstIntent, now: Instant, out: &mut StepOutput,
    ) {
        let (Some(pre), Some(settle)) = (
            self.profiles.get(profile_id).and_then(Profile::pre_fire_burst),
            self.settle_floor(profile_id),
        ) else {
            return;
        };
        let (verdict, surprised) =
            (quiescence_verdict(authority, &pre.deadline, pre.window(sent, settle)), pre.surprised);
        match verdict {
            QuiescenceVerdict::Stable(reason) => {
                // Windows the events stream swore were quiet, kept open by reads that each found
                // the tree moved, are motion outside the `events` mask, not a slow writer the
                // deadline caught.
                if reason == StableReason::Forced(Unsettled::Surprise) {
                    out.diagnostics.push(if surprised >= CHANGE_OUTSIDE_MASK_RETRY_FLOOR {
                        Diagnostic::ChangeOutsideEventMask {
                            profile: profile_id,
                            intent,
                            retries: surprised,
                        }
                    } else {
                        Diagnostic::QuiescenceCeilingForcedDespiteChange {
                            profile: profile_id,
                            intent,
                        }
                    });
                }
                self.conclude(profile_id, reason, now, out);
            }
            QuiescenceVerdict::Retry => self.transition_to_batching(profile_id, out),
            QuiescenceVerdict::Abandon { first_unread } => {
                out.diagnostics.push(Diagnostic::QuiescenceCeilingUnreadable {
                    profile: profile_id,
                    first_unread,
                    intent,
                });
                self.finish_verdict_terminal(
                    profile_id,
                    EvidenceDisposition::ParkResidue,
                    now,
                    out,
                );
            }
        }
    }

    /// (pre-fire, Vanished) — the walk found nothing at `target`, its root.
    ///
    /// At the anchor — every Seed's walk, and a Standard walk whose chains meet there — the anchor
    /// is gone, for either [`BurstIntent`]: [`Diagnostic::ProbeVanished`], then
    /// [`Self::finalize_anchor_lost_and_descend`], whose discard releases the anchor's `watch_demand`
    /// contribution so the trichotomy invariant in `reap_profile` — `!(Pending && AnchorClaim::Held)`
    /// — holds when the wrapper re-enters descent within this same step. Recovery does not depend
    /// on the anchor's FD: the kqueue registration auto-detached on the inode disappearing, and the
    /// wrapper's witnessed descent re-acquires it at materialization (`dispatch_descent_ok`'s anchor
    /// arm re-bumps `anchor.watch_demand` with the Profile's mask).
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
        &mut self, profile_id: ProfileId, target: ResourceId, intent: BurstIntent, now: Instant,
        out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.walked(profile_id, None, now);
                self.note(profile_id, &Noted::Gone(root), now, out);
                self.rest_or_close(profile_id, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile: profile_id, intent });
                self.finalize_anchor_lost_and_descend(profile_id, out);
            }
        }
    }

    /// (pre-fire, Failed) — the two [`ProbeFailure`] classes say different things and take different
    /// consequences, for either intent:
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
    /// - [`ProbeFailure::Transient`] — want of a resource: the walk observed nothing.
    ///   [`Diagnostic::ProbeFailed`] on each one — pressure is its own health signal, bounded by
    ///   the deadline, and silence would hide it — and the walk is one that did not read
    ///   ([`Self::unwalked`]): the burst reads again a `settle` on. A closing read's parks the
    ///   burst's evidence once the deadline is reached; a look's reads on ([`Self::rest_or_close`]).
    ///
    /// The anchor watch and the baseline stay, and no claim is released, below the anchor.
    fn dispatch_pre_fire_failed(
        &mut self, profile_id: ProfileId, target: ResourceId, reach: Reach, sent: Instant,
        intent: BurstIntent, failure: ProbeFailure, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile_id).map(Profile::resource) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                let denied = NonEmptyPathSet::new(BTreeSet::from([root]))
                    .expect("a set of one path is not empty");
                self.dispatch_pre_fire_unread(profile_id, denied, reach, sent, intent, now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed {
                    profile: profile_id,
                    intent,
                    failure,
                });
                self.finalize_anchor_lost_and_park(profile_id, out);
            }
            (ProbeFailure::Transient { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed {
                    profile: profile_id,
                    intent,
                    failure,
                });
                self.unwalked(profile_id, [], now, out);
                match reach {
                    Reach::Close if self.deadline_reached(profile_id) => {
                        self.finish_verdict_terminal(
                            profile_id,
                            EvidenceDisposition::ParkResidue,
                            now,
                            out,
                        );
                    }
                    Reach::Close => self.transition_to_batching(profile_id, out),
                    Reach::Look => self.rest_or_close(profile_id, now, out),
                }
            }
        }
    }

    /// (Rebase, read) — the rebase read all it was sent for: a cut of the post-command tree proves
    /// nothing, so it concludes, on every mask. The baseline moves to the post-command tree the
    /// answer was committed to, but for what the run failed ([`Engine::rebase_baseline`]). One read
    /// at the ceiling (`forced`, [`specter_core::CeilingState::Reached`]) is narrated, because no
    /// Effect records it: [`Diagnostic::RebaseCeilingForced`], its `observed_change` `false`. Then
    /// a [`BurstFinish::ReturnToIdle`] burst with a final-window residual restarts from it, so a
    /// change in that window is not lost, whatever the burst's origin; any other finishes.
    fn dispatch_rebase_read(
        &mut self, profile_id: ProfileId, forced: bool, now: Instant, out: &mut StepOutput,
    ) {
        self.rebase_baseline(profile_id);
        // Narrated before the exit, so the stream names the ceiling ahead of any restart it produces.
        if forced {
            let intent = self.rebase_burst_intent(profile_id);
            out.diagnostics.push(Diagnostic::RebaseCeilingForced {
                profile: profile_id,
                intent,
                observed_change: false,
            });
        }
        // The ceiling bounds the rebase loop, not the restart: a restarted burst is settle-debounced
        // and deadline-bounded, so it cannot livelock.
        self.finish_verdict_terminal(profile_id, EvidenceDisposition::Restart, now, out);
    }

    /// (Rebase, unread) — the rebase had cause to read `denied` and could not, so nothing is
    /// committed. At its ceiling: [`Diagnostic::RebaseCeilingUnreadable`], and the baseline is never
    /// rebased blind — it stays where the run's end left it, and the residual parks rather than
    /// restarting into the region the walk could not read. Before it: the next read, a settle window
    /// later ([`Engine::transition_to_settling`]); a zombie burst, which has no consumer for the
    /// baseline the read would settle, finishes instead.
    fn dispatch_rebase_unread(
        &mut self, profile_id: ProfileId, denied: &NonEmptyPathSet, forced: bool, now: Instant,
        out: &mut StepOutput,
    ) {
        if forced {
            let intent = self.rebase_burst_intent(profile_id);
            out.diagnostics.push(Diagnostic::RebaseCeilingUnreadable {
                profile: profile_id,
                first_unread: Arc::clone(denied.first()),
                intent,
            });
            self.finish_verdict_terminal(profile_id, EvidenceDisposition::ParkResidue, now, out);
        } else if self.burst_is_zombie(profile_id) {
            self.finish_verdict_terminal(profile_id, EvidenceDisposition::Discard, now, out);
        } else {
            self.transition_to_settling(profile_id, now, out);
        }
    }

    /// (Rebase, Vanished). Anchor disappeared between fire and rebase. Symmetric path with
    /// `dispatch_pre_fire_vanished`: route through [`Self::finalize_anchor_lost_and_descend`]. A
    /// command whose effect atomically replaces its own anchor lands here, or at the loss while it
    /// runs, and its anchor's return is measured against the baseline: one that makes its anchor
    /// again on every run runs again on every run. Diagnostic carries the burst's actual intent so
    /// logs can distinguish Seed-driven (drift) vs Standard-driven Rebasing; the lookup falls back
    /// to `Standard` only on a stale-Profile or non-Active defensive path (the routing in
    /// `on_probe_response` guarantees `Active(Rebasing)` at entry).
    fn dispatch_rebase_vanished(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        if self.profiles.get(profile_id).is_none() {
            return;
        }
        // Read intent BEFORE the loss wrapper. The coordinator does not mutate Burst.intent (its
        // finish_burst_to_idle flips Active → Idle but never rewrites the burst payload), so the
        // read is order-insensitive in v1; pinning it before the call guards against future
        // coordinator changes that might touch state.
        let intent = self.rebase_burst_intent(profile_id);
        out.diagnostics.push(Diagnostic::ProbeVanished { profile: profile_id, intent });
        self.finalize_anchor_lost_and_descend(profile_id, out);
    }

    /// (Rebase, Failed). Probe failed at the anchor between fire and rebase — the post-fire mirror
    /// of [`Self::dispatch_pre_fire_failed`]. `Denied` parks via
    /// [`Self::finalize_anchor_lost_and_park`] (no descent — the tight-loop rationale on
    /// `dispatch_pre_fire_failed`). `Transient` mirrors the post-fire `Undischarged` consequence:
    /// settle-space the next sample through `Rebasing → Settling` ([`Self::transition_to_settling`])
    /// while the `RebaseCeiling` holds (`!forced`), or — once it forces — park the final-window
    /// residual and finish to Idle, the baseline **frozen** where the run's end left it, never
    /// rebased blind (the same refusal-plus-park the `RebaseCeilingUnreadable` / `Abandon` arm
    /// carries). A zombie (`Reap`) burst short-circuits the unforced loop-back to the finish — no
    /// consumer exists for the baseline the loop would walk to certify (mirroring
    /// `handle_gate_deadline`'s zombie route). Diagnostic carries the burst's actual intent (Standard
    /// fallback on the same defensive path noted on the `Vanished` sibling; read before the
    /// consequence for the same reason).
    fn dispatch_rebase_failed(
        &mut self, profile_id: ProfileId, failure: ProbeFailure, forced: bool, now: Instant,
        out: &mut StepOutput,
    ) {
        if self.profiles.get(profile_id).is_none() {
            return;
        }
        let intent = self.rebase_burst_intent(profile_id);
        out.diagnostics.push(Diagnostic::ProbeFailed { profile: profile_id, intent, failure });
        match failure {
            ProbeFailure::Denied { .. } => self.finalize_anchor_lost_and_park(profile_id, out),
            ProbeFailure::Transient { .. } if forced => {
                self.finish_verdict_terminal(
                    profile_id,
                    EvidenceDisposition::ParkResidue,
                    now,
                    out,
                );
            }
            ProbeFailure::Transient { .. } => {
                if self.burst_is_zombie(profile_id) {
                    self.finish_verdict_terminal(
                        profile_id,
                        EvidenceDisposition::Discard,
                        now,
                        out,
                    );
                } else {
                    self.transition_to_settling(profile_id, now, out);
                }
            }
        }
    }

    /// True iff the burst carries [`BurstFinish::Reap`] — a zombie whose Profile is destroyed at
    /// the burst finish, so no consumer exists for anything the burst would still produce: the unread
    /// and unforced-`Transient` rebase loop-backs short-circuit on it (no baseline reader — mirroring
    /// `handle_gate_deadline`'s zombie route), and the verdict-terminal router degrades `ParkResidue`
    /// / `Restart` to a plain finish (parked evidence would die with the Profile; a restart would
    /// extend a burst whose Subs are gone). The same projection `Engine::emit` and
    /// `on_effect_complete` read.
    fn burst_is_zombie(&self, profile_id: ProfileId) -> bool {
        self.profiles
            .get(profile_id)
            .is_some_and(|p| matches!(p.state().burst_finish(), Some(BurstFinish::Reap { .. })))
    }

    /// True iff the Profile's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn deadline_reached(&self, profile_id: ProfileId) -> bool {
        self.profiles
            .get(profile_id)
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|pre| pre.deadline == Deadline::Reached)
    }

    /// The verdict-terminal router: every *verdict / probe-failure dispatch arm* that concludes a
    /// burst routes its evidence disposition through here, then finishes — raw
    /// [`Engine::finish_burst_to_idle`] calls are teardown-only (anchor loss, overflow, detach, reap,
    /// the zero-effect seal: those die because the world changed, not because a proof concluded, so
    /// "evidence disposition" is a category error for them). One typed decision at exactly the arms
    /// where a proof concludes; see [`EvidenceDisposition`] for the three arms.
    ///
    /// A zombie ([`BurstFinish::Reap`]) burst degrades every disposition to `Discard` — the Profile
    /// is destroyed at the finish, so parked evidence would die with it and a restart would extend
    /// a burst whose Subs are gone. The `Restart` arm carries that structurally (its resolution
    /// requires [`BurstFinish::ReturnToIdle`]); the `ParkResidue` arm consults
    /// [`Engine::burst_is_zombie`] explicitly.
    fn finish_verdict_terminal(
        &mut self, profile_id: ProfileId, disposition: EvidenceDisposition, now: Instant,
        out: &mut StepOutput,
    ) {
        match disposition {
            EvidenceDisposition::Restart => {
                // Restart iff the final-window residual is non-empty AND the burst returns to Idle.
                // Resolved under one read borrow; the bool carries no borrow out.
                let should_restart =
                    match self.profiles.get(profile_id).map(specter_core::Profile::state) {
                        Some(ProfileState::Active(
                            ActiveBurst::PostFire(post),
                            BurstFinish::ReturnToIdle,
                        )) => !post.final_window_residual.is_empty(),
                        _ => false,
                    };
                if should_restart {
                    self.restart_burst_from_fire_tail_residual(profile_id, now, out);
                } else {
                    self.finish_burst_to_idle(profile_id, out);
                }
            }
            EvidenceDisposition::ParkResidue => {
                if !self.burst_is_zombie(profile_id)
                    && let Some(p) = self.profiles.get_mut(profile_id)
                {
                    p.park_burst_evidence();
                }
                self.finish_burst_to_idle(profile_id, out);
            }
            EvidenceDisposition::Discard => self.finish_burst_to_idle(profile_id, out),
        }
    }

    /// Resolve the intent of the burst owning the in-flight Rebase probe. Returns
    /// `PostFireBurst.intent` on the production path — the only path `profile_probe_gate` ⇒
    /// `take_owner_probe` reaches the `dispatch_rebase_*` callers from
    /// (`Active(PostFire(Rebasing))`).
    ///
    /// Every other arm `debug_assert!(false)`s a dispatch-contract violation and degrades to a safe
    /// default in release: PreFire keeps `pre.intent` (most accurate residual), and
    /// absent/Idle/Pending fall back to [`BurstIntent::Standard`] (Rebasing is overwhelmingly a
    /// Standard-burst tail; Seed-driven Rebasing requires a recovery + drift, the rare path).
    fn rebase_burst_intent(&self, profile_id: ProfileId) -> BurstIntent {
        let Some(profile) = self.profiles.get(profile_id) else {
            debug_assert!(
                false,
                "rebase_burst_intent: absent Profile {profile_id:?} — \
                 certify_probe_response's entry guard proves presence at this depth",
            );
            return BurstIntent::Standard;
        };
        match profile.state() {
            ProfileState::Active(ActiveBurst::PostFire(post), _) => post.intent,
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => {
                debug_assert!(
                    false,
                    "rebase_burst_intent: PreFire Profile {profile_id:?} reached \
                     dispatch_rebase_* (profile_probe_gate dispatches Rebasing only on \
                     Active(PostFire(Rebasing)))",
                );
                pre.intent
            }
            ProfileState::Idle | ProfileState::Parked | ProfileState::Pending(_) => {
                debug_assert!(
                    false,
                    "rebase_burst_intent: non-Active Profile {profile_id:?} \
                     reached dispatch_rebase_* (profile_probe_gate dispatches Rebasing only \
                     on Active(PostFire(Rebasing)))",
                );
                BurstIntent::Standard
            }
        }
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

    /// `gate_deadline` row — actuator-hang recovery. Force-transitions the burst from `Awaiting` to
    /// `Rebasing`: the actuator has already hung for 4× max_settle, so the bounded wait is spent.
    /// The run is failed whole ([`Engine::fail_run`]): no completion says what its outstanding
    /// Effects did, so the rebase moves the baseline over none of its input. Latches the ceiling
    /// via [`Engine::reach_rebase_loop_ceiling`], as pre-fire's `handle_burst_deadline` reaches its
    /// deadline, then drives [`Engine::transition_to_rebasing`] for the final walk.
    ///
    /// The next rebase response answers `forced`: one that read rebases on the first walk
    /// ([`Engine::dispatch_rebase_read`]), one that could not surfaces `RebaseCeilingUnreadable`
    /// and parks ([`Engine::dispatch_rebase_unread`]). No ceiling timer is armed — the loop has no
    /// second sample to bound against.
    ///
    /// Late `EffectComplete` arrivals (after this transition) land in
    /// [`Diagnostic::EffectCompleteOutsideAwaiting`].
    ///
    /// **Zombie burst short-circuit.** A burst carrying [`BurstFinish::Reap`] has no consumer for
    /// the rebased baseline — its Profile is dying. Skip the rebase probe entirely and route straight
    /// through `finish_burst_to_idle`, which runs the Draining-sweep reconfirm and then dispatches
    /// `reap_profile`. The diagnostic still fires so operators see the actuator-hang signal; only
    /// the wasted rebase round-trip is elided.
    ///
    /// Defensive: if the phase has already advanced (e.g., a race with `finalize_anchor_lost`), the
    /// helper no-ops. The `is_timer_referenced` gate already filters most non-Awaiting fires; this
    /// guard handles the residual same-step ordering window.
    fn handle_gate_deadline(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        let Some(p) = self.profiles.get(profile_id) else {
            return;
        };
        let ProfileState::Active(ActiveBurst::PostFire(post), finish) = p.state() else {
            return;
        };
        let PostFirePhase::Awaiting { run, .. } = &post.phase else {
            return;
        };
        let outstanding = run.outstanding();
        let zombie = matches!(finish, BurstFinish::Reap { .. });

        // Engine→actuator effect-cancel emission — the single abandonment site, structural dual of
        // `cancel_owner_probe` for probes. Emitted *before* the phase change so the actuator sees
        // the cancel ahead of the forced rebase response: its terminal restarts a fresh burst from
        // a non-empty final-window residual (`restart_burst_from_fire_tail_residual`) and re-submits
        // effects for the same profile in a later step. The actuator's `handle_cancel` SIGTERMs
        // in-flight children for this profile and drops queued work; the wait threads still drive
        // natural reap, and the engine routes the late `EffectComplete` to
        // `EffectCompleteOutsideAwaiting` (zombie case routes to `EffectCompleteForUnknownSub`).
        // Same emission shape for both zombie and force-rebasing — the OS resources held by hung
        // children must be released regardless of whether the Profile has a consumer for the rebased
        // baseline.
        out.push_cancel_effect(profile_id);

        out.diagnostics.push(if zombie {
            Diagnostic::AwaitGateDeadlineReap { profile: profile_id, outstanding }
        } else {
            Diagnostic::AwaitGateDeadlineForceRebasing { profile: profile_id, outstanding }
        });
        if zombie {
            self.finish_burst_to_idle(profile_id, out);
        } else {
            // As pre-fire's `handle_burst_deadline` reaches the deadline and reads at once. Shares
            // the `Awaiting → Rebasing` edge with the natural completion path (`on_effect_complete`)
            // but takes it *forced*: no follow-up timer is scheduled — the latched ceiling makes
            // the next rebase response the loop's last, in one walk.
            self.fail_run(profile_id);
            self.reach_rebase_loop_ceiling(profile_id);
            self.transition_to_rebasing(profile_id, out);
        }
    }

    /// `PostFireSettle` row — the wait before a rebase that could not read reads again (the only
    /// post-fire `Settling` window; the natural rebase entry is probe-first, `Awaiting → Rebasing`),
    /// with its reschedule fork.
    ///
    /// **Reschedule path**: `now − last_event_time < settle`. `absorb_event_into_fire_tail` updated
    /// `last_event_time` after the settle timer was scheduled; the quiet window is not yet closed.
    /// Schedules a fresh `TimerKind::PostFireSettle` at `last_event_time + settle` and routes the
    /// new id through [`Engine::reschedule_settling`] (the single-source phase mutator) — the old
    /// (just-expired) id is no longer referenced and lazily drops on a subsequent `pop_expired`.
    /// The phase stays `Settling`.
    ///
    /// **Transition path**: `now − last_event_time ≥ settle`. Forwards to
    /// [`Engine::transition_to_rebasing`] for the next read.
    ///
    /// **Structurally unreachable: `last_event_time = None` on a `Settling` expiry.** The sole
    /// `Settling` entry (`Rebasing → Settling` via [`Engine::transition_to_settling`]) pins
    /// `Some(now)`. The match's `None` arm is therefore unreachable in production; it carries
    /// `debug_assert!(false)` + the safe transition default (the pre-fire mirror at
    /// `on_settle_expired`).
    ///
    /// **Preconditions** (guaranteed by [`is_timer_referenced`] upstream): `Profile.state ==
    /// Active(PostFire(Settling { settle_timer == popped_id }))`. The defensive early returns below
    /// cover direct `step(Input::TimerExpired)` calls that bypass `pop_expired`.
    fn handle_post_fire_settle_expired(
        &mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        let (Some(p), Some(settle)) =
            (self.profiles.get(profile_id), self.settle_floor(profile_id))
        else {
            return;
        };
        let ProfileState::Active(ActiveBurst::PostFire(post), _) = p.state() else {
            return;
        };
        if !matches!(post.phase, PostFirePhase::Settling { .. }) {
            return;
        }

        // saturating_duration_since handles `now < last` (test mockclock rewind / non-monotonic
        // clocks): returns Duration::ZERO, which satisfies `< settle` and triggers a reschedule.
        // Safe under any clock skew the harness can produce.
        match post.last_event_time {
            Some(last) if now.saturating_duration_since(last) < settle => {
                let new_deadline = last + settle;
                let new_timer =
                    self.timers.schedule(new_deadline, profile_id, TimerKind::PostFireSettle);
                self.reschedule_settling(profile_id, new_timer);
            }
            Some(_) => self.transition_to_rebasing(profile_id, out),
            None => {
                debug_assert!(
                    false,
                    "handle_post_fire_settle_expired: last_event_time = None on \
                     Settling expiry for Profile {profile_id:?} — \
                     transition_to_settling pins Some(now) at the sole Settling \
                     entry; reaching here means a future writer opened the \
                     unreachable arm",
                );
                self.transition_to_rebasing(profile_id, out);
            }
        }
    }

    /// `RebaseCeiling` row — the rebase loop's bound, the post-fire twin of
    /// [`Engine::handle_burst_deadline`]. Latches [`specter_core::CeilingState::Reached`] via
    /// [`Engine::reach_rebase_loop_ceiling`] (the single-source [`specter_core::CeilingState::Armed`]
    /// → `Reached` writer), then mirrors `handle_burst_deadline`'s phase routing exactly: in
    /// `Settling` no probe is in flight (the `Batching` analogue — the wait before a rebase that
    /// could not read reads again), so drive the final read *now* via
    /// [`Engine::transition_to_rebasing`]; in `Rebasing` a probe is already in flight (the
    /// `Verifying` analogue), so set-only — its response carries the terminal. `Awaiting` is
    /// unreachable (the ceiling is armed only at the natural `Awaiting → Rebasing` entry, and the
    /// burst leaves `Awaiting` in that same step) and folds to the no-op default, as does a vanished
    /// Profile.
    fn handle_rebase_ceiling(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        // Single-source latch: `post.ceiling = CeilingState::Reached`. `is_timer_referenced` only
        // routes `RebaseCeiling` here while `Armed`, so the live timer entry we just popped is
        // dropped from the phase reference in the same move that latches the terminal.
        self.reach_rebase_loop_ceiling(profile_id);

        // As `handle_burst_deadline`: drive the final read now iff no probe is in flight (`Settling`
        // — the `Batching` analogue). In `Rebasing` the in-flight response is the loop's last
        // (`dispatch_rebase_read`, `dispatch_rebase_unread`).
        let needs_rebase = self
            .profiles
            .get(profile_id)
            .and_then(|p| match p.state() {
                ProfileState::Active(ActiveBurst::PostFire(post), _) => {
                    Some(matches!(&post.phase, PostFirePhase::Settling { .. }))
                }
                _ => None,
            })
            .unwrap_or(false);
        if needs_rebase {
            self.transition_to_rebasing(profile_id, out);
        }
    }
}

/// Where [`Engine::drive_burst`] put a named entry — what the Profile was doing decided it.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Driven {
    /// At rest: a burst opened on it.
    Opened,
    /// A pre-fire burst took it in.
    Joined,
    /// A command runs: the fire tail took it in, for the read after the run.
    Folded,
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
///   parked what it was told and finished); or an absent Profile at the floor (a gate breach —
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

/// What happens to a concluding burst's evidence store — what the pre-fire burst was told and owes,
/// or the post-fire `final_window_residual` — at a verdict terminal. Threaded into
/// [`Engine::finish_verdict_terminal`] by the dispatch arms; the disposition is the arm's static
/// knowledge of *why* the proof concluded:
///
/// - `Restart` — a rebase that settled. The evidence's question was answered (the walk certified
///   and committed), but a non-empty final-window residual witnessed the genuine final-round-trip
///   race: restart a debounced Standard burst from it
///   ([`Engine::restart_burst_from_fire_tail_residual`]) on a `ReturnToIdle` burst, else finish.
/// - `ParkResidue` — a terminal that read nothing into the view (`Abandon`, a want of a resource at
///   the bound, a commit that could not reach its walk's root). The proof never read the evidence's
///   region, so it parks into [`specter_core::Profile::park_burst_evidence`]'s standing obligation
///   for the next burst to drain and re-prove; then finish.
/// - `Discard` — the evidence has no future consumer (the zombie short-circuits): finish raw.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum EvidenceDisposition {
    Restart,
    ParkResidue,
    Discard,
}

/// Pass-1 routing class for [`Engine::on_effect_complete`]: which way to route once
/// [`specter_core::Profile::note_effect_completion`]'s verdict is known.
///
/// - `CountDown(finish)`: `Active(PostFire(Awaiting))`. Pass 2 applies the completion to the run:
///   the last routes by the captured [`BurstFinish`] (`ReturnToIdle` → Rebasing, `Reap` → finish),
///   and one the run did not emit is diagnosed.
/// - `Diagnose`: any non-Awaiting state — no run awaits the completion.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum CompletionRoute {
    CountDown(BurstFinish),
    Diagnose,
}

/// The class a departure from a slot of `kind` is filtered by, as [`ClassSet`] defines it: a
/// directory's place in its parent changed, `structure`; a file's identity changed, `content`.
const fn departure_class(kind: ResourceKind) -> ClassSet {
    if matches!(kind, ResourceKind::Dir) { ClassSet::STRUCTURE } else { ClassSet::CONTENT }
}

#[cfg(test)]
#[path = "transitions_tests.rs"]
mod tests;
