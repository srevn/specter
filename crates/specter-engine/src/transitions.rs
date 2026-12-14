//! What a step does with an event, an overflow, a walk's answer, a timer, a run's end or an `absorb`,
//! at each Profile it reaches: through its burst, or to its anchor's loss.

use crate::Engine;
use crate::coverage::CoverageClass;
use crate::engine::is_timer_referenced;
use crate::graft::{Commit, PriorView, claim_departed, graft, release_view};
use crate::model::{
    ActiveBurst, AwaitVerdict, BurstFinish, ContribKey, Deadline, DescentFinding, EntryNote,
    PathScope, PathSet, PostFirePhase, PreFirePhase, Profile, ProfileState, QuiescenceVerdict,
    Reach, TimerKind, TreeSnapshot, WindowReopening, quiescence_verdict, reopens,
};
use crate::output::StepOutput;
use crate::probe::{ProfileProbeRoute, ProofOutcome, WalkerContractViolation};
use crate::watch::{reask_watch, release_watch};
use smallvec::SmallVec;
use specter_core::{
    AbsorbMode, ClassSet, Denial, DescentWitness, Diagnostic, EffectCompletion, EffectKey,
    EffectOutcome, FsEvent, NonEmptyPathSet, ProbeFailure, ProbeResponse, ProfileId,
    ProofAuthority, ResourceId, ResourceKind, SubId, SubRef, TimerId, WindowTrigger, diff_leaf,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Engine {
    /// Dispatch an [`FsEvent`] for `id`.
    ///
    /// Routing:
    /// 1. Idempotence guard — `watch_demand == 0` ⇒ `EventOnUnwatchedResource` + drop (race between
    ///    `Unwatch` and the Sensor's drain).
    /// 2. The slot's carriers ([`Self::classify_event_carriers`]): a departure is the slot's object
    ///    leaving its name ([`Self::depart`]), a change has them look again ([`Self::reobserve`]).
    ///    A watch's claim above its anchor registers STRUCTURE-only, so carrier dispatch is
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
        &mut self, id: ResourceId, event: FsEvent, now: Instant, out: &mut StepOutput,
    ) {
        // Idempotence + the single pre-dispatch resource resolution. One `tree.get`: a stale id or
        // `watch_demand == 0` is a race between Unwatch and the Sensor's drain (drop with
        // `EventOnUnwatchedResource`). A live, watched slot yields what the event says, noted here
        // — pre-dispatch, off the proven-live `&Resource`. Its path is the staleness-immune
        // historical fact the burst accumulators need: a later covering dispatch can reap the slot,
        // so a post-dispatch `path_of` would be fallible exactly where the obligation must not lose
        // an entry.
        let Some(resource) = self.tree.get(id) else {
            out.diagnostics.push(Diagnostic::EventOnUnwatchedResource { resource: id });
            return;
        };
        if resource.watch_demand() == 0 {
            out.diagnostics.push(Diagnostic::EventOnUnwatchedResource { resource: id });
            return;
        }
        // Noted once, the same to every Profile the event reaches, off an `Arc::clone` of the slot's
        // materialised path — an O(1) refcount bump, total by construction (the slot is live). The
        // kind, which gives a departure its class, is read off the live slot too: the departure's
        // own dispatch below can reap it. An unprobed slot reads as File-shape (`kind_or_file`).
        let note = EntryNote::new(Arc::clone(resource.path()), event);
        let resource_kind = resource.kind_or_file();

        let carriers = self.classify_event_carriers(id);
        let classes = match event {
            FsEvent::Changed(classes) => {
                self.reobserve(&carriers, out);
                classes
            }
            FsEvent::Gone(_) => {
                self.depart(id, &carriers, out);
                departure_class(resource_kind)
            }
        };

        // Find covering Profiles (anchor or any covering ancestor); the event dispatches to each in
        // encounter order.
        let covering = crate::coverage::covering_profiles(
            &self.tree,
            &self.profiles,
            id,
            &mut self.coverage_scratch,
        );
        if covering.is_empty() && out.descents.is_empty() {
            // No consumer: no Profile covers the slot, and the note sent no watch down its path — a
            // claim that does nothing with a note is no consumer of it, as a held watch's on its
            // directory is of an entry made beside its anchor. Distinct from
            // `EventOnUnwatchedResource` (the `watch_demand == 0` race earlier) so log levels can
            // diverge.
            out.diagnostics.push(Diagnostic::EventNoConsumer { resource: id });
            return;
        }

        // Class-aware routing: per-Profile dispatch reads `classes` against the Profile's `events`
        // (every Sub on a Profile shares the same mask, so the union is each Sub's mask).
        for (profile, class) in covering {
            let Some((is_anchor, profile_events)) =
                self.profiles.get(profile).map(|p| (p.resource() == id, p.events()))
            else {
                continue;
            };

            let outcome = if is_anchor && matches!(event, FsEvent::Gone(_)) {
                // An anchor's departure, which no mask opts out of.
                self.depart_anchor(profile, out)
            } else if !profile_events.intersects(classes) {
                // An event whose classes the Profile's `events` hold none of drops here, before
                // `drive_burst` tells the pre-fire or post-fire burst — at the anchor as below it:
                // a slot two claims share reports the classes either registered.
                out.diagnostics.push(Diagnostic::EventClassDropped {
                    resource: id,
                    event,
                    profile,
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
                    resource: id,
                    event,
                    profile,
                });
                continue;
            } else {
                // A change that passes the filter, or a covered descendant's departure, drives the
                // burst; the next probe response reconciles a departed slot through the
                // diff-against-prior pass.
                self.drive_burst(profile, &note, NoteOrigin::Event, now, out)
            };
            if outcome == DriveOutcome::Absorbed {
                out.diagnostics.push(Diagnostic::EventAbsorbedByRun {
                    profile,
                    resource: id,
                    event,
                });
            }
        }
    }

    /// Dispatch a [`ProbeResponse`]. Every probe — `Active(PreFire(Verifying))`,
    /// `Active(PostFire(Rebasing))` — carries its correlation on a state-resident
    /// [`crate::model::ProbeSlot`]. One uniform sequence, no per-carrier branch:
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
    /// [`ProbeOutcome`](specter_core::ProbeOutcome) into the typed engine-side outcome its consumers
    /// accept, `ProofOutcome`, so an illegal `(route, outcome)` pairing is unrepresentable past the
    /// parse and never reaches the certifier. A payload shape the route cannot accept (the structural
    /// `SegmentObserved`) is a walker-contract violation: the parse fails and the arm emits one
    /// honest `WalkerContractViolated`, parks what the burst owes a read and ends it as a walk that
    /// read nothing does (its anchor and baseline stay: a walker defect is not an anchor-identity
    /// change). The match is total over `ProfileProbeRoute`'s two variants.
    pub(crate) fn on_probe_response(
        &mut self, response: ProbeResponse, now: Instant, out: &mut StepOutput,
    ) {
        let profile = response.owner;
        let received = response.correlation;

        // One resolution yields the gated correlation *and* the routing class. The route is captured
        // with the gate — before the disarm — so it stays valid through dispatch (disarm empties
        // the slot but leaves the carrier variant intact). An absent gate or a `received` mismatch
        // is every stale path.
        let Some((_, route)) = self.profile_probe_gate(profile).filter(|&(c, _)| c == received)
        else {
            out.diagnostics
                .push(Diagnostic::StaleProbeResponse { owner: profile, correlation: received });
            return;
        };
        let consumed = self.take_owner_probe(profile);
        debug_assert_eq!(
            consumed,
            Some(received),
            "consume-once: state-slot disarm must yield the gated correlation \
             (profile = {profile:?})",
        );
        #[cfg(debug_assertions)]
        self.dispatch_ledger.record(profile, received);

        // Parse the wire `ProbeOutcome` into the typed engine-side outcome the route's consumers
        // accept; an illegal pairing (the `Err` arm) is a walker-contract violation routed to the
        // route-appropriate recovery, unrepresentable past the parse.
        match route {
            ProfileProbeRoute::Verifying { reach, target, sent } => {
                match ProofOutcome::try_from(response.outcome) {
                    Ok(proof) => {
                        self.dispatch_pre_fire(profile, reach, target, sent, proof, now, out);
                    }
                    Err(WalkerContractViolation) => {
                        self.dispatch_burst_violation(profile, now, out);
                    }
                }
            }
            ProfileProbeRoute::Rebasing { target } => {
                match ProofOutcome::try_from(response.outcome) {
                    Ok(proof) => self.dispatch_rebase(profile, target, proof, now, out),
                    Err(WalkerContractViolation) => {
                        self.dispatch_burst_violation(profile, now, out);
                    }
                }
            }
        }
    }

    /// Recover a pre-fire (`Verifying`) or post-fire (`Rebasing`) burst from a walker-contract
    /// violation — a proof-route probe whose payload resolved to the structural `SegmentObserved`
    /// shape the route cannot accept. The typed [`ProofOutcome`] parse rejected the payload at the
    /// demux seam; this recovers the burst.
    ///
    /// `debug_assert!` in dev/CI (a production walker never emits this shape), then in release emits
    /// [`Diagnostic::WalkerContractViolated`] and ends the burst as every walk that read nothing
    /// does ([`Engine::abandon_burst`]). **Not** the anchor's loss: a walker defect is not an
    /// anchor-identity change, so the anchor watch, the view and the baseline stay. The probe slot
    /// was disarmed by `take_owner_probe` before dispatch, as `restart_or_finish` asks.
    fn dispatch_burst_violation(&mut self, profile: ProfileId, now: Instant, out: &mut StepOutput) {
        debug_assert!(
            false,
            "walker contract violated: a Verifying/Rebasing (proof) probe received \
             a non-proof outcome (SegmentObserved) — a structural answer is not a \
             quiescence observation (owner = {profile:?})",
        );
        out.diagnostics.push(Diagnostic::WalkerContractViolated { owner: profile });
        self.abandon_burst(profile, now, out);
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
    ///   follows the tree at the pace of reads, and its diff is sorted ([`Self::window_reopening`]);
    ///   one the walker could not fully read changes nothing.
    #[must_use]
    fn certify_probe_response(
        &mut self, profile: ProfileId, target: ResourceId, proof: ProofOutcome, last: bool,
        now: Instant, out: &mut StepOutput,
    ) -> CertifiedResponse {
        let (answer, authority) = match proof {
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
            self.profiles.get(profile).map(|p| (p.config().denial(), p.kind()))
        else {
            debug_assert!(
                false,
                "certify_probe_response: absent Profile {profile:?} — \
                 profile_probe_gate dispatches only on Active(Verifying | Rebasing)",
            );
            return CertifiedResponse::Degraded;
        };

        // A kind swap is itself evidence the anchor was replaced, so the anchor is lost, and the
        // watch looks down its path for what holds its name.
        let response_kind = match &answer {
            TreeSnapshot::Dir(_) => ResourceKind::Dir,
            TreeSnapshot::File(_) => ResourceKind::File,
        };
        if let Some(prior_kind) = prior_kind
            && prior_kind != response_kind
        {
            debug_assert!(
                false,
                "walker contract violated: response {response_kind:?} \
                 for kind {prior_kind:?} (profile = {profile:?})",
            );
            out.diagnostics.push(Diagnostic::AnchorKindMismatch {
                profile,
                prior_kind,
                response_kind,
            });
            self.lose_anchor(profile, out);
            return CertifiedResponse::Degraded;
        }

        // At its ceiling a bounded proof goes on over what was read, naming what it went on without
        // before the pass that follows.
        let authority = match (authority, denial) {
            (ProofAuthority::Undischarged { denied }, Denial::Bound) if last => {
                self.narrate_denied(profile, &denied, out);
                ProofAuthority::Authoritative
            }
            (authority, _) => authority,
        };
        if let ProofAuthority::Undischarged { denied } = authority {
            return CertifiedResponse::Unread(denied);
        }

        // A walk's root is resolved against the view its answer meets, and nothing reaps a directory
        // on its way there while the walk runs: the Profile's own claim holds each. A miss changes
        // nothing, so nothing is concluded over it: the burst is abandoned.
        match self.commit(profile, target, answer, out) {
            Some(commit) => {
                CertifiedResponse::Read(self.window_reopening(profile, target, &commit))
            }
            None => {
                debug_assert!(
                    false,
                    "certify_probe_response: the view could not take an answer at its walk's root \
                     (profile = {profile:?}, target = {target:?})",
                );
                self.abandon_burst(profile, now, out);
                CertifiedResponse::Degraded
            }
        }
    }

    /// What `commit`, the answer of `id`'s walk rooted at `target`, reopens the burst's window for
    /// ([`reopens`]), against what the walk covered, what was noted while it ran and what the burst
    /// owes. Nothing where the commit was the Profile's first read, which is its baseline, and
    /// nothing past its fire: a rebase's cut proves nothing.
    fn window_reopening(
        &self, id: ProfileId, target: ResourceId, commit: &Commit,
    ) -> Option<WindowReopening> {
        let profile = self.profiles.get(id)?;
        let burst = profile.pre_fire_burst()?;
        let PreFirePhase::Verifying { covers, .. } = &burst.phase else {
            return None;
        };
        let prior = match &commit.prior {
            PriorView::Nothing => return None,
            PriorView::Absence => None,
            PriorView::View(prior) => Some(prior),
        };
        // The commit has just reached `target`, so its path resolves; a miss reopens the window
        // rather than conclude over a diff nothing sorted.
        let Some(base) = self.tree.path_of(target) else {
            debug_assert!(false, "window_reopening: the commit's root {target:?} resolves no path");
            return Some(WindowReopening {
                by: WindowTrigger::Event,
                owed: PathSet::new(),
                path: None,
            });
        };
        reopens(
            &commit.diff,
            &base,
            prior,
            &commit.answer,
            [covers, &burst.named],
            &burst.owed,
            profile.config().proof_classes(),
        )
    }

    /// The single Verifying-phase choke: certify the response through
    /// [`Self::certify_probe_response`], then hand it to the pre-fire consequence of what it is.
    /// The certifier owns the lower→kind-check→commit spine (shared with [`Self::dispatch_rebase`]);
    /// this routine owns only the pre-fire consequence. `reach` is which read the walk is, `target`
    /// where it was rooted and `sent` when, all read off its `Verifying` phase by the gate. Only a
    /// closing read's answer is ever the burst's last, so only its answer is lowered at the bound.
    ///
    /// `Read` ⇒ [`Self::dispatch_pre_fire_read`], `Unread` ⇒ [`Self::dispatch_pre_fire_unread`].
    /// `Vanished` / `Failed` ⇒ their pre-fire cleanups, which part a root below the anchor from the
    /// anchor itself ([`Self::dispatch_rebase`] maps the same variants to its own). `Degraded` ⇒
    /// nothing: the certifier already resolved the terminal.
    fn dispatch_pre_fire(
        &mut self, profile: ProfileId, reach: Reach, target: ResourceId, sent: Instant,
        proof: ProofOutcome, now: Instant, out: &mut StepOutput,
    ) {
        let last = reach == Reach::Close && self.is_deadline_reached(profile);
        match self.certify_probe_response(profile, target, proof, last, now, out) {
            CertifiedResponse::Read(reopening) => {
                self.dispatch_pre_fire_read(profile, reopening, reach, sent, now, out);
            }
            CertifiedResponse::Unread(denied) => {
                self.dispatch_pre_fire_unread(profile, denied, reach, sent, now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_pre_fire_vanished(profile, target, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_pre_fire_failed(profile, target, reach, sent, failure, now, out);
            }
            CertifiedResponse::Degraded => {}
        }
    }

    /// The Rebasing route's twin of [`Self::dispatch_pre_fire`]: the same certifier, then the
    /// post-fire consequence of what the response is. A rebase is not read again, so its answer is
    /// its burst's last, and is lowered at the bound.
    ///
    /// `Read` ⇒ [`Self::dispatch_rebase_read`], `Unread` ⇒ [`Self::dispatch_rebase_unread`].
    /// `Vanished` / `Failed` ⇒ their rebase cleanups. `Degraded` ⇒ nothing: the certifier already
    /// resolved the terminal.
    fn dispatch_rebase(
        &mut self, profile: ProfileId, target: ResourceId, proof: ProofOutcome, now: Instant,
        out: &mut StepOutput,
    ) {
        match self.certify_probe_response(profile, target, proof, true, now, out) {
            CertifiedResponse::Read(_) => self.dispatch_rebase_read(profile, now, out),
            CertifiedResponse::Unread(denied) => {
                self.dispatch_rebase_unread(profile, denied.iter(), now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_rebase_vanished(profile, target, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_rebase_failed(profile, target, failure, now, out);
            }
            CertifiedResponse::Degraded => {}
        }
    }

    /// Commit `answer`, a walk's answer at `target` that read all it was sent for, to `id`'s view:
    /// a directory's through [`graft`], which brings the claims under `target` to it; a file anchor's
    /// leaf in place ([`crate::model::Profile::install_view_file`]), its diff of the two leaves, or
    /// of the leaf alone where the view held none, and its watch asked for again where it departed
    /// ([`claim_departed`]). Returns what it committed; `None` where the view holds no place for
    /// it, which changes nothing.
    ///
    /// The answer's kind is the Profile's: [`Engine::certify_probe_response`] checked it.
    #[must_use]
    pub(crate) fn commit(
        &mut self, id: ProfileId, target: ResourceId, answer: TreeSnapshot, out: &mut StepOutput,
    ) -> Option<Commit> {
        match answer {
            TreeSnapshot::Dir(listing) => {
                graft(id, target, &listing, &mut self.tree, &mut self.profiles, out)
            }
            TreeSnapshot::File(leaf) => {
                let profile = self.profiles.get_mut(id)?;
                let prior = profile.view_file().cloned();
                let commit = Commit {
                    diff: diff_leaf(prior.as_ref(), &leaf),
                    prior: PriorView::new(prior.map(TreeSnapshot::File), profile.baseline()),
                    answer: TreeSnapshot::File(leaf.clone()),
                };
                profile.install_view_file(leaf);
                claim_departed(id, target, &mut self.tree, out);
                Some(commit)
            }
        }
    }

    /// Dispatch a [`crate::Input::TimerExpired`].
    ///
    /// `kind` tells us which transition this timer drives — a resting pre-fire burst's next read,
    /// or burst-deadline expiry. The `id` epoch survives the validation re-check that
    /// [`is_timer_referenced`] performs against the live burst slot for that `kind`; `pop_expired`
    /// already ran the same check before the input was stepped, so the production path runs it twice
    /// (cheap), and a timer a test or a fuzzer steps by hand falls through the same gate.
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
            TimerKind::BurstDeadline => self.on_burst_deadline_expired(profile, now, out),
        }
    }

    /// A resting burst's timer popped: it takes the read it rests for where that read is due
    /// ([`crate::model::PreFireBurst::rest`]) — a look, or its closing read — and rests again where
    /// a note moved it later ([`Engine::transition_to_batching`]).
    ///
    /// **Preconditions** (guaranteed by [`is_timer_referenced`] upstream): `Profile.state ==
    /// Active(PreFire(_))` and `burst.phase == PreFirePhase::Batching { timer == popped_id }`. The
    /// defensive early returns below cover a timer stepped by hand, past `pop_expired`.
    pub(crate) fn on_settle_expired(
        &mut self, profile: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        let (Some(burst), Some(settle)) = (
            self.profiles.get(profile).and_then(Profile::pre_fire_burst),
            self.settle_floor(profile),
        ) else {
            return;
        };
        if !matches!(burst.phase, PreFirePhase::Batching { .. }) {
            return;
        }
        match burst.rest(settle) {
            (_, at) if now < at => self.transition_to_batching(profile, out),
            (reach, _) => self.transition_to_verifying(profile, reach, now, out),
        }
    }

    /// Dispatch a [`crate::Input::EffectComplete`].
    ///
    /// The Profile is resolved from the completion's key ([`EffectKey::profile`] is O(1)), never
    /// from the Sub registry, which keeps how a Sub's share ended and names a completion no run
    /// awaits.
    ///
    /// A failed completion goes down with how it ended, and what it was handed, which joins what
    /// the run failed (`PostFireBurst::failed`) where its run counts it, the baseline moving over
    /// none of it: the whole subtree where a subtree Effect failed, and a failed per-file Effect's
    /// file, the path of the slot its key names.
    ///
    /// The awaited run owns its count and its zero-edges
    /// ([`crate::model::Profile::note_effect_completion`]); this routes the verdict, matched by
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
        let id = key.profile();
        let failure = match (outcome, key) {
            (EffectOutcome::Ok, _) => None,
            (EffectOutcome::Failed(ended), EffectKey::Subtree { .. }) => {
                Some((ended, PathScope::Whole))
            }
            // A slot another watch's release reaped while the run was in flight resolves no path:
            // the whole subtree, so the baseline moves less, never more.
            (EffectOutcome::Failed(ended), EffectKey::PerFile { resource, .. }) => Some((
                ended,
                self.tree.path_of(resource).map_or(PathScope::Whole, |file| {
                    PathScope::Paths(std::iter::once(file).collect())
                }),
            )),
        };
        let Some(profile) = self.profiles.get_mut(id) else {
            self.narrate_unawaited(completion, out);
            return;
        };
        match profile.note_effect_completion(correlation, failure) {
            AwaitVerdict::Decremented => {}
            AwaitVerdict::SubRunEnded(sub, end) => {
                self.end_sub_run(id, sub, end, now, out);
            }
            // No Subs left to rebase for; finish_burst_to_idle runs the burst-end Draining-sweep
            // reconfirm then the deferred reap (a direct reap_profile would skip the sweep).
            AwaitVerdict::LastReached(sub, end)
                if matches!(profile.state().burst_finish(), Some(BurstFinish::Reap { .. })) =>
            {
                self.end_sub_run(id, sub, end, now, out);
                self.finish_burst_to_idle(id, out);
            }
            // `Awaiting` commits nothing, so the view is still the tree the fire was decided on,
            // and the baseline moves to it here, once: a run that left nothing to read ends on this
            // move, the residual's paths holding their fire-time state there.
            AwaitVerdict::LastReached(sub, end) => {
                self.end_sub_run(id, sub, end, now, out);
                self.rebase_baseline(id);
                match self.rebase_walk(id) {
                    Some((target, obligation)) => {
                        self.transition_to_rebasing(id, target, obligation, now, out);
                    }
                    None => self.restart_or_finish(id, now, out),
                }
            }
            // An Effect no run awaits: an earlier run's, whose burst a refusal of its anchor ended
            // mid-run, the Profile perhaps having fired again since.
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

    /// The sensor dropped notes (inotify's `IN_Q_OVERFLOW`), and a watch's departure may be among
    /// them: each watch the Tree takes to be bound is asked for again — at once, or by the commit
    /// that still shows its entry ([`reask_watch`]) — and what its answer finds takes its route
    /// ([`Self::on_watch_outcome`]). No Profile stands on what it read before the loss, and every
    /// burst in flight is kept.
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
    /// - **`Pending(_)`** — it holds no anchor to read: it looks down its path again in the step's
    ///   round, once the asks above are answered, so a note the overflow lost of the directory it
    ///   stands on cannot leave it waiting for a name that is there.
    ///
    /// One [`Diagnostic::SensorOverflow`] per call surfaces the event in operator logs — the bursts
    /// the reseed schedules carry no per-Profile annotation that they were triggered by overflow.
    pub(crate) fn on_sensor_overflow(&mut self, now: Instant, out: &mut StepOutput) {
        // Taken from the Tree as the overflow found it. A slot the Tree holds unbound is not asked:
        // a refused one waits for a claim to arrive, a departed one for the commit that still shows
        // its entry.
        let bound: Vec<ResourceId> = self.tree.bound().collect();
        // Each arm below moves its own Profile alone, so the Profiles are taken once, up front.
        let profiles: SmallVec<[ProfileId; 8]> = self.profiles.iter().map(|(id, _)| id).collect();

        for resource in bound {
            reask_watch(&mut self.tree, resource, out);
        }
        for id in profiles {
            let Some(profile) = self.profiles.get(id) else {
                continue;
            };
            match profile.state() {
                ProfileState::Active(..) if profile.state().has_concluded() => {
                    self.owe_whole_subtree(id);
                }
                ProfileState::Active(..) => self.reseed_burst(id, now, out),
                ProfileState::Idle => self.start_seed_burst(id, None, now, out),
                ProfileState::Pending(_) => {
                    out.descents.insert(id);
                }
            }
        }

        out.diagnostics.push(Diagnostic::SensorOverflow);
    }

    /// Note what `note` says, from `origin`, for `id`'s next read, as what the Profile is doing takes
    /// it: at rest a burst opens on it — over a view, a Standard burst resting for its first read;
    /// with none (a first read that could not read), a Seed reading whole at its birth; in a burst,
    /// it is told it ([`Self::note`]), before its fire however it was said, past it by who said it
    /// and when. Each caller narrates its own cause, by where the entry went.
    pub(crate) fn drive_burst(
        &mut self, id: ProfileId, note: &EntryNote, origin: NoteOrigin, now: Instant,
        out: &mut StepOutput,
    ) -> DriveOutcome {
        let Some(profile) = self.profiles.get(id) else {
            return DriveOutcome::Dropped;
        };
        match profile.state() {
            ProfileState::Idle => {
                if profile.has_view() {
                    self.start_standard_burst(id, note.clone(), now, out);
                } else {
                    self.start_seed_burst(id, Some(note.clone()), now, out);
                }
                DriveOutcome::Opened
            }
            ProfileState::Active(_, _) => self.note(id, note, origin, now, out),
            // A Profile that holds no anchor never reaches here from an event: `covering_profiles`
            // filters it at the source. A mint's appearance does, and is dropped: the watch keeps
            // what it has seen of its own path.
            ProfileState::Pending(_) => DriveOutcome::Dropped,
        }
    }

    /// Arm (or re-arm) the operator `absorb` window on each Profile `sub`'s watch fires on
    /// ([`crate::model::SubRegistry::firing_profiles`]) — the [`crate::Input::ArmAbsorb`] handler.
    /// Deriving a window's `(expiry, mode)` from the operator's `duration` is the one place this
    /// policy lives: `None` ⇒ a one-shot window one `settle` interval of that Profile wide
    /// ([`AbsorbMode::ConsumeOnFirst`], to cover a single expected replication); `Some(d)` ⇒ a
    /// `d`-wide window ([`AbsorbMode::PersistUntil`], to cover a run of them). A `--for 0s` yields
    /// `expiry == now`, which `is_absorb_window_live` reads inert — a harmless operator-owned no-op,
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
        for id in self.subs.firing_profiles(sub) {
            let Some(settle) = self.settle_floor(id) else {
                continue;
            };
            let (expiry, mode) = match duration {
                Some(d) => (now + d, AbsorbMode::PersistUntil),
                None => (now + settle, AbsorbMode::ConsumeOnFirst),
            };
            let Some(profile) = self.profiles.get_mut(id) else {
                continue;
            };
            profile.arm_absorb(expiry, mode);
            out.diagnostics.push(Diagnostic::AbsorbArmed { profile: id, mode });
        }
    }

    /// Discard what `id` holds of its anchor — the one discard, under its two wrappers
    /// ([`Self::lose_anchor`], [`Self::refuse_anchor`]): the read it has in flight is cancelled,
    /// its view's claims and its claim on its anchor are let go, its burst ends, and the Profile
    /// holds no anchor, having seen `witness` of its path and come to rest on nothing
    /// ([`Profile::discard_anchor`]). The baseline stands, for the anchor's return to be measured
    /// against, and so does its claim above its anchor: the watch stands where it stood.
    ///
    /// Returns the anchor's slot where a Profile is left to find it again: not where it held none
    /// to discard — a second loss said of one anchor in a step changes nothing — nor where the
    /// burst's end honoured a deferred reap ([`BurstFinish::Reap`]), which took the Profile.
    ///
    /// The claims go before the burst ends, so a reap that end runs finds nothing of the anchor to
    /// let go. A walk's answer reaches this with its slot disarmed already, so the cancel sends
    /// nothing there; an event's and a refusal's cancels a walk in flight.
    #[must_use]
    fn discard_anchor(
        &mut self, id: ProfileId, witness: DescentWitness, out: &mut StepOutput,
    ) -> Option<ResourceId> {
        let anchor = self
            .profiles
            .get(id)
            .filter(|profile| profile.state().holds_anchor())
            .map(Profile::resource)?;
        self.cancel_owner_probe(id, out);
        release_view(id, &mut self.tree, &mut self.profiles, out);
        release_watch(&mut self.tree, anchor, ContribKey::Anchor(id), out);
        self.finish_burst_to_idle(id, out);
        self.profiles.get_mut(id)?.discard_anchor(witness);
        Some(anchor)
    }

    /// `profile`'s anchor left its name — an event said so, or a bind found another object there,
    /// or none — as what the Profile is doing takes it. While its run is awaited it is the run's:
    /// the command may have made it, so the run absorbs the whole subtree
    /// ([`Self::owe_whole_subtree`]), and the rebase sent at its end reads the anchor's path, a
    /// replaced anchor as any change the run made, whose commit asks for its watch again, and a gone
    /// one as the loss ([`Self::dispatch_rebase_vanished`]). Otherwise it is the loss
    /// ([`Self::lose_anchor`]).
    pub(crate) fn depart_anchor(
        &mut self, profile: ProfileId, out: &mut StepOutput,
    ) -> DriveOutcome {
        match self.profiles.get(profile).map(Profile::state) {
            Some(ProfileState::Active(ActiveBurst::PostFire(burst), _))
                if matches!(burst.phase, PostFirePhase::Awaiting(_)) =>
            {
                self.owe_whole_subtree(profile);
                DriveOutcome::Absorbed
            }
            _ => {
                self.lose_anchor(profile, out);
                DriveOutcome::Dropped
            }
        }
    }

    /// `profile`'s anchor was seen to go — its departure no run takes ([`Self::depart_anchor`]), a
    /// walk that found nothing at it, a walk's answer of another kind: the discard
    /// ([`Self::discard_anchor`]), its path seen incomplete, and the watch looks down its path in
    /// this step's round ([`Self::descend`]).
    ///
    /// "Anchor lost" and "anchor not there yet" are one state: a slot's identity is `(parent,
    /// segment)` and survives delete-and-recreate. The watch stands on its anchor's directory
    /// already, so a name not there is believed on its first look, and a replacement on the disk is
    /// found by it: a file saved by rename never reads `pending`, and no later save's first note
    /// can meet a watch with no anchor. What the anchor returns with is measured against the baseline
    /// the loss left, or, where it was never read, against absence ([`Profile::note_appeared`]).
    pub(crate) fn lose_anchor(&mut self, profile: ProfileId, out: &mut StepOutput) {
        if self.discard_anchor(profile, DescentWitness::Appeared, out).is_some() {
            out.descents.insert(profile);
        }
    }

    /// `profile`'s anchor refused it — its watch, by the slot's answer ([`Self::refuse`]), or its
    /// read, by a walk denied at it: the discard ([`Self::discard_anchor`]), nothing seen of its
    /// path, of which a refusal says nothing, and the watch is stopped at its anchor as one refused
    /// the directory it would wait in is ([`Self::stop`]): it rests on the refusal, standing on the
    /// directory above, whose next change has it look again. It does not look now: the name holds
    /// what the watch just held, and a look would find it, ask and be refused inside one step.
    ///
    /// A read denied at each hold says its lines again at each: the watch held its anchor in between,
    /// so nothing it rests on says the denial is the same.
    pub(crate) fn refuse_anchor(&mut self, profile: ProfileId, out: &mut StepOutput) {
        if let Some(anchor) = self.discard_anchor(profile, DescentWitness::Unobserved, out) {
            self.stop(profile, DescentFinding::Refused(anchor), out);
        }
    }

    /// (pre-fire, read) — the walk read all it was sent for, its answer is committed, and the commit
    /// reopened the window as `reopening` says: the burst notes it ([`Engine::note_walk_read`]); a
    /// closing read's verdict follows ([`Self::dispatch_pre_fire_verdict`]), and a look reads on
    /// ([`Self::rest_or_close`]).
    fn dispatch_pre_fire_read(
        &mut self, profile: ProfileId, reopening: Option<WindowReopening>, reach: Reach,
        sent: Instant, now: Instant, out: &mut StepOutput,
    ) {
        self.note_walk_read(profile, reopening, now);
        match reach {
            Reach::Look => self.rest_or_close(profile, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile,
                &ProofAuthority::Authoritative,
                sent,
                now,
                out,
            ),
        }
    }

    /// (pre-fire, unread) — the walk had cause to read `denied` and could not, so nothing is
    /// committed: the burst notes it ([`Engine::note_walk_unread`]); a closing read's verdict follows
    /// ([`Self::dispatch_pre_fire_verdict`]), and a look reads on ([`Self::rest_or_close`]).
    fn dispatch_pre_fire_unread(
        &mut self, profile: ProfileId, denied: NonEmptyPathSet, reach: Reach, sent: Instant,
        now: Instant, out: &mut StepOutput,
    ) {
        self.note_walk_unread(profile, denied.iter(), now, out);
        match reach {
            Reach::Look => self.rest_or_close(profile, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                profile,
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
    fn rest_or_close(&mut self, profile: ProfileId, now: Instant, out: &mut StepOutput) {
        if self.is_deadline_reached(profile) {
            self.transition_to_verifying(profile, Reach::Close, now, out);
        } else {
            self.transition_to_batching(profile, out);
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
    ///   directory, and the burst is abandoned ([`Engine::abandon_burst`]) rather than rest again
    ///   against a region that stays unreadable.
    fn dispatch_pre_fire_verdict(
        &mut self, profile: ProfileId, authority: &ProofAuthority, sent: Instant, now: Instant,
        out: &mut StepOutput,
    ) {
        let (Some(burst), Some(settle)) = (
            self.profiles.get(profile).and_then(Profile::pre_fire_burst),
            self.settle_floor(profile),
        ) else {
            return;
        };
        match quiescence_verdict(authority, &burst.deadline, burst.window(sent, settle)) {
            QuiescenceVerdict::Stable(reason) => self.conclude(profile, reason, now, out),
            QuiescenceVerdict::Retry => self.transition_to_batching(profile, out),
            QuiescenceVerdict::Abandon { first_unread } => {
                out.diagnostics.push(Diagnostic::QuiescenceCeilingUnreadable {
                    profile,
                    first_unread: first_unread.into(),
                });
                self.abandon_burst(profile, now, out);
            }
        }
    }

    /// (pre-fire, Vanished) — the walk found nothing at `target`, its root.
    ///
    /// At the anchor — every Seed's walk, and a Standard walk whose chains meet there — the anchor
    /// is gone: [`Diagnostic::ProbeVanished`], then its loss ([`Self::lose_anchor`]).
    ///
    /// Below it — a Standard walk roots at the deepest directory its chains reach — the root left
    /// its name while the anchor stands, as an `rm -rf` racing the walk does. That is a departure
    /// the walk read ([`Self::note_walk_read`]), noted as one is ([`Self::note`]) and narrated by
    /// nothing: the next walk reads the listing that held the root, one level up — a look, or the
    /// closing read at once where the deadline is reached ([`Self::rest_or_close`]) — and a root
    /// that goes on vanishing climbs to the anchor in at most its depth. No claim is released. The
    /// Profile's claim on the root holds its slot, so its path resolves; where it does not, the walk
    /// degrades to the anchor's loss.
    fn dispatch_pre_fire_vanished(
        &mut self, profile: ProfileId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile).map(Profile::resource) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.note_walk_read(profile, None, now);
                self.note(profile, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
                self.rest_or_close(profile, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile });
                self.lose_anchor(profile, out);
            }
        }
    }

    /// (pre-fire, Failed) — the two [`ProbeFailure`] classes say different things and take different
    /// consequences:
    ///
    /// - [`ProbeFailure::Denied`] at the anchor — it refused its `lstat`, or could be read neither
    ///   whole nor from an earlier listing, or the prober faulted. The anchor's identity is in
    ///   question: [`Diagnostic::ProbeFailed`], then [`Self::refuse_anchor`], not its loss, since
    ///   an anchor that is still there would be found, read and denied again inside one step.
    /// - [`ProbeFailure::Denied`] at a root below the anchor — a directory the walk had cause to
    ///   read and could not: the answer an unread walk rooted there gives, its certificate naming
    ///   the root, so it is taken as that answer is ([`Self::dispatch_pre_fire_unread`]). It says
    ///   nothing of the anchor, and tearing the anchor down would discard a healthy baseline.
    /// - [`ProbeFailure::Pressure`] — want of a resource: the walk observed nothing.
    ///   [`Diagnostic::ProbeFailed`] on each one — pressure is its own health signal, bounded by
    ///   the deadline, and silence would hide it — and the walk is one that did not read
    ///   ([`Self::note_walk_unread`]): the burst reads again a `settle` on. A closing read's at a
    ///   reached deadline abandons the burst ([`Engine::abandon_burst`]); a look's reads on
    ///   ([`Self::rest_or_close`]).
    ///
    /// The anchor watch and the baseline stay, and no claim is released, below the anchor.
    fn dispatch_pre_fire_failed(
        &mut self, profile: ProfileId, target: ResourceId, reach: Reach, sent: Instant,
        failure: ProbeFailure, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile).map(Profile::resource) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                let denied = NonEmptyPathSet::new(BTreeSet::from([root]))
                    .expect("a set of one path is not empty");
                self.dispatch_pre_fire_unread(profile, denied, reach, sent, now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile, failure });
                self.refuse_anchor(profile, out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile, failure });
                self.note_walk_unread(profile, [], now, out);
                match reach {
                    Reach::Close if self.is_deadline_reached(profile) => {
                        self.abandon_burst(profile, now, out);
                    }
                    Reach::Close => self.transition_to_batching(profile, out),
                    Reach::Look => self.rest_or_close(profile, now, out),
                }
            }
        }
    }

    /// (Rebase, read) — the rebase read all it was sent for: a cut of the post-command tree proves
    /// nothing, so it concludes, on every mask. The baseline moves to the post-command tree the
    /// answer was committed to, but for what the run failed and what the burst it restarts reads
    /// ([`Engine::rebase_baseline`]), and the burst ends ([`Engine::restart_or_finish`]).
    fn dispatch_rebase_read(&mut self, profile: ProfileId, now: Instant, out: &mut StepOutput) {
        self.rebase_baseline(profile);
        self.restart_or_finish(profile, now, out);
    }

    /// (Rebase, unread) — the rebase could not read what it was sent for: `unread` holds each
    /// directory it had cause to read and could not, named once
    /// ([`Diagnostic::QuiescenceUnreadable`]), and nothing where it lacked a resource. Nothing is
    /// committed, and it is not read again: the view stays the tree the fire was decided on, and
    /// the baseline where the run's end left it, never moved blind. The burst is abandoned
    /// ([`Engine::abandon_burst`]): what its run absorbed is what it parks.
    fn dispatch_rebase_unread<'a>(
        &mut self, profile: ProfileId, unread: impl IntoIterator<Item = &'a Arc<Path>>,
        now: Instant, out: &mut StepOutput,
    ) {
        out.diagnostics.extend(unread.into_iter().map(|dir| Diagnostic::QuiescenceUnreadable {
            profile,
            unread: Arc::clone(dir).into(),
        }));
        self.abandon_burst(profile, now, out);
    }

    /// (Rebase, Vanished) — the walk found nothing at `target`, its root, the post-fire mirror of
    /// [`Self::dispatch_pre_fire_vanished`].
    ///
    /// At the anchor — its departure while the command ran was the run's ([`Self::depart_anchor`])
    /// — the anchor is lost now ([`Self::lose_anchor`]), and its return is measured against the
    /// baseline the run's end left.
    ///
    /// Below it, the root left its name after the walk was sent: a removal while the command ran
    /// names the listing that held it, which the walk would have been rooted at or above. That is a
    /// departure the walk read, noted as one is ([`Self::note`], the residual's) and narrated by
    /// nothing, and the burst ends ([`Engine::restart_or_finish`]): the one it restarts looks at
    /// the listing that held the root. Nothing is parked — all the walk was sent for was at or under
    /// the root, and went with it.
    fn dispatch_rebase_vanished(
        &mut self, profile: ProfileId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile).map(Profile::resource) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.note(profile, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
                self.restart_or_finish(profile, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile });
                self.lose_anchor(profile, out);
            }
        }
    }

    /// (Rebase, Failed) — the post-fire mirror of [`Self::dispatch_pre_fire_failed`]:
    ///
    /// - [`ProbeFailure::Denied`] at the anchor: [`Diagnostic::ProbeFailed`], then
    ///   [`Self::refuse_anchor`], as on [`Self::dispatch_pre_fire_failed`].
    /// - [`ProbeFailure::Denied`] at a root below the anchor, whose own `lstat` a directory above
    ///   it refused: the answer an unread walk rooted there gives, taken as that answer is
    ///   ([`Self::dispatch_rebase_unread`], naming the root).
    /// - [`ProbeFailure::Pressure`] — a rebase that read nothing for want of a resource:
    ///   [`Diagnostic::ProbeFailed`], then the unread arm with no directory, as a pre-fire walk's
    ///   takes [`Engine::note_walk_unread`].
    fn dispatch_rebase_failed(
        &mut self, profile: ProfileId, target: ResourceId, failure: ProbeFailure, now: Instant,
        out: &mut StepOutput,
    ) {
        let Some(anchor) = self.profiles.get(profile).map(Profile::resource) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                self.dispatch_rebase_unread(profile, [&root], now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile, failure });
                self.refuse_anchor(profile, out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile, failure });
                self.dispatch_rebase_unread(profile, [], now, out);
            }
        }
    }

    /// True iff the Profile's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn is_deadline_reached(&self, profile: ProfileId) -> bool {
        self.profiles
            .get(profile)
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|burst| burst.deadline == Deadline::Reached)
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
    fn on_burst_deadline_expired(
        &mut self, profile: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        self.reach_deadline(profile);
        let holds_no_walk =
            self.profiles.get(profile).and_then(Profile::pre_fire_burst).is_some_and(|burst| {
                matches!(burst.phase, PreFirePhase::Batching { .. } | PreFirePhase::Draining)
            });
        if holds_no_walk {
            self.transition_to_verifying(profile, Reach::Close, now, out);
        }
    }
}

/// Who said what [`Engine::drive_burst`] is told. A burst past its fire parts on it: what is said
/// while its command runs may be the command's own write.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum NoteOrigin {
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
pub(crate) enum DriveOutcome {
    /// At rest: a burst opened on it.
    Opened,
    /// A burst took it in for a read: a pre-fire burst's next, or the burst a post-fire one restarts.
    Joined,
    /// It is the run's, which may have written it: the run absorbed it, and its rebase reads it.
    Absorbed,
    /// No burst can take it: the Profile is gone, or holds no anchor.
    Dropped,
}

/// Certified outcome of a Verifying / Rebase probe response — the shared result of
/// [`Engine::certify_probe_response`], routed differently by the two callers.
///
/// The certifier accepts a typed `ProofOutcome` (a proof-route probe resolves to exactly `AnchorOk`
/// / `SubtreeProven` / `Vanished` / `Failed`; the structural `SegmentObserved` shape is parsed out
/// at the demux seam, so it is unrepresentable here), then performs the operation common to the two
/// proof routes' routers — lower the outcome, guard kind agreement, and part an answer that read
/// from one that could not, committing and sorting the first — and yields this result.
///
/// - `Read`: the walk read all it was sent for, its answer is committed, and what the commit reopened
///   the burst's window for ([`Engine::window_reopening`]).
/// - `Unread`: the walk had cause to read these directories and could not; nothing is committed.
/// - `Vanished` / `Failed`: nothing at the probe's root / a read there that failed; the caller routes
///   to its own per-route cleanup.
/// - `Degraded`: the certifier resolved a terminal state and the caller does nothing. Three
///   producers, each a contract-violation degrade: a kind mismatch (the certifier emitted
///   [`Diagnostic::AnchorKindMismatch`] and tore the burst down through the anchor's loss); a commit
///   that could not reach the walk's root (the burst parked what it owed a read and ended); or an
///   absent Profile at the floor (a gate breach — nothing to tear down).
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
    Read(Option<WindowReopening>),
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
    //! Per-input dispatch tests: each `(state, input)` cell of the transition table gets a focused
    //! test. The engine's flows through its edge are its test binary's (`tests/engine`).

    use crate::Engine;
    use crate::input::Input;
    use crate::model::{Baseline, BurstFinish, PathScope, ProfileState, Resource, TreeSnapshot};
    use crate::output::StepOutput;
    use crate::probe::ProbeOp;
    use crate::testkit::{
        DEFAULT_EVENTS, Harness, SETTLE, anchor_request, answer_probe, asks,
        first_probe_correlation, probe_requests, probes, seed_to_idle,
    };
    use specter_core::testkit::{dir_snapshot, proven};
    use specter_core::{
        ClassSet, CorrelationId, Departure, Diagnostic, Effect, EffectCompletion, EffectKey,
        EffectOutcome, EntryKind, FsEvent, ProbeFailure, ProbeOutcome, ProbeResponse,
        ProofAuthority, ResourceId, ResourceKind, StateLabel, SubAttachRequest, SubParameters,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// `test-sub` on `/`, hearing both classes of its tree's proof, its Seed's read in flight: the
    /// engine handed over for the pure step, the watch's Profile and number, its anchor's slot, and
    /// the instant it attached at. The pure step takes no look, so a loss of `/` leaves the watch
    /// without its anchor for the rest of the test.
    fn engine_with_root_sub()
    -> (Engine, specter_core::ProfileId, specter_core::SubId, ResourceId, Instant) {
        let mut harness = Harness::new([]);
        let request = anchor_request("test-sub", "/");
        harness.want(SubAttachRequest { events: DEFAULT_EVENTS, ..request });
        let watch = harness.watch("test-sub");
        let (profile, sub, now) = (watch.profile(), watch.id(), harness.now());
        let engine = harness.into_engine();
        let resource = engine.profiles.get(profile).expect("attached").resource();
        (engine, profile, sub, resource, now)
    }

    /// `test-sub` on `/anchor`, which holds `a`, hearing both classes of its tree's proof, its Seed's
    /// read in flight.
    fn seeding() -> Harness {
        let mut harness = Harness::new(["/anchor/a"]);
        let request = anchor_request("test-sub", "/anchor");
        harness.want(SubAttachRequest { events: DEFAULT_EVENTS, ..request });
        harness
    }

    /// [`seeding`] at rest, a write to `a` heard, and the closing read it rests for in flight.
    fn reading() -> Harness {
        let mut harness = seeding();
        harness.read("test-sub");
        harness.disk_mut().write("/anchor/a", 1);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance_to_read("test-sub");
        harness
    }

    /// [`reading`]'s run, its command having written `a` again: the read after it in flight.
    fn rebasing() -> Harness {
        let mut harness = reading();
        let fired = harness.conclude("test-sub");
        let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
        harness.disk_mut().write("/anchor/a", 2);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
        harness
    }

    // ---- an answer no walker gives its read ----

    /// Walker contract: a Verifying / Rebasing probe response carries a quiescence observation
    /// (`AnchorOk` / `SubtreeProven` / `Vanished` / `Failed`). A `SegmentObserved` outcome, which
    /// no production walker answers a `Subtree` read with, is rejected at the demux seam: loud in a
    /// debug build, and in a release one the burst ends as a walk that read nothing does. Here a
    /// rebase told a change while it read: what its burst owes a read is parked, and the burst it
    /// restarts owes it, told what was said.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "walker contract violated"))]
    fn a_walk_answered_out_of_contract_is_loud_in_debug_and_parks_what_its_burst_owes() {
        let mut harness = rebasing();
        harness.disk_mut().write("/anchor/a", 3);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        let profile = harness.watch("test-sub").profile();

        let out = harness.answer("test-sub", ProbeOutcome::SegmentObserved { kind: None });

        let violation = Diagnostic::WalkerContractViolated { owner: profile };
        assert!(out.diagnostics.contains(&violation), "{:?}", out.diagnostics);
        let live = harness.engine().profiles.get(profile).expect("its tree");
        let burst = live.pre_fire_burst().expect("a burst restarts");
        let a: Arc<std::path::Path> = Arc::from(std::path::Path::new("/anchor/a"));
        assert!(
            matches!(&burst.owed, PathScope::Paths(owed) if owed.iter().eq([&a])),
            "it owes what its burst parked, what its run absorbed: {:?}",
            burst.owed,
        );
        assert!(
            burst.named.files.contains(&a),
            "it is told what was said since the rebase was sent"
        );
    }

    /// A listing answering a file anchor's stat is the walker's breach — a stat that finds a
    /// directory in the file's place answers it gone — loud in a debug build, and in a release one
    /// the anchor is lost ([`Engine::certify_probe_response`]'s kind guard) rather than the listing
    /// grafted onto a file's view.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "walker contract violated")]
    fn kind_mismatched_response_routes_through_lose_anchor_debug() {
        let mut harness = Harness::new(["/anchor"]);
        let request = anchor_request("test-sub", "/anchor");
        harness.want(SubAttachRequest { events: ClassSet::METADATA, ..request });
        harness.read("test-sub");
        // A chmod opens a burst, whose closing read stats the file.
        harness.inject("/anchor", FsEvent::Changed(ClassSet::METADATA));
        harness.advance_to_read("test-sub");
        let (profile, now) = (harness.watch("test-sub").profile(), harness.now());
        let mut engine = harness.into_engine();
        assert_eq!(
            engine.profiles.get(profile).and_then(crate::model::Profile::kind),
            Some(ResourceKind::File)
        );

        let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
    }

    // No test forges a probe armed in a phase that mints none: a probe's correlation lives on a
    // state-resident `ProbeSlot`, armed only through its owning phase's typed transition, so the
    // (state, phase) mismatch cannot be reached without forging an invalid state. `ProbeSlot`'s own
    // tests are in `model/probe.rs`.

    // ---- an anchor's loss, as the pure step leaves it ----

    /// A Seed's walk that finds nothing at the anchor is its loss: the watch holds no anchor, and
    /// is sent down its path.
    #[test]
    fn a_seeds_walk_that_finds_nothing_at_the_anchor_is_its_loss() {
        let (mut engine, profile, _sub, _resource, now) = engine_with_root_sub();
        let out = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, now + SETTLE);
        let live = engine.profiles.get(profile).unwrap();
        assert!(!live.state().holds_anchor());
        assert!(out.descents.contains(&profile), "it looks down its path in the step's round");
        assert_eq!(live.baseline(), &Baseline::Unset, "no read set one");
        assert!(live.view().is_none());
        let has_diagnostic =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn fs_event_removed_at_anchor_active_ends_its_burst() {
        let (mut engine, profile, _sub, root, now) = engine_with_root_sub();
        let now = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
        // Drive a Standard burst: a listing's change, all a directory raises.
        let _ = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        assert!(matches!(
            engine.profiles.get(profile).unwrap().state(),
            ProfileState::Active(_, _)
        ));
        // Now Removed at anchor → its loss.
        let out = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            now,
        );
        let live = engine.profiles.get(profile).unwrap();
        assert!(matches!(live.state(), ProfileState::Pending(_)), "{:?}", live.state());
        assert_eq!(
            live.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(dir_snapshot(&[]))),
            "baseline kept across the loss",
        );
        assert!(live.view().is_none());
        // watch_demand on anchor → 0; its watch let go.
        assert_eq!(engine.tree.get(root).unwrap().watch_demand(), 0);
        assert!(asks(&engine.tree, &out).contains(&(root, None)), "{:?}", out.asks);
    }

    /// A departure (Removed/Renamed/Revoked) at the anchor of a Profile at rest is its loss: its
    /// claim on the anchor is let go, so that a later reap releases nothing twice, and its view
    /// dropped — it refers to a now-vanished slot — while the baseline stays, for the anchor's return
    /// to be measured against.
    #[test]
    fn fs_event_removed_at_anchor_idle_releases_watch_and_keeps_baseline() {
        let (mut engine, profile, _sub, root, now) = engine_with_root_sub();
        let now = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
        assert_eq!(engine.tree.get(root).unwrap().watch_demand(), 1);
        assert!(engine.profiles.get(profile).unwrap().view().is_some());

        let _ = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            now,
        );

        assert_eq!(engine.tree.get(root).unwrap().watch_demand(), 0);
        let live = engine.profiles.get(profile).unwrap();
        assert!(!live.state().holds_anchor());
        assert_eq!(
            live.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(dir_snapshot(&[]))),
            "baseline kept across the loss",
        );
        assert!(live.view().is_none());
    }

    // ---- a note at a slot no watch holds ----

    /// A note at a slot no watch holds — one the kernel queued before the slot's watch was let go —
    /// is said unwatched and moves nothing: here at the anchor of a watch its read was denied, which
    /// a note there would otherwise send down its path.
    #[test]
    fn fs_event_for_unwatched_resource_emits_diagnostic() {
        let mut harness = Harness::new(["/p/w/"]);
        harness.want(anchor_request("w", "/p/w"));
        harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        let profile = harness.watch("w").profile();
        let anchor = harness.engine().profiles.get(profile).expect("parked").resource();

        let note = FsEvent::Changed(ClassSet::STRUCTURE);
        let out = harness.step(Input::FsEvent { resource: anchor, event: note });

        let line = Diagnostic::EventOnUnwatchedResource { resource: anchor };
        assert!(out.diagnostics.contains(&line), "{:?}", out.diagnostics);
        assert_eq!(harness.watch("w").label(), StateLabel::Parked, "and moves nothing");
    }

    // ---- TimerExpired dispatch ----

    #[test]
    fn timer_expired_stale_id_emits_diagnostic() {
        let mut engine = Engine::new();
        let bogus = specter_core::TimerId::from(99_999);
        let out = engine.dispatch(
            Input::TimerExpired {
                profile: specter_core::ProfileId::default(),
                kind: crate::model::TimerKind::Settle,
                id: bogus,
            },
            Instant::now(),
        );
        let stale = out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleTimer { .. }));
        assert!(stale);
    }

    // ---- an overflow meets a zombie's burst ----

    /// A zombie's burst — its last Sub detached while its walk is in flight — is reseeded in place
    /// as any burst an overflow meets: its walk replaced by one read and no wire `Cancel`, and its
    /// reap left to the burst's end.
    #[test]
    fn sensor_overflow_reseeds_a_zombies_burst_in_place() {
        let mut harness = seeding();
        let profile = harness.watch("test-sub").profile();
        harness.unwant("test-sub");
        let mut engine = harness.into_engine();
        let walk = engine
            .probe_correlation(profile)
            .expect("fixture: a Seed's walk is in flight from its birth");
        assert!(
            matches!(
                engine.profiles.get(profile).unwrap().state().burst_finish(),
                Some(BurstFinish::Reap { .. })
            ),
            "fixture: burst marked Reap by detaching the last Sub",
        );

        let out = engine.dispatch(Input::SensorOverflow, Instant::now());

        assert!(probes(&out, profile), "one read and no Cancel; got {:?}", out.probe_ops());
        assert!(
            engine.probe_correlation(profile).is_some_and(|read| read != walk),
            "the walk is replaced"
        );
        assert!(
            matches!(
                engine.profiles.get(profile).map(|p| p.state().burst_finish()),
                Some(Some(BurstFinish::Reap { .. }))
            ),
            "the zombie is kept, to be reaped at its burst's end",
        );
        let _ = engine.cancel_all_probes();
    }

    // ---- a burst outlives its last watch ----

    /// The last Sub to leave a running burst sets the floor it winds down at: here `fast`'s, the
    /// slower Sub having left first. No Sub remains for the registry to fold one from.
    #[test]
    fn zombie_burst_opens_its_windows_for_its_last_subs_settle() {
        let mut harness = Harness::new(["/anchor/"]);
        for (name, millis) in [("fast", 50), ("slow", 200)] {
            let request = anchor_request(name, "/anchor");
            let settle = Duration::from_millis(millis);
            let parameters = SubParameters { settle, ..request.parameters };
            harness.want(SubAttachRequest { events: DEFAULT_EVENTS, parameters, ..request });
        }
        let profile = harness.watch("fast").profile();
        let resource = harness.engine().profiles.get(profile).expect("attached").resource();
        harness.unwant("slow");
        harness.unwant("fast");
        let mut engine = harness.into_engine();
        assert_eq!(
            engine.profiles.get(profile).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { settle: Duration::from_millis(50) }),
        );

        // The listing's change meets the Seed's walk, whose answer rests the burst for the look it
        // owes, and the look's for the window's close.
        let now = Instant::now();
        let _ = engine.dispatch(
            Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
        crate::testkit::drain_due(&mut engine, now);
        let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
        assert_eq!(engine.next_deadline(), Some(now + Duration::from_millis(50)));
        let _ = engine.cancel_all_probes();
    }

    // ---- a run's Effect carries the slot its sort reads ----

    /// A subtree Effect carries its anchor's slot, captured where the fire makes it: a step's Effects
    /// are sorted by it, with no lookup of the engine.
    #[test]
    fn subtree_effect_target_is_anchor_at_emission() {
        let mut harness = reading();
        let fired = harness.conclude("test-sub");
        let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
        let profile = harness.watch("test-sub").profile();
        let anchor = harness.engine().profiles.get(profile).expect("its run awaited").resource();
        assert_eq!(effect.key(), EffectKey::Subtree { sub: effect.sub, profile });
        assert_eq!(effect.sort_key(), (effect.sub, anchor));
    }

    // ---------- An anchor's loss, at each origin ----------
    //
    // Per-origin assertions that every dispatch path that says an anchor lost or refused reaches
    // `Engine::discard_anchor`, read by the kind the Profile holds of its anchor going with it — a
    // Seed's walk and a Standard one through each pre-fire helper
    // (`dispatch_pre_fire_{vanished,failed}`), both rebase routes
    // (`dispatch_rebase_{vanished,failed}`), and the anchor-terminal event — so the discard cannot
    // regress at any one of them without a test failure.

    /// The kind `test-sub`'s Profile holds of its anchor.
    fn kind(harness: &Harness) -> Option<ResourceKind> {
        let profile = harness.watch("test-sub").profile();
        harness.engine().profiles.get(profile).and_then(crate::model::Profile::kind)
    }

    #[test]
    fn dispatch_pre_fire_vanished_seed_clears_profile_kind() {
        let mut harness = seeding();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "the look that found it kinded it");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Seed-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_failed_seed_clears_profile_kind() {
        let mut harness = seeding();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "the look that found it kinded it");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
        assert_eq!(kind(&harness), None, "Seed-Failed must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_vanished_standard_clears_profile_kind() {
        let mut harness = reading();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-dispatch");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Standard-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_failed_standard_clears_profile_kind() {
        let mut harness = reading();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-dispatch");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        assert_eq!(kind(&harness), None, "Standard-Failed must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_rebase_vanished_clears_profile_kind() {
        let mut harness = rebasing();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-rebase");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Rebase-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_rebase_failed_clears_profile_kind() {
        let mut harness = rebasing();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-rebase");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
        assert_eq!(kind(&harness), None, "Rebase-Failed must clear the cached anchor kind");
    }

    #[test]
    fn lose_anchor_clears_profile_kind() {
        let mut harness = seeding();
        harness.read("test-sub");
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached post-Seed-Ok");
        harness.disk_mut().remove("/anchor");
        harness.inject("/anchor", FsEvent::Gone(Departure::Removed));
        assert_eq!(kind(&harness), None, "anchor terminal event must clear the cached anchor kind");
    }

    /// An anchor lost mid-burst ends the burst: the Profile holds no anchor and no claim on it, and
    /// is sent down its path. A second loss said of it changes nothing: it holds none to discard.
    #[test]
    fn an_anchor_lost_mid_burst_ends_its_burst() {
        let mut harness = seeding();
        harness.read("test-sub");
        // Re-enter Active: a write heard at `a` opens a Standard burst, resting for its read.
        harness.disk_mut().write("/anchor/a", 1);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        let profile = harness.watch("test-sub").profile();
        let mut engine = harness.into_engine();
        assert!(
            matches!(engine.profiles.get(profile).unwrap().state(), ProfileState::Active(_, _)),
            "harness pre-condition: Profile is Active",
        );

        let mut out = StepOutput::default();
        engine.lose_anchor(profile, &mut out);

        let live = engine.profiles.get(profile).expect("Profile lives");
        assert!(matches!(live.state(), ProfileState::Pending(_)), "{:?}", live.state());
        assert!(live.kind().is_none(), "its kind goes with its anchor");
        assert_eq!(engine.tree.get(live.resource()).map(Resource::watch_demand), Some(0));
        assert!(out.descents.contains(&profile));

        let mut again = StepOutput::default();
        engine.lose_anchor(profile, &mut again);
        assert!(again.descents.is_empty() && again.asks.is_empty(), "nothing sent or asked");
    }

    // ---- a chain Profile's window ----

    /// A chain verdict reconciles whatever its Profile holds: the shape pre-check runs ahead of the
    /// fold override, so a burst born fold-latched on a chain Profile folds nothing and the pass
    /// mints. No input arms a chain Profile — an absorb addressed to a template arms its matches'
    /// Profiles — so the window is armed here through the Profile's own edge.
    #[test]
    fn absorb_window_is_inert_for_discovery() {
        let mut harness = Harness::new(["/data/"]);
        harness.want(crate::testkit::discovery_request("disc", "/data/*"));
        harness.read("disc");
        let (sub, profile, t1) =
            (harness.watch("disc").id(), harness.watch("disc").profile(), harness.now());
        let mut engine = harness.into_engine();
        let template = engine.profiles.get_mut(profile).expect("at rest");
        let data = template.resource();
        template.arm_absorb(t1 + Duration::from_mins(1), specter_core::AbsorbMode::PersistUntil);

        let _ = engine.dispatch(
            Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            t1,
        );
        assert!(
            engine.profiles.get(profile).unwrap().state().is_fold_latched(),
            "premise: the burst is born fold-latched under the window",
        );
        // `x`, seen for the first time, reopens the pass; the read a `DISCOVERY_SETTLE` on mints it.
        let verified = crate::testkit::conclude_with(
            &mut engine,
            profile,
            || proven(specter_core::testkit::dir_snapshot(&[("x", EntryKind::Dir, 1)])),
            t1,
        );
        assert_eq!(engine.subs.minted(sub).len(), 1, "the pass mints under the window");
        assert!(
            !verified
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::QuiescenceAbsorbed { .. })),
            "a chain verdict folds nothing",
        );
        let _ = engine.cancel_all_probes();
    }

    // ---------- Property tests ----------

    mod props {
        use super::*;
        use proptest::prelude::*;

        /// Each property generates a sequence of opaque "actions" for the engine to dispatch, then
        /// asserts a global invariant. We don't generate random `ResourceIds` — the resource always
        /// exists from a fresh attach.
        #[derive(Clone, Copy, Debug)]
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

        /// Apply `action` to a freshly-attached single-Profile engine; collect the `StepOutput` of
        /// each step it takes, and note in `last` what they emitted for the next action to answer.
        fn run_action(
            engine: &mut Engine, sub: specter_core::SubId, resource: ResourceId, action: Action,
            t: &mut Instant, last: &mut Last,
        ) -> Vec<StepOutput> {
            let profile = engine.subs.get(sub).unwrap().profile();
            let outs = match action {
                Action::FsEvent(event) => {
                    vec![engine.dispatch(Input::FsEvent { resource, event }, *t)]
                }
                Action::AdvanceTime(millis) => {
                    *t += Duration::from_millis(u64::from(millis));
                    let mut timers = Vec::new();
                    while let Some(entry) = engine.pop_expired(*t) {
                        timers.push(engine.dispatch(
                            Input::TimerExpired {
                                profile: entry.profile,
                                kind: entry.kind,
                                id: entry.id,
                            },
                            *t,
                        ));
                    }
                    timers
                }
                Action::Probe => {
                    let snapshot = dir_snapshot(&[]);
                    let correlation = last.probe.unwrap_or_default();
                    vec![engine.dispatch(
                        Input::ProbeResponse(ProbeResponse {
                            owner: profile,
                            correlation,
                            outcome: ProbeOutcome::SubtreeProven {
                                snapshot,
                                authority: ProofAuthority::Authoritative,
                            },
                        }),
                        *t,
                    )]
                }
                Action::ProbeVanished => {
                    let correlation = last.probe.unwrap_or_default();
                    vec![engine.dispatch(
                        Input::ProbeResponse(ProbeResponse {
                            owner: profile,
                            correlation,
                            outcome: ProbeOutcome::Vanished,
                        }),
                        *t,
                    )]
                }
                Action::ProbeFailed(errno) => {
                    let correlation = last.probe.unwrap_or_default();
                    vec![engine.dispatch(
                        Input::ProbeResponse(ProbeResponse {
                            owner: profile,
                            correlation,
                            outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno }),
                        }),
                        *t,
                    )]
                }
                Action::EffectComplete => {
                    let completion = match &last.effect {
                        Some(effect) => EffectCompletion::new(effect, EffectOutcome::Ok),
                        // Nothing fired yet: a completion no run awaits.
                        None => EffectCompletion {
                            key: EffectKey::Subtree { sub, profile },
                            correlation: CorrelationId::default(),
                            outcome: EffectOutcome::Ok,
                        },
                    };
                    vec![engine.dispatch(Input::EffectComplete(completion), *t)]
                }
            };

            for out in &outs {
                last.probe = first_probe_correlation(out).or(last.probe);
                if let Some(effect) = out.effects().last() {
                    last.effect = Some(effect.clone());
                }
            }

            outs
        }

        /// [`engine_with_root_sub`], and what its attach left to answer: its Seed's read. Every read
        /// the actions answer is a walk of the subtree, which a listing answers as a walker does.
        fn fresh_engine_with_sub() -> (Engine, specter_core::SubId, ResourceId, Instant, Last) {
            let (engine, profile, sub, resource, now) = engine_with_root_sub();
            let probe = engine.probe_correlation(profile);
            (engine, sub, resource, now, Last { probe, effect: None })
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 64,
                ..ProptestConfig::default()
            })]

            /// At most one outstanding ProbeRequest per Profile. Track outstanding probes via
            /// emit/cancel/respond; assert ≤ 1.
            #[test]
            fn prop_at_most_one_outstanding_probe(
                actions in prop::collection::vec(arb_action(), 0..16),
            ) {
                let (mut engine, sub, resource, mut t, mut last) =
                    fresh_engine_with_sub();

                // attach_sub's Seed reads at its birth: its probe is outstanding before any action.
                let mut outstanding = u32::from(last.probe.is_some());

                for action in actions {
                    let was_probe = matches!(
                        action,
                        Action::Probe | Action::ProbeVanished | Action::ProbeFailed(_)
                    );
                    for out in run_action(&mut engine, sub, resource, action, &mut t, &mut last) {
                        // Each Probe op increments; each Cancel and each accepted ProbeResponse
                        // decrements. (We treat "any Probe op emitted" as +1 and "any Cancel emitted"
                        // as -1; the test doesn't care about the difference, only that the running
                        // count stays ≤ 1.)
                        let probes_emitted = probe_requests(&out).count();
                        let cancels_emitted = out
                            .probe_ops()
                            .values()
                            .filter(|op| matches!(op, ProbeOp::Cancel { .. }))
                            .count();

                        outstanding = outstanding
                            .saturating_add(u32::try_from(probes_emitted).unwrap_or(0))
                            .saturating_sub(u32::try_from(cancels_emitted).unwrap_or(0));

                        // If a ProbeResponse action was injected and didn't cause a stale-diagnostic,
                        // the outstanding probe is consumed.
                        if was_probe {
                            let stale = out.diagnostics.iter().any(|diagnostic| {
                                matches!(diagnostic, Diagnostic::StaleProbeResponse { .. })
                            });
                            if !stale {
                                outstanding = outstanding.saturating_sub(1);
                            }
                        }

                        prop_assert!(
                            outstanding <= 1,
                            "outstanding probes per profile = {} > 1",
                            outstanding,
                        );
                    }
                }
                let _ = engine.cancel_all_probes();
            }

            /// No input sequence panics the step, a debug build's tripwires included.
            #[test]
            fn prop_step_is_total(
                actions in prop::collection::vec(arb_action(), 0..32),
            ) {
                let (mut engine, sub, resource, mut t, mut last) =
                    fresh_engine_with_sub();
                for action in actions {
                    let _ = run_action(&mut engine, sub, resource, action, &mut t, &mut last);
                }
                let _ = engine.cancel_all_probes();
            }
        }
    }
}
