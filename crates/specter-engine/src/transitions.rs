//! What a step does with an event, an overflow, a walk's answer, a timer, a run's end or an `absorb`,
//! at each Profile it reaches: through its burst, or to its anchor's loss.

use crate::Engine;
use crate::claim::{reask_watch, release_watch};
use crate::coverage::CoverageClass;
use crate::engine::is_timer_referenced;
use crate::graft::{Commit, PriorView, claim_departed, graft, release_view};
use crate::model::{
    ActiveBurst, AwaitVerdict, ClaimKey, Deadline, DescentFinding, EntryNote, OrphanVerdict,
    PathScope, PathSet, PostFirePhase, PreFirePhase, QuiescenceVerdict, Reach, TimerKind,
    TreeSnapshot, Watch, WatchState, WindowReopening, quiescence_verdict, reopens,
};
use crate::output::StepOutput;
use crate::probe::ProbeRoute;
use smallvec::SmallVec;
use specter_core::{
    AbsorbMode, ClassSet, CorrelationId, Denial, DescentWitness, Diagnostic, EffectCompletion,
    EffectKey, EffectOutcome, FsEvent, NonEmptyPathSet, ProbeFailure, ProbeOutcome, ProbeResponse,
    ProofAuthority, ReapTrigger, ResourceId, ResourceKind, SubId, SubRef, TimerId, WatchId,
    WindowTrigger, diff_leaf,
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
    /// 2. The watches that stand or wait at the slot: a departure is the slot's object leaving its
    ///    name ([`Self::depart`]), a change has them look again ([`Self::reobserve`]). Neither reads
    ///    the note's classes: a watch's claim above its anchor registers STRUCTURE alone, so a note
    ///    of another class reaches it only at a slot a wider claim shares, and has it look as a
    ///    listing's does.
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

        let classes = match event {
            FsEvent::Changed(classes) => {
                self.reobserve(id, out);
                classes
            }
            FsEvent::Gone(_) => {
                self.depart(id, out);
                departure_class(resource_kind)
            }
        };

        // Find covering Profiles (anchor or any covering ancestor); the event dispatches to each in
        // encounter order.
        let covering = crate::coverage::covering_watches(
            &self.tree,
            &self.watches,
            id,
            &mut self.coverage_scratch,
        );
        if covering.is_empty() && out.descents.is_empty() && out.doubts.is_empty() {
            // No consumer: no Profile covers the slot, and the note sent no watch down its path, to
            // find its anchor or to say whether it still holds it — a claim that does nothing with
            // a note is no consumer of it, as a held watch's on its anchor's directory is of an entry
            // made beside its anchor. Distinct from `EventOnUnwatchedResource` (the `watch_demand ==
            // 0` race earlier) so log levels can diverge.
            out.diagnostics.push(Diagnostic::EventNoConsumer { resource: id });
            return;
        }

        // Class-aware routing: per-Profile dispatch reads `classes` against the Profile's `events`,
        // its Sub's mask.
        for (watch, class) in covering {
            let Some((is_anchor, watch_events)) =
                self.watches.get(watch).map(|w| (w.anchor() == id, w.events()))
            else {
                continue;
            };

            let outcome = if is_anchor && matches!(event, FsEvent::Gone(_)) {
                // An anchor's departure, which no mask opts out of.
                self.depart_anchor(watch, out)
            } else if !watch_events.intersects(classes) {
                // An event whose classes the Profile's `events` hold none of drops here, before
                // `drive_burst` tells the pre-fire or post-fire burst — at the anchor as below it:
                // a slot two claims share reports the classes either registered.
                out.diagnostics.push(Diagnostic::EventClassDropped {
                    resource: id,
                    event,
                    profile: watch,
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
                    profile: watch,
                });
                continue;
            } else {
                // A change that passes the filter, or a covered descendant's departure, drives the
                // burst; the next probe response reconciles a departed slot through the
                // diff-against-prior pass.
                self.drive_burst(watch, &note, NoteOrigin::Event, now, out)
            };
            if outcome == DriveOutcome::Absorbed {
                out.diagnostics.push(Diagnostic::EventAbsorbedByRun {
                    profile: watch,
                    resource: id,
                    event,
                });
            }
        }
    }

    /// Dispatch a [`ProbeResponse`] to the read its owner has in flight: a pre-fire burst's
    /// ([`Self::dispatch_pre_fire`]) or a post-fire one's ([`Self::dispatch_rebase`]), each handed
    /// the answer whole.
    ///
    /// A response that answers no read in flight — its owner gone, its read cancelled or sent again
    /// ([`Self::probe_gate`]) — changes nothing and says [`Diagnostic::StaleProbeResponse`]. One
    /// that does has its slot disarmed before its answer is dispatched, so no answer is dispatched
    /// twice. An answer of another kind than the anchor's is the walker's breach, which the
    /// certifier's kind guard catches ([`Self::certify_probe_response`]).
    pub(crate) fn on_probe_response(
        &mut self, response: ProbeResponse, now: Instant, out: &mut StepOutput,
    ) {
        let watch = response.owner;
        let received = response.correlation;

        // One resolution yields the gated correlation *and* the routing class. The route is captured
        // with the gate — before the disarm — so it stays valid through dispatch (disarm empties
        // the slot but leaves the carrier variant intact). An absent gate or a `received` mismatch
        // is every stale path.
        let Some((_, route)) = self.probe_gate(watch).filter(|&(c, _)| c == received) else {
            out.diagnostics
                .push(Diagnostic::StaleProbeResponse { owner: watch, correlation: received });
            return;
        };
        let consumed = self.take_owner_probe(watch);
        debug_assert_eq!(
            consumed,
            Some(received),
            "consume-once: state-slot disarm must yield the gated correlation \
             (profile = {watch:?})",
        );
        #[cfg(debug_assertions)]
        self.dispatch_ledger.record(watch, received);

        match route {
            ProbeRoute::Verifying { reach, target, sent } => {
                self.dispatch_pre_fire(watch, reach, target, sent, response.outcome, now, out);
            }
            ProbeRoute::Rebasing { target } => {
                self.dispatch_rebase(watch, target, response.outcome, now, out);
            }
        }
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
        &mut self, watch: WatchId, target: ResourceId, outcome: ProbeOutcome, last: bool,
        now: Instant, out: &mut StepOutput,
    ) -> CertifiedResponse {
        let (answer, authority) = match outcome {
            ProbeOutcome::AnchorOk(leaf) => {
                (TreeSnapshot::File(leaf), ProofAuthority::Authoritative)
            }
            ProbeOutcome::SubtreeProven { snapshot, authority } => {
                (TreeSnapshot::Dir(snapshot), authority)
            }
            ProbeOutcome::Vanished => return CertifiedResponse::Vanished,
            ProbeOutcome::Failed(failure) => return CertifiedResponse::Failed(failure),
        };

        let Some((denial, prior_kind)) =
            self.watches.get(watch).map(|w| (w.scan_config().denial(), w.kind()))
        else {
            debug_assert!(
                false,
                "certify_probe_response: absent Profile {watch:?} — \
                 probe_gate dispatches only on Active(Verifying | Rebasing)",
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
                 for kind {prior_kind:?} (profile = {watch:?})",
            );
            out.diagnostics.push(Diagnostic::AnchorKindMismatch {
                profile: watch,
                prior_kind,
                response_kind,
            });
            self.lose_anchor(watch, out);
            return CertifiedResponse::Degraded;
        }

        // At its ceiling a bounded proof goes on over what was read, naming what it went on without
        // before the pass that follows.
        let authority = match (authority, denial) {
            (ProofAuthority::Undischarged { denied }, Denial::Bound) if last => {
                self.narrate_denied(watch, &denied, out);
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
        match self.commit(watch, target, answer, out) {
            Some(commit) => CertifiedResponse::Read(self.window_reopening(watch, target, &commit)),
            None => {
                debug_assert!(
                    false,
                    "certify_probe_response: the view could not take an answer at its walk's root \
                     (profile = {watch:?}, target = {target:?})",
                );
                self.abandon_burst(watch, now, out);
                CertifiedResponse::Degraded
            }
        }
    }

    /// What `commit`, the answer of `id`'s walk rooted at `target`, reopens the burst's window for
    /// ([`reopens`]), against what the walk covered, what was noted while it ran and what the burst
    /// owes. Nothing where the commit was the Profile's first read, which is its baseline, and
    /// nothing past its fire: a rebase's cut proves nothing.
    fn window_reopening(
        &self, id: WatchId, target: ResourceId, commit: &Commit,
    ) -> Option<WindowReopening> {
        let watch = self.watches.get(id)?;
        let burst = watch.pre_fire_burst()?;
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
            watch.scan_config().proof_classes(),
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
        &mut self, watch: WatchId, reach: Reach, target: ResourceId, sent: Instant,
        outcome: ProbeOutcome, now: Instant, out: &mut StepOutput,
    ) {
        let last = reach == Reach::Close && self.is_deadline_reached(watch);
        match self.certify_probe_response(watch, target, outcome, last, now, out) {
            CertifiedResponse::Read(reopening) => {
                self.dispatch_pre_fire_read(watch, reopening, reach, sent, now, out);
            }
            CertifiedResponse::Unread(denied) => {
                self.dispatch_pre_fire_unread(watch, denied, reach, sent, now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_pre_fire_vanished(watch, target, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_pre_fire_failed(watch, target, reach, sent, failure, now, out);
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
        &mut self, watch: WatchId, target: ResourceId, outcome: ProbeOutcome, now: Instant,
        out: &mut StepOutput,
    ) {
        match self.certify_probe_response(watch, target, outcome, true, now, out) {
            CertifiedResponse::Read(_) => self.dispatch_rebase_read(watch, now, out),
            CertifiedResponse::Unread(denied) => {
                self.dispatch_rebase_unread(watch, denied.iter(), now, out);
            }
            CertifiedResponse::Vanished => {
                self.dispatch_rebase_vanished(watch, target, now, out);
            }
            CertifiedResponse::Failed(failure) => {
                self.dispatch_rebase_failed(watch, target, failure, now, out);
            }
            CertifiedResponse::Degraded => {}
        }
    }

    /// Commit `answer`, a walk's answer at `target` that read all it was sent for, to `id`'s view:
    /// a directory's through [`graft`], which brings the claims under `target` to it; a file anchor's
    /// leaf in place ([`crate::model::Watch::install_view_file`]), its diff of the two leaves, or
    /// of the leaf alone where the view held none, and its watch asked for again where it departed
    /// ([`claim_departed`]). Returns what it committed; `None` where the view holds no place for
    /// it, which changes nothing.
    ///
    /// The answer's kind is the Profile's: [`Engine::certify_probe_response`] checked it.
    #[must_use]
    pub(crate) fn commit(
        &mut self, id: WatchId, target: ResourceId, answer: TreeSnapshot, out: &mut StepOutput,
    ) -> Option<Commit> {
        match answer {
            TreeSnapshot::Dir(listing) => {
                graft(id, target, &listing, &mut self.tree, &mut self.watches, out)
            }
            TreeSnapshot::File(leaf) => {
                let watch = self.watches.get_mut(id)?;
                let prior = watch.view_file().cloned();
                let commit = Commit {
                    diff: diff_leaf(prior.as_ref(), &leaf),
                    prior: PriorView::new(prior.map(TreeSnapshot::File), watch.baseline()),
                    answer: TreeSnapshot::File(leaf.clone()),
                };
                watch.install_view_file(leaf);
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
        &mut self, watch: WatchId, kind: TimerKind, id: TimerId, now: Instant, out: &mut StepOutput,
    ) {
        if !is_timer_referenced(&self.watches, watch, kind, id) {
            out.diagnostics.push(Diagnostic::StaleTimer { id });
            return;
        }
        match kind {
            TimerKind::Settle => self.on_settle_expired(watch, now, out),
            TimerKind::BurstDeadline => self.on_burst_deadline_expired(watch, now, out),
        }
    }

    /// A resting burst's timer popped: it takes the read it rests for where that read is due
    /// ([`crate::model::PreFireBurst::rest`]) — a look, or its closing read — and rests again where
    /// a note moved it later ([`Engine::transition_to_batching`]).
    ///
    /// **Preconditions** (guaranteed by [`is_timer_referenced`] upstream): `Profile.state ==
    /// Active(PreFire(_))` and `burst.phase == PreFirePhase::Batching { timer == popped_id }`. The
    /// defensive early returns below cover a timer stepped by hand, past `pop_expired`.
    pub(crate) fn on_settle_expired(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        let (Some(burst), Some(settle)) =
            (self.watches.get(watch).and_then(Watch::pre_fire_burst), self.settle(watch))
        else {
            return;
        };
        if !matches!(burst.phase, PreFirePhase::Batching { .. }) {
            return;
        }
        match burst.rest(settle) {
            (_, at) if now < at => self.transition_to_batching(watch, out),
            (reach, _) => self.transition_to_verifying(watch, reach, now, out),
        }
    }

    /// Dispatch a [`crate::Input::EffectComplete`].
    ///
    /// The completion's key names its run's Profile ([`EffectKey::profile`] is O(1)): a watch the
    /// map holds counts it in the run its burst awaits, and a number the map lacks is a run kept
    /// past its watch, where one is ([`crate::model::Watches::note_orphan_completion`]).
    ///
    /// A watch's run is told how the command ended and what it was handed, which joins what the run
    /// failed (`PostFireBurst::failed`) where its run counts it, the baseline moving over none of
    /// it: the whole subtree where a subtree Effect failed, and a failed per-file Effect's file,
    /// the path of the slot its key names. The awaited run owns its count and its zero-edge
    /// ([`crate::model::Watch::note_effect_completion`]); this routes the verdict, matched by value:
    /// - `Ended` ⇒ the run ended ([`Engine::end_run`]), and the baseline moves over the run's input,
    ///   but for what failed ([`Engine::rebase_baseline`]), so a rebase that cannot read leaves that
    ///   input consumed. Then the run's one read is sent at once ([`Engine::rebase_walk`],
    ///   [`Engine::transition_to_rebasing`]) — probe-first, no driving FS event to debounce — or,
    ///   where the run left nothing to read, the burst ends at `now` ([`Engine::restart_or_finish`]),
    ///   restarting on what its residual names.
    /// - `Decremented` ⇒ stay Awaiting.
    /// - `Unawaited` ⇒ a completion no run awaits ([`Engine::narrate_unawaited`]).
    ///
    /// A run kept past its watch has no baseline, and is told how the command ended alone. Its last
    /// completion says a failure under its watch's name ([`Diagnostic::RunFailed`]) and the watch
    /// gone ([`Diagnostic::ProfileReaped`]), and rests what it held ([`Engine::sweep_draining`]).
    pub(crate) fn on_effect_complete(
        &mut self, completion: EffectCompletion, now: Instant, out: &mut StepOutput,
    ) {
        let EffectCompletion { key, correlation, outcome } = completion;
        let id = key.profile();
        match self.watches.get_mut(id) {
            Some(watch) => {
                let failure = match (outcome, key) {
                    (EffectOutcome::Ok, _) => None,
                    (EffectOutcome::Failed(ended), EffectKey::Subtree { .. }) => {
                        Some((ended, PathScope::Whole))
                    }
                    // A slot another watch's release reaped while the run was in flight resolves no
                    // path: the whole subtree, so the baseline moves less, never more.
                    (EffectOutcome::Failed(ended), EffectKey::PerFile { resource, .. }) => Some((
                        ended,
                        self.tree.path_of(resource).map_or(PathScope::Whole, |file| {
                            PathScope::Paths(std::iter::once(file).collect())
                        }),
                    )),
                };
                match watch.note_effect_completion(correlation, failure) {
                    AwaitVerdict::Decremented => {}
                    // `Awaiting` commits nothing, so the view is still the tree the fire was decided
                    // on, and the baseline moves to it here, once: a run that left nothing to read
                    // ends on this move, the residual's paths holding their fire-time state there.
                    AwaitVerdict::Ended(end) => {
                        self.end_run(id, end, now, out);
                        self.rebase_baseline(id);
                        match self.rebase_walk(id) {
                            Some((target, obligation)) => {
                                self.transition_to_rebasing(id, target, obligation, now, out);
                            }
                            None => self.restart_or_finish(id, now, out),
                        }
                    }
                    // An Effect no run awaits: an earlier run's, whose burst a refusal of its anchor
                    // ended mid-run, the Profile perhaps having fired again since.
                    AwaitVerdict::Unawaited => {
                        self.narrate_unawaited(key, correlation, outcome, out);
                    }
                }
            }
            None => {
                let failure = match outcome {
                    EffectOutcome::Ok => None,
                    EffectOutcome::Failed(ended) => Some(ended),
                };
                match self.watches.note_orphan_completion(&mut self.tree, id, correlation, failure)
                {
                    OrphanVerdict::Decremented => {}
                    OrphanVerdict::Ended(sub, end) => {
                        if let Some(failures) = end.failures {
                            out.diagnostics.push(Diagnostic::RunFailed {
                                sub,
                                profile: id,
                                commands: end.commands,
                                failures,
                            });
                        }
                        out.diagnostics.push(Diagnostic::ProfileReaped {
                            profile: id,
                            via: ReapTrigger::DeferredFromBurst,
                        });
                        self.sweep_draining(out);
                    }
                    OrphanVerdict::Unawaited => {
                        self.narrate_unawaited(key, correlation, outcome, out);
                    }
                }
            }
        }
    }

    /// A completion no run awaits, of `key`'s Effect minted `correlation`, whose command ended as
    /// `outcome`: a line says all three, which nothing else says, by the Sub the registry holds
    /// ([`Diagnostic::EffectCompleteUnawaited`]), or by its number where the registry no longer holds
    /// it ([`Diagnostic::EffectCompleteForUnknownSub`]).
    fn narrate_unawaited(
        &self, key: EffectKey, correlation: CorrelationId, outcome: EffectOutcome,
        out: &mut StepOutput,
    ) {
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
    /// - **`Active(_)`, past its conclusion** ([`WatchState::has_concluded`]) — it keeps its place
    ///   and owes the whole subtree ([`Engine::owe_whole_subtree`]). A draining burst holds its fire
    ///   back until nothing holds it, and the closing read its release takes reads the whole subtree.
    ///   A run in flight is the run's to end: an overflow is stepped after the notes it stands for,
    ///   so one stepped while the command runs lost only what the run takes, which then absorbs the
    ///   whole subtree, the read an overflow asks for. A rebase in flight may have read before the
    ///   loss, so the burst it restarts reads the whole subtree.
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
        let watches: SmallVec<[WatchId; 8]> = self.watches.iter().map(|(id, _)| id).collect();

        for resource in bound {
            reask_watch(&mut self.tree, resource, out);
        }
        for id in watches {
            let Some(watch) = self.watches.get(id) else {
                continue;
            };
            match watch.state() {
                WatchState::Active(_) if watch.state().has_concluded() => {
                    self.owe_whole_subtree(id);
                }
                WatchState::Active(_) => self.reseed_burst(id, now, out),
                WatchState::Idle => self.start_seed_burst(id, None, now, out),
                WatchState::Pending(_) => {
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
        &mut self, id: WatchId, note: &EntryNote, origin: NoteOrigin, now: Instant,
        out: &mut StepOutput,
    ) -> DriveOutcome {
        let Some(watch) = self.watches.get(id) else {
            return DriveOutcome::Dropped;
        };
        match watch.state() {
            WatchState::Idle => {
                if watch.has_view() {
                    self.start_standard_burst(id, note.clone(), now, out);
                } else {
                    self.start_seed_burst(id, Some(note.clone()), now, out);
                }
                DriveOutcome::Opened
            }
            // A burst is told it. No caller hands over a watch without its anchor: an event's
            // dispatch filters it at the source, and a bind compares a view, which a held anchor
            // alone has. The gate says such a breach.
            WatchState::Active(_) | WatchState::Pending(_) => self.note(id, note, origin, now, out),
        }
    }

    /// Arm (or re-arm) the operator `absorb` window on each Profile `sub`'s watch fires on
    /// ([`crate::model::SubRegistry::firing`]) — the [`crate::Input::ArmAbsorb`] handler. Deriving
    /// a window's `(expiry, mode)` from the operator's `duration` is the one place this policy lives:
    /// `None` ⇒ a one-shot window one `settle` interval of that Profile wide
    /// ([`AbsorbMode::ConsumeOnFirst`], to cover a single expected replication); `Some(d)` ⇒ a
    /// `d`-wide window ([`AbsorbMode::PersistUntil`], to cover a run of them). A `--for 0s` yields
    /// `expiry == now`, which `is_absorb_window_live` reads inert — a harmless operator-owned no-op,
    /// no validation.
    ///
    /// [`Watch::arm_absorb`] sets the window **and** retro-latches any in-flight pre-fire burst in
    /// one operation (the reverse race — the replication's events opened a burst before the signal
    /// arrived — so a burst already batching folds too). A burst it latches holds nothing back
    /// ([`Watch::holds_ancestors`]): the draining watches are swept once the arms are done
    /// ([`Self::sweep_draining`]). A stale `sub`, or a template that holds no match, arms nothing.
    /// Each window narrates [`Diagnostic::AbsorbArmed`], in `firing`' order, so a `tail` sees every
    /// arm, not only the eventual [`Diagnostic::QuiescenceAbsorbed`] fold.
    pub(crate) fn on_arm_absorb(
        &mut self, sub: SubId, duration: Option<Duration>, now: Instant, out: &mut StepOutput,
    ) {
        for id in self.subs.firing(sub) {
            let Some(settle) = self.settle(id) else {
                continue;
            };
            let (expiry, mode) = match duration {
                Some(d) => (now + d, AbsorbMode::PersistUntil),
                None => (now + settle, AbsorbMode::ConsumeOnFirst),
            };
            let Some(watch) = self.watches.get_mut(id) else {
                continue;
            };
            watch.arm_absorb(expiry, mode);
            out.diagnostics.push(Diagnostic::AbsorbArmed { profile: id, mode });
        }
        self.sweep_draining(out);
    }

    /// Discard what `id` holds of its anchor — the one discard, under its two wrappers
    /// ([`Self::lose_anchor`], [`Self::refuse_anchor`]): the read it has in flight is cancelled,
    /// its view's claims and its claim on its anchor are let go, its burst ends, and the Profile
    /// holds no anchor, having seen `witness` of its path and come to rest on nothing
    /// ([`Watch::discard_anchor`]). The baseline stands, for the anchor's return to be measured
    /// against, and so does its claim above its anchor: the watch stands where it stood.
    ///
    /// Returns whether it held an anchor to discard: a second loss said of one anchor in a step
    /// changes nothing.
    ///
    /// A walk's answer reaches this with its slot disarmed already, so the cancel sends nothing
    /// there; an event's and a refusal's cancels a walk in flight.
    #[must_use]
    fn discard_anchor(
        &mut self, id: WatchId, witness: DescentWitness, out: &mut StepOutput,
    ) -> bool {
        let Some(anchor) =
            self.watches.get(id).filter(|watch| watch.state().holds_anchor()).map(Watch::anchor)
        else {
            return false;
        };
        self.cancel_owner_probe(id, out);
        release_view(id, &mut self.tree, &mut self.watches, out);
        release_watch(&mut self.tree, anchor, ClaimKey::Anchor(id), out);
        self.finish_burst_to_idle(id, out);
        if let Some(watch) = self.watches.get_mut(id) {
            watch.discard_anchor(witness);
        }
        true
    }

    /// `watch`'s anchor left its name — an event said so, a bind found another object there, or none,
    /// or a look found its path no longer reaches it — as what the Profile is doing takes it. While
    /// its run is awaited it is the run's: the command may have made it, so the run absorbs the whole
    /// subtree ([`Self::owe_whole_subtree`]), and the rebase sent at its end reads the anchor's path,
    /// a replaced anchor as any change the run made, whose commit asks for its watch again, and a
    /// gone one as the loss ([`Self::dispatch_rebase_vanished`]). Otherwise it is the loss
    /// ([`Self::lose_anchor`]).
    pub(crate) fn depart_anchor(&mut self, watch: WatchId, out: &mut StepOutput) -> DriveOutcome {
        match self.watches.get(watch).map(Watch::state) {
            Some(WatchState::Active(ActiveBurst::PostFire(burst)))
                if matches!(burst.phase, PostFirePhase::Awaiting(_)) =>
            {
                self.owe_whole_subtree(watch);
                DriveOutcome::Absorbed
            }
            _ => {
                self.lose_anchor(watch, out);
                DriveOutcome::Dropped
            }
        }
    }

    /// `watch`'s anchor was seen to go — its departure no run takes ([`Self::depart_anchor`]), a
    /// walk that found nothing at it, a walk's answer of another kind: the discard
    /// ([`Self::discard_anchor`]), its path seen incomplete, and the watch looks down its path in
    /// this step's round ([`Self::descend`]).
    ///
    /// "Anchor lost" and "anchor not there yet" are one state: a slot's identity is `(parent,
    /// segment)` and survives delete-and-recreate. Where the watch stands on its anchor's directory
    /// already, a name not there is believed on its first look, and a replacement on the disk is
    /// found by it: a file saved by rename never reads `pending`, and no later save's first note
    /// can meet a watch with no anchor. What the anchor returns with is measured against the baseline
    /// the loss left, or, where it was never read, against absence ([`Watch::note_appeared`]).
    fn lose_anchor(&mut self, watch: WatchId, out: &mut StepOutput) {
        if self.discard_anchor(watch, DescentWitness::Appeared, out) {
            out.descents.insert(watch);
        }
    }

    /// `watch`'s anchor refused it — its watch, by the slot's answer ([`Self::refuse`]), its read,
    /// by a walk denied at it, or the look down its path, by a lookup denied on the way
    /// ([`Self::descend`]): the discard ([`Self::discard_anchor`]), nothing seen of its path, of
    /// which a refusal says nothing, and the watch is stopped at `refusal`, as one refused the
    /// directory it would wait in is ([`Self::stop`]): it rests on the refusal, standing on the
    /// directory above the slot it was met at, whose next change has it look again. It does not look
    /// now: a look would meet the refusal again, the anchor's watch inside this step, its read a
    /// walk's round trip on, and a lookup at once. `refusal` is a refusal, never an absence
    /// ([`DescentFinding::is_refusal`]): an anchor found absent is lost, and looks at once
    /// ([`Self::lose_anchor`]).
    ///
    /// A read denied at each hold says its lines again at each: the watch held its anchor in between,
    /// so nothing it rests on says the denial is the same.
    pub(crate) fn refuse_anchor(
        &mut self, watch: WatchId, refusal: DescentFinding, out: &mut StepOutput,
    ) {
        if self.discard_anchor(watch, DescentWitness::Unobserved, out) {
            self.stop(watch, refusal, out);
        }
    }

    /// (pre-fire, read) — the walk read all it was sent for, its answer is committed, and the commit
    /// reopened the window as `reopening` says: the burst notes it ([`Engine::note_walk_read`]); a
    /// closing read's verdict follows ([`Self::dispatch_pre_fire_verdict`]), and a look reads on
    /// ([`Self::rest_or_close`]).
    fn dispatch_pre_fire_read(
        &mut self, watch: WatchId, reopening: Option<WindowReopening>, reach: Reach, sent: Instant,
        now: Instant, out: &mut StepOutput,
    ) {
        self.note_walk_read(watch, reopening, now);
        match reach {
            Reach::Look => self.rest_or_close(watch, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                watch,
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
        &mut self, watch: WatchId, denied: NonEmptyPathSet, reach: Reach, sent: Instant,
        now: Instant, out: &mut StepOutput,
    ) {
        self.note_walk_unread(watch, denied.iter(), now, out);
        match reach {
            Reach::Look => self.rest_or_close(watch, now, out),
            Reach::Close => self.dispatch_pre_fire_verdict(
                watch,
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
    fn rest_or_close(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        if self.is_deadline_reached(watch) {
            self.transition_to_verifying(watch, Reach::Close, now, out);
        } else {
            self.transition_to_batching(watch, out);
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
        &mut self, watch: WatchId, authority: &ProofAuthority, sent: Instant, now: Instant,
        out: &mut StepOutput,
    ) {
        let (Some(burst), Some(settle)) =
            (self.watches.get(watch).and_then(Watch::pre_fire_burst), self.settle(watch))
        else {
            return;
        };
        match quiescence_verdict(authority, &burst.deadline, burst.window(sent, settle)) {
            QuiescenceVerdict::Stable(reason) => self.conclude(watch, reason, now, out),
            QuiescenceVerdict::Retry => self.transition_to_batching(watch, out),
            QuiescenceVerdict::Abandon { first_unread } => {
                out.diagnostics.push(Diagnostic::QuiescenceCeilingUnreadable {
                    profile: watch,
                    first_unread: first_unread.into(),
                });
                self.abandon_burst(watch, now, out);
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
        &mut self, watch: WatchId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.watches.get(watch).map(Watch::anchor) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.note_walk_read(watch, None, now);
                self.note(watch, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
                self.rest_or_close(watch, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile: watch });
                self.lose_anchor(watch, out);
            }
        }
    }

    /// (pre-fire, Failed) — the two [`ProbeFailure`] classes say different things and take different
    /// consequences:
    ///
    /// - [`ProbeFailure::Denied`] at the anchor — it refused its `lstat`, or could be read neither
    ///   whole nor from an earlier listing, or the prober faulted. The anchor's identity is in
    ///   question: [`Diagnostic::ProbeFailed`], then [`Self::refuse_anchor`], not its loss, since
    ///   an anchor that is still there would be found, read and denied again, a walk's round trip
    ///   at a time, for as long as it is denied.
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
        &mut self, watch: WatchId, target: ResourceId, reach: Reach, sent: Instant,
        failure: ProbeFailure, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.watches.get(watch).map(Watch::anchor) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                let denied = NonEmptyPathSet::new(BTreeSet::from([root]))
                    .expect("a set of one path is not empty");
                self.dispatch_pre_fire_unread(watch, denied, reach, sent, now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: watch, failure });
                self.refuse_anchor(watch, DescentFinding::Refused(anchor), out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: watch, failure });
                self.note_walk_unread(watch, [], now, out);
                match reach {
                    Reach::Close if self.is_deadline_reached(watch) => {
                        self.abandon_burst(watch, now, out);
                    }
                    Reach::Close => self.transition_to_batching(watch, out),
                    Reach::Look => self.rest_or_close(watch, now, out),
                }
            }
        }
    }

    /// (Rebase, read) — the rebase read all it was sent for: a cut of the post-command tree proves
    /// nothing, so it concludes, on every mask. The baseline moves to the post-command tree the
    /// answer was committed to, but for what the run failed and what the burst it restarts reads
    /// ([`Engine::rebase_baseline`]), and the burst ends ([`Engine::restart_or_finish`]).
    fn dispatch_rebase_read(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        self.rebase_baseline(watch);
        self.restart_or_finish(watch, now, out);
    }

    /// (Rebase, unread) — the rebase could not read what it was sent for: `unread` holds each
    /// directory it had cause to read and could not, named once
    /// ([`Diagnostic::QuiescenceUnreadable`]), and nothing where it lacked a resource. Nothing is
    /// committed, and it is not read again: the view stays the tree the fire was decided on, and
    /// the baseline where the run's end left it, never moved blind. The burst is abandoned
    /// ([`Engine::abandon_burst`]): what its run absorbed is what it parks.
    fn dispatch_rebase_unread<'a>(
        &mut self, watch: WatchId, unread: impl IntoIterator<Item = &'a Arc<Path>>, now: Instant,
        out: &mut StepOutput,
    ) {
        out.diagnostics.extend(unread.into_iter().map(|dir| Diagnostic::QuiescenceUnreadable {
            profile: watch,
            unread: Arc::clone(dir).into(),
        }));
        self.abandon_burst(watch, now, out);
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
        &mut self, watch: WatchId, target: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        let Some(anchor) = self.watches.get(watch).map(Watch::anchor) else {
            return;
        };
        match self.tree.path_of(target) {
            Some(root) if target != anchor => {
                self.note(watch, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
                self.restart_or_finish(watch, now, out);
            }
            _ => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeVanished { profile: watch });
                self.lose_anchor(watch, out);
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
        &mut self, watch: WatchId, target: ResourceId, failure: ProbeFailure, now: Instant,
        out: &mut StepOutput,
    ) {
        let Some(anchor) = self.watches.get(watch).map(Watch::anchor) else {
            return;
        };
        match (failure, self.tree.path_of(target)) {
            (ProbeFailure::Denied { .. }, Some(root)) if target != anchor => {
                self.dispatch_rebase_unread(watch, [&root], now, out);
            }
            (ProbeFailure::Denied { .. }, _) => {
                debug_assert_eq!(target, anchor, "a walk's root below the anchor resolves a path");
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: watch, failure });
                self.refuse_anchor(watch, DescentFinding::Refused(anchor), out);
            }
            (ProbeFailure::Pressure { .. }, _) => {
                out.diagnostics.push(Diagnostic::ProbeFailed { profile: watch, failure });
                self.dispatch_rebase_unread(watch, [], now, out);
            }
        }
    }

    /// True iff the Profile's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn is_deadline_reached(&self, watch: WatchId) -> bool {
        self.watches
            .get(watch)
            .and_then(Watch::pre_fire_burst)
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
    fn on_burst_deadline_expired(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        self.reach_deadline(watch);
        let holds_no_walk =
            self.watches.get(watch).and_then(Watch::pre_fire_burst).is_some_and(|burst| {
                matches!(burst.phase, PreFirePhase::Batching { .. } | PreFirePhase::Draining)
            });
        if holds_no_walk {
            self.transition_to_verifying(watch, Reach::Close, now, out);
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
/// - `Read`: the walk read all it was sent for, its answer is committed, and what the commit reopened
///   the burst's window for ([`Engine::window_reopening`]).
/// - `Unread`: the walk had cause to read these directories and could not; nothing is committed.
/// - `Vanished` / `Failed`: nothing at the probe's root / a read there that failed; the caller routes
///   to its own per-route cleanup.
/// - `Degraded`: the certifier met the breach of a contract no correct sensor breaks and resolved
///   it, and the caller does nothing: a kind mismatch (the certifier emitted
///   [`Diagnostic::AnchorKindMismatch`] and tore the burst down through the anchor's loss); a commit
///   that could not reach the walk's root (the burst parked what it owed a read and ended); or an
///   absent Profile at the floor (a gate breach — nothing to tear down).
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
    use crate::model::{Baseline, Resource, TreeSnapshot, WatchState};
    use crate::output::StepOutput;
    use crate::probe::ProbeOp;
    use crate::testkit::{
        DEFAULT_EVENTS, Harness, SETTLE, anchor_request, answer_probe, asks,
        first_probe_correlation, probe_requests, seed_to_idle,
    };
    use specter_core::testkit::{dir_snapshot, proven};
    use specter_core::{
        ClassSet, CorrelationId, Departure, Diagnostic, Effect, EffectCompletion, EffectKey,
        EffectOutcome, EntryKind, FsEvent, ProbeFailure, ProbeOutcome, ProbeResponse,
        ProofAuthority, ResourceId, ResourceKind, StateLabel, WatchRequest,
    };
    use std::time::{Duration, Instant};

    /// `test-sub` on `/`, hearing both classes of its tree's proof, its Seed's read in flight: the
    /// engine handed over for the pure step, the watch's Profile and number, its anchor's slot, and
    /// the instant it attached at. The pure step takes no look, so a loss of `/` leaves the watch
    /// without its anchor for the rest of the test.
    fn engine_with_root_sub()
    -> (Engine, specter_core::WatchId, specter_core::SubId, ResourceId, Instant) {
        let mut harness = Harness::new([]);
        let request = anchor_request("test-sub", "/");
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request });
        let account = harness.watch("test-sub");
        let (watch, sub, now) = (account.profile(), account.id(), harness.now());
        let engine = harness.into_engine();
        let resource = engine.watches.get(watch).expect("attached").anchor();
        (engine, watch, sub, resource, now)
    }

    /// `test-sub` on `/anchor`, which holds `a`, hearing both classes of its tree's proof, its Seed's
    /// read in flight.
    fn seeding() -> Harness {
        let mut harness = Harness::new(["/anchor/a"]);
        let request = anchor_request("test-sub", "/anchor");
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request });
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
        harness.attach(WatchRequest { events: ClassSet::METADATA, ..request });
        harness.read("test-sub");
        // A chmod opens a burst, whose closing read stats the file.
        harness.inject("/anchor", FsEvent::Changed(ClassSet::METADATA));
        harness.advance_to_read("test-sub");
        let (watch, now) = (harness.watch("test-sub").profile(), harness.now());
        let mut engine = harness.into_engine();
        assert_eq!(
            engine.watches.get(watch).and_then(crate::model::Watch::kind),
            Some(ResourceKind::File)
        );

        let _ = answer_probe(&mut engine, watch, proven(dir_snapshot(&[])), now);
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
        let (mut engine, watch, _sub, _resource, now) = engine_with_root_sub();
        let out = answer_probe(&mut engine, watch, ProbeOutcome::Vanished, now + SETTLE);
        let live = engine.watches.get(watch).unwrap();
        assert!(!live.state().holds_anchor());
        assert!(out.descents.contains(&watch), "it looks down its path in the step's round");
        assert_eq!(live.baseline(), &Baseline::Unset, "no read set one");
        assert!(live.view().is_none());
        let has_diagnostic =
            out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn fs_event_removed_at_anchor_active_ends_its_burst() {
        let (mut engine, watch, _sub, root, now) = engine_with_root_sub();
        let now = seed_to_idle(&mut engine, watch, &dir_snapshot(&[]), now);
        // Drive a Standard burst: a listing's change, all a directory raises.
        let _ = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            now,
        );
        assert!(matches!(engine.watches.get(watch).unwrap().state(), WatchState::Active(_)));
        // Now Removed at anchor → its loss.
        let out = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            now,
        );
        let live = engine.watches.get(watch).unwrap();
        assert!(matches!(live.state(), WatchState::Pending(_)), "{:?}", live.state());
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
        let (mut engine, watch, _sub, root, now) = engine_with_root_sub();
        let now = seed_to_idle(&mut engine, watch, &dir_snapshot(&[]), now);
        assert_eq!(engine.tree.get(root).unwrap().watch_demand(), 1);
        assert!(engine.watches.get(watch).unwrap().view().is_some());

        let _ = engine.dispatch(
            Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
            now,
        );

        assert_eq!(engine.tree.get(root).unwrap().watch_demand(), 0);
        let live = engine.watches.get(watch).unwrap();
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
        harness.attach(anchor_request("w", "/p/w"));
        harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        let watch = harness.watch("w").profile();
        let anchor = harness.engine().watches.get(watch).expect("parked").anchor();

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
                watch: specter_core::WatchId::default(),
                kind: crate::model::TimerKind::Settle,
                id: bogus,
            },
            Instant::now(),
        );
        let stale = out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleTimer { .. }));
        assert!(stale);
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
        let watch = harness.watch("test-sub").profile();
        harness.engine().watches.get(watch).and_then(crate::model::Watch::kind)
    }

    #[test]
    fn dispatch_pre_fire_vanished_seed_clears_watch_kind() {
        let mut harness = seeding();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "the look that found it kinded it");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Seed-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_failed_seed_clears_watch_kind() {
        let mut harness = seeding();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "the look that found it kinded it");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
        assert_eq!(kind(&harness), None, "Seed-Failed must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_vanished_standard_clears_watch_kind() {
        let mut harness = reading();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-dispatch");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Standard-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_pre_fire_failed_standard_clears_watch_kind() {
        let mut harness = reading();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-dispatch");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        assert_eq!(kind(&harness), None, "Standard-Failed must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_rebase_vanished_clears_watch_kind() {
        let mut harness = rebasing();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-rebase");
        harness.disk_mut().remove("/anchor");
        harness.read("test-sub");
        assert_eq!(kind(&harness), None, "Rebase-Vanished must clear the cached anchor kind");
    }

    #[test]
    fn dispatch_rebase_failed_clears_watch_kind() {
        let mut harness = rebasing();
        assert_eq!(kind(&harness), Some(ResourceKind::Dir), "kind cached pre-rebase");
        harness.answer("test-sub", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
        assert_eq!(kind(&harness), None, "Rebase-Failed must clear the cached anchor kind");
    }

    #[test]
    fn lose_anchor_clears_watch_kind() {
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
        let watch = harness.watch("test-sub").profile();
        let mut engine = harness.into_engine();
        assert!(
            matches!(engine.watches.get(watch).unwrap().state(), WatchState::Active(_)),
            "harness pre-condition: Profile is Active",
        );

        let mut out = StepOutput::default();
        engine.lose_anchor(watch, &mut out);

        let live = engine.watches.get(watch).expect("Profile lives");
        assert!(matches!(live.state(), WatchState::Pending(_)), "{:?}", live.state());
        assert!(live.kind().is_none(), "its kind goes with its anchor");
        assert_eq!(engine.tree.get(live.anchor()).map(Resource::watch_demand), Some(0));
        assert!(out.descents.contains(&watch));

        let mut again = StepOutput::default();
        engine.lose_anchor(watch, &mut again);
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
        harness.attach(crate::testkit::discovery_request("disc", "/data/*"));
        harness.read("disc");
        let (sub, watch, t1) =
            (harness.watch("disc").id(), harness.watch("disc").profile(), harness.now());
        let mut engine = harness.into_engine();
        let template = engine.watches.get_mut(watch).expect("at rest");
        let data = template.anchor();
        template.arm_absorb(t1 + Duration::from_mins(1), specter_core::AbsorbMode::PersistUntil);

        let _ = engine.dispatch(
            Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            t1,
        );
        assert!(
            engine.watches.get(watch).unwrap().state().is_fold_latched(),
            "premise: the burst is born fold-latched under the window",
        );
        // `x`, seen for the first time, reopens the pass; the read a `DISCOVERY_SETTLE` on mints it.
        let verified = crate::testkit::conclude_with(
            &mut engine,
            watch,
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
            let watch = engine.subs.get(sub).unwrap().profile();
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
                                watch: entry.watch,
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
                            owner: watch,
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
                            owner: watch,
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
                            owner: watch,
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
                            key: EffectKey::Subtree { sub, profile: watch },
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
            let (engine, watch, sub, resource, now) = engine_with_root_sub();
            let probe = engine.probe_correlation(watch);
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
