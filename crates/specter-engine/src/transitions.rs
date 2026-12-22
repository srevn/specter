//! What a step does with an event, an overflow, a walk's answer, what is due, a run's end or an
//! `absorb`, at each watch it reaches: through its burst, or by putting its hold in doubt.

use crate::Engine;
use crate::claim::reask_watch;
use crate::coverage::CoverageClass;
use crate::graft::{Commit, PriorView, graft};
use crate::model::{
    AwaitVerdict, Deadline, DescentFinding, EntryNote, HeldAnchor, NoteOrigin, OrphanVerdict,
    PreFireBurst, PreFirePhase, Reach, TreeSnapshot, Watch, WatchState,
};
use crate::output::StepOutput;
use crate::probe::{WalkAnswer, certify_answer};
use smallvec::SmallVec;
use specter_core::{
    AbsorbMode, ClassSet, Diagnostic, EffectCompletion, EntryPath, FsEvent, ProbeResponse,
    ResourceId, ResourceKind, SettleSpec, WatchId, WindowOrigin, WindowTrigger, diff_leaf,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Engine {
    /// Dispatch an [`FsEvent`] for `id`.
    ///
    /// Routing:
    /// 1. Idempotence guard — a slot no claim leans on ⇒ `EventOnUnwatchedResource` + drop: the
    ///    kernel queued the note before the slot's watch was let go.
    /// 2. The watches that stand or wait at the slot: a departure is the slot's object leaving its
    ///    name ([`Self::depart`]), a change has them look again ([`Self::reobserve`]). Neither reads
    ///    the note's classes: a watch's claim above its anchor registers STRUCTURE alone, so a note
    ///    of another class reaches it only at a slot a wider claim shares, and has it look as a
    ///    listing's does.
    /// 3. Per covering watch:
    ///    - Its anchor's own departure, whatever its mask, is told already, its hold put in doubt
    ///      by the second step.
    ///    - Any other event whose classes — a departure's by [`departure_class`] — the watch's
    ///      `events` hold none of drops with `EventClassDropped` before the watch is told it, at
    ///      the anchor as below it.
    ///    - A mask-admitted change at a slot the watch holds as a boundary — a directory its shape
    ///      lists but does not descend into — cannot move its proof object, and drops with
    ///      `EventOutsideProofObject`; a departure there does not (the proof-relevance guard below).
    ///    - What passes is told to the watch ([`Self::note`]).
    ///    - By either route, what is told a watch whose run absorbs it is said so
    ///      (`EventAbsorbedByRun`).
    pub(crate) fn on_fs_event(
        &mut self, id: ResourceId, event: FsEvent, now: Instant, out: &mut StepOutput,
    ) {
        // Idempotence + the single pre-dispatch resource resolution. One `tree.get`: a stale id or
        // a slot no claim leans on is a note the kernel queued before the slot's watch was let go
        // (drop with `EventOnUnwatchedResource`), and a slot with no kind is one no watch was ever
        // placed on, which no kernel notes. A live, watched slot yields what the event says, noted
        // here — pre-dispatch, off the proven-live `&Resource`. Its path is the staleness-immune
        // historical fact the burst accumulators and the lines need: a later covering dispatch can
        // reap the slot, so a post-dispatch `path_of` would be fallible exactly where the obligation
        // must not lose an entry, nor a line its place.
        let Some((resource, resource_kind)) = self
            .tree
            .get(id)
            .and_then(|resource| resource.is_claimed().then_some((resource, resource.kind()?)))
        else {
            out.diagnostics.push(Diagnostic::EventOnUnwatchedResource { resource: id });
            return;
        };
        // Noted once, the same to every watch the event reaches, off an `Arc::clone` of the slot's
        // materialised path — an O(1) refcount bump, total by construction (the slot is live). The
        // kind, which gives a departure its class and each covering watch its class of the slot, is
        // read off the live slot too: the departure's own dispatch below can reap it.
        let note = EntryNote::new(Arc::clone(resource.path()), event);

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

        // Find covering watches (anchor or any covering ancestor); the event dispatches to each in
        // encounter order.
        let covering = crate::coverage::covering_watches(
            &self.tree,
            &self.watches,
            id,
            resource_kind,
            &mut self.coverage_scratch,
        );
        if covering.is_empty() && out.descents.is_empty() && out.doubts.is_empty() {
            // No consumer: no watch covers the slot, and the note sent no watch down its path, to
            // find its anchor or to say whether it still holds it — a claim that does nothing with
            // a note is no consumer of it, as a held watch's on its anchor's directory is of an entry
            // made beside its anchor. Distinct from `EventOnUnwatchedResource` (a slot no claim leans
            // on, earlier) so log levels can diverge.
            out.diagnostics
                .push(Diagnostic::EventNoConsumer { path: Arc::clone(note.path()).into() });
            return;
        }

        // Class-aware routing: per-watch dispatch reads `classes` against the watch's `events`, its
        // mask.
        for (consumer, class) in covering {
            let Some(watch) = self.watches.get(consumer) else {
                continue;
            };
            match (event, class) {
                // An anchor's departure, which no mask opts out of, is told already: it put the hold
                // in doubt above.
                (FsEvent::Gone(_), _) if watch.anchor() == id => {}
                // An event whose classes the watch's `events` hold none of drops here, before the
                // watch is told it — at the anchor as below it: a slot two claims share reports the
                // classes either registered.
                _ if !watch.events().intersects(classes) => {
                    out.diagnostics.push(Diagnostic::EventClassDropped {
                        watch: watch.reference(consumer),
                        path: Arc::clone(note.path()).into(),
                        event,
                    });
                    continue;
                }
                // Proof-relevance guard: of a boundary — a directory the shape lists but does not
                // descend into; never the anchor, which is Interior — the proof object folds only
                // its identity, where its parent lists it, so no change at one can move it. Such a
                // change drops before the watch is told it: it neither opens a burst, which could
                // only conclude on its baseline, nor extends one. A departure moves that identity,
                // and is told: a discovery terminus's deletion opens the discovery burst beside its
                // parent chain directory's own STRUCTURE event.
                (FsEvent::Changed(_), CoverageClass::Boundary) => {
                    out.diagnostics.push(Diagnostic::EventOutsideProofObject {
                        watch: watch.reference(consumer),
                        path: Arc::clone(note.path()).into(),
                        event,
                    });
                    continue;
                }
                // A change that passes the filter, or a covered descendant's departure, is told;
                // the next probe response reconciles a departed slot through the diff-against-prior
                // pass.
                _ => self.note(consumer, &note, NoteOrigin::Event, now, out),
            }
            // Asked once it is told, which takes the engine whole: no event starts a run or ends one.
            if let Some(watch) = self.watches.get(consumer)
                && watch.state().absorbs()
            {
                out.diagnostics.push(Diagnostic::EventAbsorbedByRun {
                    watch: watch.reference(consumer),
                    path: Arc::clone(note.path()).into(),
                    event,
                });
            }
        }
    }

    /// Dispatch a [`ProbeResponse`] to the watch whose walk in flight it echoes
    /// ([`HeldAnchor::walk`]): what its answer says ([`certify_answer`]) is taken in by the function
    /// on the burst's side of the fire, which moves the burst on ([`Self::on_read_answer`],
    /// [`Self::on_rebase_answer`]).
    ///
    /// A response that echoes none — its owner gone, its walk cancelled or sent again — changes
    /// nothing and says [`Diagnostic::StaleProbeResponse`].
    pub(crate) fn on_probe_response(
        &mut self, response: ProbeResponse, now: Instant, out: &mut StepOutput,
    ) {
        let ProbeResponse { owner: id, correlation, outcome } = response;
        let Some((watch, held, walk)) = self.watches.get(id).and_then(|watch| {
            let held = watch.held()?;
            let walk = held.walk().filter(|walk| walk.correlation == correlation)?;
            Some((watch, held, walk))
        }) else {
            out.diagnostics.push(Diagnostic::StaleProbeResponse { owner: id, correlation });
            return;
        };
        let answer = certify_answer(id, watch, held, walk, outcome, out);
        if watch.post_fire_burst().is_some() {
            self.on_rebase_answer(id, answer, now, out);
        } else {
            self.on_read_answer(id, answer, now, out);
        }
    }

    /// The walk `id`'s burst waits for before its fire answered `answer`: what that says is taken
    /// in, and the burst moves on. It concludes; it ends, where its last answer could not read or
    /// its anchor is lost; or it reads on, resting for its next read, or, its deadline reached,
    /// taking its closing read at once, whose answer is its last ([`PreFireBurst::reads_last`]).
    fn on_read_answer(
        &mut self, id: WatchId, answer: WalkAnswer, now: Instant, out: &mut StepOutput,
    ) {
        match answer {
            // What was read is the view before it is judged, so the watch set follows the tree at
            // the pace of reads.
            WalkAnswer::Read(root, tree) => {
                let Some(commit) = self.commit(id, &root, tree, out) else {
                    return self.abandon_burst(id, now, out);
                };
                // Sorted against what the walk was sent for, which the note then owes; and judged
                // once noted, since the commit may have reopened the window.
                let origin = self.sort_commit(id, &root, &commit);
                self.watches.write_burst(id, |held, _| held.note_walk_read(origin, now));
                if let Some(watch) = self.watches.get(id)
                    && let Some(burst) = watch.pre_fire_burst()
                    && let Some(reason) = burst.verdict(self.watches.settle_spec(watch).settle)
                {
                    return self.conclude(id, &reason, now, out);
                }
            }
            // Read again a `settle` on, but where it was the burst's last: the burst gives up rather
            // than rest again against a region that stays unreadable, and names the first of it. A
            // want of a resource names none, and has said its own line.
            WalkAnswer::Unread(unread) => {
                self.watches.write_burst(id, |held, spec| held.note_walk_unread(now, spec));
                self.name_unread(id, unread.as_ref(), out);
                if let Some(watch) = self.watches.get(id)
                    && watch.pre_fire_burst().is_some_and(PreFireBurst::reads_last)
                {
                    if let Some(unread) = unread {
                        out.diagnostics.push(Diagnostic::QuiescenceCeilingUnreadable {
                            watch: watch.reference(id),
                            first_unread: Arc::clone(unread.first()).into(),
                        });
                    }
                    return self.abandon_burst(id, now, out);
                }
            }
            // A departure the walk read. The next read takes the listing that held the root, one
            // level up, so a root that goes on vanishing climbs to the anchor in at most its depth.
            WalkAnswer::Gone(root) => {
                self.watches.write_burst(id, |held, _| held.note_walk_read(None, now));
                self.note(id, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
            }
            // The watch looks for what the name holds in the step's round. Where that is the anchor
            // it holds, nothing was read of it: the burst reads again, and never gives up on this.
            WalkAnswer::Vanished => {
                out.doubts.insert(id);
                self.watches.write_burst(id, |held, spec| held.note_walk_unread(now, spec));
            }
            // The watch rests on the denial and takes no look: an anchor still there would be found,
            // read and denied again, a walk's round trip at a time, for as long as it is denied.
            WalkAnswer::Denied(anchor) => {
                return self.lose_anchor(id, DescentFinding::Denied(anchor), out);
            }
        }
        if self.is_deadline_reached(id) {
            self.transition_to_verifying(id, Reach::Close, now, out);
        } else {
            self.transition_to_batching(id, out);
        }
    }

    /// [`Self::on_read_answer`]'s twin past the fire: the read after `id`'s run answered `answer`,
    /// and the burst ends, whatever that says. It is a cut of the post-command tree, which proves
    /// nothing, so no other read is taken for it.
    fn on_rebase_answer(
        &mut self, id: WatchId, answer: WalkAnswer, now: Instant, out: &mut StepOutput,
    ) {
        // What was found of the anchor while the run was awaited was left to this read, and the watch
        // may stand on an object that left the name. Asked before the answer ends the burst that
        // says so; the look follows in the step's round, and passes by a watch the answer took its
        // anchor from.
        if self.watches.get(id).and_then(Watch::held).is_some_and(HeldAnchor::is_in_doubt) {
            out.doubts.insert(id);
        }
        match answer {
            // Never sorted: what the commands wrote unannounced, owed, would restart a burst after
            // each run without end.
            WalkAnswer::Read(root, tree) => {
                if self.commit(id, &root, tree, out).is_none() {
                    return self.abandon_burst(id, now, out);
                }
                self.rebase_baseline(id);
                self.end_burst(id, now, out);
            }
            // The view stays the tree the fire was decided on, and the baseline where the run's end
            // left it, never moved blind.
            WalkAnswer::Unread(unread) => {
                self.name_unread(id, unread.as_ref(), out);
                self.abandon_burst(id, now, out);
            }
            // The root left its name after the walk was sent: a removal while the command ran names
            // the listing that held it, at or above which the walk would have been rooted. What the
            // run absorbed is not left owed: all the walk was sent for was at or under the root,
            // and went with it.
            WalkAnswer::Gone(root) => {
                self.note(id, &EntryNote::Gone(root), NoteOrigin::Own, now, out);
                self.end_burst(id, now, out);
            }
            // What the look finds is measured against the baseline the run's end left.
            WalkAnswer::Vanished => {
                out.doubts.insert(id);
                self.abandon_burst(id, now, out);
            }
            WalkAnswer::Denied(anchor) => {
                self.lose_anchor(id, DescentFinding::Denied(anchor), out);
            }
        }
    }

    /// Commit `answer`, a walk's answer at `root` that read all it was sent for, to `id`'s view: a
    /// directory's through [`graft`], which brings the claims under the root to it; a file anchor's
    /// leaf in place ([`crate::model::Watch::install_view`]), its diff of the two leaves, or of the
    /// leaf alone where the view held none. Returns what it committed.
    ///
    /// The answer's kind is the watch's: [`certify_answer`] checked it. `None` where the view holds
    /// no place for it, which changes nothing: a breach, loud in a debug build, for nothing reaps a
    /// directory on the way to a walk's root while the walk runs, the watch's own claim holding each.
    #[must_use]
    fn commit(
        &mut self, id: WatchId, root: &EntryPath, answer: TreeSnapshot, out: &mut StepOutput,
    ) -> Option<Commit> {
        let commit = match answer {
            TreeSnapshot::Dir(listing) => {
                graft(id, root, &listing, &mut self.tree, &mut self.watches, out)
            }
            TreeSnapshot::File(leaf) => self.watches.get_mut(id).map(|watch| {
                let prior = watch.view_file().cloned();
                let commit = Commit {
                    diff: diff_leaf(prior.as_ref(), &leaf),
                    prior: PriorView::new(prior.map(TreeSnapshot::File), watch.baseline()),
                    answer: TreeSnapshot::File(leaf.clone()),
                };
                watch.install_view(TreeSnapshot::File(leaf));
                commit
            }),
        };
        debug_assert!(
            commit.is_some(),
            "commit: the view could not take an answer at its walk's root \
             (watch = {id:?}, root = {root:?})",
        );
        commit
    }

    /// Sort `commit`, the answer of `id`'s walk rooted at `root`, and hand back what reopens the
    /// burst's window, where anything does. Over a view, what nothing announced is owed
    /// ([`crate::model::ViewDebt::sort`]). Over none, every entry is seen for the first time and
    /// none could have been announced: an answer that lists any reopens it as an event's, at the
    /// anchor, and one that lists none leaves it as it is, open since the anchor's hold. A watch's
    /// first read is its baseline, and reopens nothing.
    fn sort_commit(
        &mut self, id: WatchId, root: &EntryPath, commit: &Commit,
    ) -> Option<WindowOrigin> {
        let watch = self.watches.get_mut(id)?;
        match &commit.prior {
            PriorView::Nothing => None,
            PriorView::Absence => (!commit.diff.created.is_empty()).then(|| WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(Arc::clone(watch.path()).into()),
            }),
            PriorView::View(prior) => watch.sort_diff(root, &commit.diff, prior, &commit.answer),
        }
    }

    /// Each burst due at `now` takes what fell, in the order it fell: its deadline, or the read it
    /// rests for. Bursts due at one instant go in their watches' order, and a burst whose deadline
    /// and rest fall together takes its deadline first, as it must: its rest taken first would leave
    /// it due where it fell, at its deadline. Each take moves its burst's due instant later, or away,
    /// and writes no other watch, so the loop ends; a debug build asserts it of each take.
    pub(crate) fn on_due(&mut self, now: Instant, out: &mut StepOutput) {
        while let Some(due @ (at, id)) =
            self.watches.due().first().copied().filter(|&(at, _)| at <= now)
        {
            let Some(burst) = self.watches.get(id).and_then(Watch::pre_fire_burst) else {
                unreachable!("what is due is a burst's before its fire (watch = {id:?})");
            };
            if burst.deadline() == Deadline::Armed(at) {
                self.on_deadline_due(id, now, out);
            } else {
                self.on_rest_due(id, now, out);
            }
            debug_assert!(
                self.watches.due().first().is_none_or(|&next| next > due),
                "a take left its burst due where it fell, or sooner (watch = {id:?})",
            );
        }
    }

    /// The burst's deadline fell: it is reached, so its next closing read's answer that read is its
    /// last. From `Batching` or `Draining` it takes that read at once; in `Verifying` the walk in
    /// flight is kept — no event cancels it — and is that read, or a look the closing read follows
    /// at once ([`Self::on_read_answer`]), so the bound holds whatever arrives.
    fn on_deadline_due(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        self.watches.write_burst(watch, |held, _| held.reach_deadline());
        let Some(burst) = self.watches.get(watch).and_then(Watch::pre_fire_burst) else {
            unreachable!("a deadline that fell is a burst's before its fire (watch = {watch:?})");
        };
        if matches!(burst.phase(), PreFirePhase::Batching { .. } | PreFirePhase::Draining) {
            self.transition_to_verifying(watch, Reach::Close, now, out);
        }
    }

    /// The instant a resting burst rests until fell: it takes the read it rests for where that read
    /// is due ([`crate::model::PreFireBurst::rest`]) — a look, or its closing read — and rests again
    /// where a note moved it later ([`Engine::transition_to_batching`]).
    fn on_rest_due(&mut self, id: WatchId, now: Instant, out: &mut StepOutput) {
        let Some((watch, held, burst)) =
            self.watches.get(id).and_then(|w| Some((w, w.held()?, w.pre_fire_burst()?)))
        else {
            unreachable!("a rest that fell is a burst's before its fire (watch = {id:?})");
        };
        match burst.rest(held.debt(), self.watches.settle_spec(watch).settle) {
            (_, at) if now < at => self.transition_to_batching(id, out),
            (reach, _) => self.transition_to_verifying(id, reach, now, out),
        }
    }

    /// Dispatch a [`crate::Input::EffectComplete`].
    ///
    /// The completion names its run's watch: a watch the registry holds counts it in the run its
    /// burst awaits, and a number the registry lacks is a run kept past its watch, where one is
    /// ([`crate::model::Watches::note_orphan_completion`]).
    ///
    /// A watch's run is told how the command ended. Where it failed, what the run handed the Effect
    /// joins what the run failed (`PostFireBurst::failed`), the baseline moving over none of it:
    /// the whole subtree where a subtree Effect failed, and a failed per-file Effect's file. The
    /// awaited run owns its count and its zero-edge
    /// ([`crate::model::Watch::note_effect_completion`]); this routes the verdict, matched by value:
    /// - `Ended` ⇒ the run ended ([`Engine::end_run`]), and the baseline moves over the run's input,
    ///   but for what failed ([`Engine::rebase_baseline`]), so a rebase that cannot read leaves that
    ///   input consumed. Then the run's one read is sent at once ([`Engine::rebase_walk`],
    ///   [`Engine::transition_to_rebasing`]) — probe-first, no driving FS event to debounce — or,
    ///   where the run left nothing to read, the burst ends at `now` ([`Engine::end_burst`]), another
    ///   born on what the fire's own binds found.
    /// - `Decremented` ⇒ stay Awaiting.
    /// - `Unawaited` ⇒ a completion no run awaits, said by the watch
    ///   ([`Diagnostic::EffectCompleteUnawaited`]).
    ///
    /// A run kept past its watch has no baseline, so what a failed command was handed joins nothing.
    /// Its last completion says a failure under its watch's name ([`Diagnostic::RunFailed`]) and
    /// that nothing of the watch is left ([`Diagnostic::WatchReaped`]), and rests what it held
    /// ([`Engine::sweep_draining`]). A completion neither a watch nor a kept run awaits is said by
    /// its number alone ([`Diagnostic::EffectCompleteForUnknownWatch`]).
    pub(crate) fn on_effect_complete(
        &mut self, completion: EffectCompletion, now: Instant, out: &mut StepOutput,
    ) {
        let EffectCompletion { watch: id, correlation, outcome } = completion;
        match self.watches.get_mut(id) {
            Some(watch) => match watch.note_effect_completion(correlation, outcome) {
                AwaitVerdict::Decremented => {}
                // `Awaiting` commits nothing, so the view is still the tree the fire was decided
                // on, and the baseline moves to it here, once: a run that left nothing to read ends
                // on this move, what was said since holding its fire-time state there.
                AwaitVerdict::Ended(end) => {
                    self.end_run(id, end, now, out);
                    self.rebase_baseline(id);
                    match self.rebase_walk(id) {
                        Some((root, obligation)) => {
                            self.transition_to_rebasing(id, root, obligation, now, out);
                        }
                        None => self.end_burst(id, now, out),
                    }
                }
                // A fault, as one delivered twice is: a run is awaited until its last completion.
                AwaitVerdict::Unawaited => {
                    out.diagnostics.push(Diagnostic::EffectCompleteUnawaited {
                        watch: watch.reference(id),
                        correlation,
                        outcome,
                    });
                }
            },
            None => {
                match self.watches.note_orphan_completion(&mut self.tree, id, correlation, outcome)
                {
                    OrphanVerdict::Decremented => {}
                    OrphanVerdict::Ended(watch, end) => {
                        if let Some(failures) = end.failures {
                            out.diagnostics.push(Diagnostic::RunFailed {
                                watch: watch.clone(),
                                commands: end.commands,
                                failures,
                            });
                        }
                        out.diagnostics.push(Diagnostic::WatchReaped { watch });
                        self.sweep_draining(out);
                    }
                    OrphanVerdict::Unawaited => {
                        out.diagnostics.push(Diagnostic::EffectCompleteForUnknownWatch {
                            id,
                            correlation,
                            outcome,
                        });
                    }
                }
            }
        }
    }

    /// The sensor dropped notes (inotify's `IN_Q_OVERFLOW`), and a watch's departure may be among
    /// them: each watch the Tree takes to be bound is asked for again — at once, or by the commit
    /// that still shows its entry ([`reask_watch`]) — and what its answer finds takes its route
    /// ([`Self::on_watch_outcome`]). No watch stands on what it read before the loss, and every burst
    /// in flight is kept.
    ///
    /// # Per-watch dispatch
    ///
    /// - **In a burst past its conclusion** ([`WatchState::has_concluded`]) — it keeps its place
    ///   and owes the whole subtree ([`HeldAnchor::owe_whole`]). A draining burst holds its fire
    ///   back until nothing holds it, and the closing read its release takes reads the whole subtree.
    ///   A run in flight is the run's to end: an overflow is stepped after the notes it stands for,
    ///   so one stepped while the command runs lost only what was said under it, and the read after
    ///   the run takes the whole subtree, the read an overflow asks for. A rebase in flight may have
    ///   read before the loss, so the burst it restarts reads the whole subtree.
    /// - **At rest, or in a burst still proving its quiet** — it reads the whole subtree at once
    ///   ([`Engine::read_whole_subtree`]), an overflow asking it for no quiet: a burst that stands
    ///   waits its settle out whole. What a watch at rest owes does ask, at no one entry: it
    ///   testifies to a change no run answered, and nothing the overflow lost would announce the
    ///   next there.
    /// - **Without its anchor** — it has nothing to read: it looks down its path again in the step's
    ///   round, once the asks above are answered, so a note the overflow lost of the directory it
    ///   stands on cannot leave it waiting for a name that is there.
    ///
    /// One [`Diagnostic::SensorOverflow`] per call surfaces the event in operator logs — the bursts
    /// the reseed schedules carry no per-watch annotation that they were triggered by overflow.
    pub(crate) fn on_sensor_overflow(&mut self, now: Instant, out: &mut StepOutput) {
        // Taken from the Tree as the overflow found it. A slot the Tree holds unbound is not asked:
        // a refused one waits for a claim to arrive, a departed one for the commit that still shows
        // its entry.
        let bound: Vec<ResourceId> = self.tree.bound().collect();
        // Each arm below moves its own watch alone, so the watches are taken once, up front.
        let watches: SmallVec<[WatchId; 8]> = self.watches.iter().map(|(id, _)| id).collect();

        for resource in bound {
            reask_watch(&mut self.tree, resource, out);
        }
        for id in watches {
            let Some(watch) = self.watches.get(id) else {
                continue;
            };
            match watch.state() {
                WatchState::Pending(_) => {
                    out.descents.insert(id);
                }
                WatchState::Held(_) if watch.state().has_concluded() => {
                    self.watches.write_burst(id, |held, _| held.owe_whole(Some(now)));
                }
                WatchState::Held(held) => {
                    let asked = (held.burst().is_none() && !held.debt().is_empty())
                        .then_some(WindowOrigin { by: WindowTrigger::Event, path: None });
                    self.read_whole_subtree(id, asked, now, out);
                }
            }
        }

        out.diagnostics.push(Diagnostic::SensorOverflow);
    }

    /// Arm (or re-arm) the operator `absorb` window on each watch `watch` runs on
    /// ([`crate::model::Watches::firing`]) — the [`crate::Input::ArmAbsorb`] handler. Deriving a
    /// window's `(expiry, mode)` from the operator's `duration` is the one place this policy lives:
    /// `None` ⇒ a one-shot window one `settle` interval of that watch wide
    /// ([`AbsorbMode::ConsumeOnFirst`], to cover a single expected replication); `Some(d)` ⇒ a
    /// `d`-wide window ([`AbsorbMode::PersistUntil`], to cover a run of them), one of no width
    /// (`--for 0s`) taking in the burst in flight and nothing after it.
    ///
    /// A burst before its fire folds by a window armed as it goes on ([`Watch::folds`]): the
    /// replication's events may open a burst before the signal arrives. It then holds nothing back
    /// ([`Watch::holds_ancestors`]): the draining watches are swept once the arms are done
    /// ([`Self::sweep_draining`]). A stale `watch`, or a dynamic watch that holds no match, arms
    /// nothing. Each window narrates [`Diagnostic::AbsorbArmed`], in `firing`' order, so a `tail`
    /// sees every arm, not only the eventual [`Diagnostic::QuiescenceAbsorbed`] fold.
    pub(crate) fn on_arm_absorb(
        &mut self, watch: WatchId, duration: Option<Duration>, now: Instant, out: &mut StepOutput,
    ) {
        // Collected before the first arm, which takes a watch of the registry `firing` reads.
        let firing: SmallVec<[WatchId; 4]> = self.watches.firing(watch).collect();
        for id in firing {
            let Some(SettleSpec { settle, .. }) = self.settle_spec(id) else {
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
            out.diagnostics.push(Diagnostic::AbsorbArmed { watch: watch.reference(id), mode });
        }
        self.sweep_draining(out);
    }

    /// True iff the watch's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn is_deadline_reached(&self, watch: WatchId) -> bool {
        self.watches
            .get(watch)
            .and_then(Watch::pre_fire_burst)
            .is_some_and(|burst| burst.deadline() == Deadline::Reached)
    }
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
    use crate::model::{DescentFinding, HeldAnchor, Watch};
    use crate::output::StepOutput;
    use crate::probe::ProbeOp;
    use crate::testkit::{
        DEFAULT_EVENTS, Harness, anchor_request, answer_probe, first_probe_correlation,
        probe_correlation, probe_requests,
    };
    use specter_core::testkit::{dir_snapshot, proven};
    use specter_core::{
        ClassSet, CorrelationId, Departure, Diagnostic, Effect, EffectCompletion, EffectOutcome,
        FsEvent, ProbeFailure, ProbeOutcome, ProbeResponse, ProofAuthority, ResourceId,
        ResourceKind, StateLabel, WatchRequest,
    };
    use std::time::{Duration, Instant};

    /// `w` on `/anchor`, which holds `a`, hearing both classes of its tree's proof, its Seed's read
    /// in flight.
    fn seeding() -> Harness {
        let mut harness = Harness::new(["/anchor/a"]);
        let request = anchor_request("w", "/anchor");
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request });
        harness
    }

    /// [`seeding`] at rest, a write to `a` heard, and the closing read it rests for in flight.
    fn reading() -> Harness {
        let mut harness = seeding();
        harness.read("w");
        harness.disk_mut().write("/anchor/a", 1);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance_to_read("w");
        harness
    }

    /// [`reading`]'s run, its command having written `a` again: the read after it in flight.
    fn rebasing() -> Harness {
        let mut harness = reading();
        let fired = harness.conclude("w");
        let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
        harness.disk_mut().write("/anchor/a", 2);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
        harness
    }

    // ---- an answer no walker gives its read ----

    /// A listing answering a file anchor's stat is the walker's breach, loud in a debug build: a
    /// stat that finds a directory in the file's place answers it gone, as which a release one takes
    /// the listing ([`crate::probe::certify_answer`]) rather than graft it onto a file's view.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "walker contract violated")]
    fn a_listing_that_answers_a_file_anchors_stat_is_loud_in_debug() {
        let mut harness = Harness::new(["/anchor"]);
        let request = anchor_request("w", "/anchor");
        harness.attach(WatchRequest { events: ClassSet::METADATA, ..request });
        harness.read("w");
        // A chmod opens a burst, whose closing read stats the file.
        harness.inject("/anchor", FsEvent::Changed(ClassSet::METADATA));
        harness.advance_to_read("w");
        let (watch, now) = (harness.watch("w").id(), harness.now());
        let mut engine = harness.into_engine();
        assert_eq!(
            engine.watches.get(watch).and_then(Watch::held).map(HeldAnchor::kind),
            Some(ResourceKind::File)
        );

        let _ = answer_probe(&mut engine, watch, proven(dir_snapshot(&[])), now);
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
        let watch = harness.watch("w").id();
        let anchor = harness.engine().watches.get(watch).expect("parked").anchor();

        let note = FsEvent::Changed(ClassSet::STRUCTURE);
        let out = harness.step(Input::FsEvent { resource: anchor, event: note });

        let line = Diagnostic::EventOnUnwatchedResource { resource: anchor };
        assert!(out.diagnostics.contains(&line), "{:?}", out.diagnostics);
        assert_eq!(harness.watch("w").label(), StateLabel::Parked, "and moves nothing");
    }

    /// A read denied at its anchor, a Seed's, a closing read or the one after a run, rests the watch
    /// on that denial, never on a refusal of the anchor's watch. The denial is the read's answer,
    /// so none is left to cancel.
    #[test]
    fn a_read_denied_at_its_anchor_rests_the_watch_on_the_denial() {
        for mut harness in [seeding(), reading(), rebasing()] {
            let denial = ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
            let denied = harness.answer("w", denial);
            assert!(denied.probe_ops().is_empty(), "{:?}", denied.probe_ops());
            let watch = harness.watch("w").id();
            let parked = harness.engine().watches.get(watch).expect("parked");
            assert_eq!(parked.state().finding(), Some(DescentFinding::Denied(parked.anchor())));
        }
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

        /// Apply `action` to a freshly-attached single-watch engine, in one step, and note in `last`
        /// what it emitted for the next action to answer.
        fn run_action(
            engine: &mut Engine, watch: specter_core::WatchId, resource: ResourceId,
            action: Action, t: &mut Instant, last: &mut Last,
        ) -> StepOutput {
            let input = match action {
                Action::FsEvent(event) => Input::FsEvent { resource, event },
                Action::AdvanceTime(millis) => {
                    *t += Duration::from_millis(u64::from(millis));
                    Input::Due
                }
                Action::Probe => {
                    let snapshot = dir_snapshot(&[]);
                    let correlation = last.probe.unwrap_or_default();
                    Input::ProbeResponse(ProbeResponse {
                        owner: watch,
                        correlation,
                        outcome: ProbeOutcome::SubtreeProven {
                            snapshot,
                            authority: ProofAuthority::Authoritative,
                        },
                    })
                }
                Action::ProbeVanished => {
                    let correlation = last.probe.unwrap_or_default();
                    Input::ProbeResponse(ProbeResponse {
                        owner: watch,
                        correlation,
                        outcome: ProbeOutcome::Vanished,
                    })
                }
                Action::ProbeFailed(errno) => {
                    let correlation = last.probe.unwrap_or_default();
                    Input::ProbeResponse(ProbeResponse {
                        owner: watch,
                        correlation,
                        outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno }),
                    })
                }
                Action::EffectComplete => {
                    let completion = match &last.effect {
                        Some(effect) => EffectCompletion::new(effect, EffectOutcome::Ok),
                        // Nothing fired yet: a completion no run awaits.
                        None => EffectCompletion {
                            watch,
                            correlation: CorrelationId::default(),
                            outcome: EffectOutcome::Ok,
                        },
                    };
                    Input::EffectComplete(completion)
                }
            };

            let out = engine.dispatch(input, *t);
            last.probe = first_probe_correlation(&out).or(last.probe);
            if let Some(effect) = out.effects().last() {
                last.effect = Some(effect.clone());
            }
            out
        }

        /// `w` on `/`, hearing both classes of its tree's proof: the engine handed over for the pure
        /// step, the watch's number, its anchor's slot, the instant it attached at, and what its
        /// attach left to answer: its Seed's read. Every read the actions answer is a walk of the
        /// subtree, which a listing answers as a walker does. The pure step takes no look, so a
        /// denied read alone takes `/` from the watch, for the rest of the test.
        fn fresh_engine_with_watch() -> (Engine, specter_core::WatchId, ResourceId, Instant, Last) {
            let mut harness = Harness::new([]);
            let request = anchor_request("w", "/");
            harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request });
            let (watch, now) = (harness.watch("w").id(), harness.now());
            let engine = harness.into_engine();
            let resource = engine.watches.get(watch).expect("attached").anchor();
            let probe = probe_correlation(&engine, watch);
            (engine, watch, resource, now, Last { probe, effect: None })
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 64,
                ..ProptestConfig::default()
            })]

            /// At most one outstanding ProbeRequest per watch. Track outstanding probes via
            /// emit/cancel/respond; assert ≤ 1.
            #[test]
            fn prop_at_most_one_outstanding_probe(
                actions in prop::collection::vec(arb_action(), 0..16),
            ) {
                let (mut engine, watch, resource, mut t, mut last) =
                    fresh_engine_with_watch();

                // An attach's Seed reads at its birth: its probe is outstanding before any action.
                let mut outstanding = u32::from(last.probe.is_some());

                for action in actions {
                    let was_probe = matches!(
                        action,
                        Action::Probe | Action::ProbeVanished | Action::ProbeFailed(_)
                    );
                    let out = run_action(&mut engine, watch, resource, action, &mut t, &mut last);
                    // Each Probe op increments; each Cancel and each accepted ProbeResponse
                    // decrements. (We treat "any Probe op emitted" as +1 and "any Cancel emitted"
                    // as -1; the test doesn't care about the difference, only that the running count
                    // stays ≤ 1.)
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
                        "outstanding probes per watch = {} > 1",
                        outstanding,
                    );
                }
            }

            /// No input sequence panics the step, a debug build's tripwires included.
            #[test]
            fn prop_step_is_total(
                actions in prop::collection::vec(arb_action(), 0..32),
            ) {
                let (mut engine, watch, resource, mut t, mut last) =
                    fresh_engine_with_watch();
                for action in actions {
                    let _ = run_action(&mut engine, watch, resource, action, &mut t, &mut last);
                }
            }
        }
    }
}
