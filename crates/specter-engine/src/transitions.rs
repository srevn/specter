//! Which watches a step reaches, and in what order: with an event, what falls due, a command's end,
//! an overflow or an `absorb`, each told to a watch in its turn; and what it does with a walk's
//! answer, at the burst that waits for it.

use crate::Engine;
use crate::claim::reask_watch;
use crate::graft::Commit;
use crate::probe::{WalkAnswer, certify_answer};
use crate::step::Step;
use crate::watch::{
    Deadline, DescentFinding, EntryNote, HeldAnchor, NoteOrigin, OrphanVerdict, Reach, WatchState,
};
use smallvec::SmallVec;
use specter_core::{Diagnostic, EffectCompletion, FsEvent, ProbeResponse, ResourceId, WatchId};
use std::sync::Arc;
use std::time::Duration;

impl Engine {
    /// Dispatch an [`FsEvent`] for `id`.
    ///
    /// Routing:
    /// 1. Idempotence guard — a slot that is gone, or that no claim leans on ⇒
    ///    `EventOnUnwatchedResource` + drop: the kernel queued the note before the slot's watch was
    ///    let go.
    /// 2. The watches that stand or wait at the slot: a departure is the slot's object leaving its
    ///    name ([`Self::depart`]), a change has them look again ([`Self::reobserve`]). Neither reads
    ///    the note's classes: a watch's claim above its anchor registers STRUCTURE alone, so a note
    ///    of another class reaches it only at a slot a wider claim shares, and has it look as a
    ///    listing's does.
    /// 3. Each watch whose tree covers the slot ([`crate::coverage::covering_watches`]) is told the
    ///    event in its turn ([`WatchState::on_event`]).
    pub(crate) fn on_fs_event(&mut self, id: ResourceId, event: FsEvent, step: &mut Step) {
        // A slot with no kind is one no watch was ever placed on, which no kernel notes.
        let Some((path, kind)) = self.tree.get(id).and_then(|resource| {
            resource.is_claimed().then_some((Arc::clone(resource.path()), resource.kind()?))
        }) else {
            step.say(Diagnostic::EventOnUnwatchedResource { resource: id });
            return;
        };

        match event {
            FsEvent::Changed(_) => self.reobserve(id, step),
            FsEvent::Gone(_) => self.depart(id, step),
        }

        let covering = crate::coverage::covering_watches(
            &self.tree,
            &self.watches,
            id,
            kind,
            &mut self.coverage_scratch,
        );
        if covering.is_empty() && step.descents.is_empty() && step.doubts.is_empty() {
            // No consumer: no watch covers the slot, and the note sent no watch down its path, to
            // find its anchor or to say whether it still holds it — a claim that does nothing with
            // a note is no consumer of it, as a held watch's on its anchor's directory is of an entry
            // made beside its anchor. Distinct from `EventOnUnwatchedResource` (a slot no claim leans
            // on, earlier) so log levels can diverge.
            step.say(Diagnostic::EventNoConsumer { path: path.into() });
            return;
        }

        for (watch, coverage) in covering {
            self.lend(watch, step, |state, turn| {
                state.on_event(&path, kind, event, coverage, turn);
            });
        }
    }

    /// Dispatch a [`ProbeResponse`] to the watch whose walk in flight it echoes
    /// ([`HeldAnchor::walk`]): what its answer says ([`certify_answer`]) is taken in by the function
    /// on the burst's side of the fire, which moves the burst on ([`Self::on_read_answer`],
    /// [`Self::on_rebase_answer`]).
    ///
    /// A response that echoes none — its owner gone, its walk cancelled or sent again — changes
    /// nothing and says [`Diagnostic::StaleProbeResponse`].
    pub(crate) fn on_probe_response(&mut self, response: ProbeResponse, step: &mut Step) {
        let ProbeResponse { owner: id, correlation, outcome } = response;
        let Some((watch, held, walk)) = self.watches.get(id).and_then(|watch| {
            let held = watch.state.held()?;
            let walk = held.walk().filter(|walk| walk.correlation == correlation)?;
            Some((watch, held, walk))
        }) else {
            step.say(Diagnostic::StaleProbeResponse { owner: id, correlation });
            return;
        };
        let answer = certify_answer(id, watch, held, walk, outcome, step);
        if held.post_fire_burst().is_some() {
            self.on_rebase_answer(id, answer, step);
        } else {
            self.on_read_answer(id, answer, step);
        }
    }

    /// The walk `id`'s burst waits for before its fire answered `answer`: what that says is taken
    /// in, and the burst moves on. It concludes; it ends, where its last answer could not read or
    /// its anchor is lost; or it reads on, resting for its next read, or, its deadline reached,
    /// taking its closing read at once, whose answer is its last
    /// ([`crate::watch::PreFireBurst::reads_last`]).
    fn on_read_answer(&mut self, id: WatchId, answer: WalkAnswer, step: &mut Step) {
        match answer {
            // What was read is taken into the view before it is judged, so the watch set follows
            // the tree at the pace of reads: a first answer, the anchor's over no view, is the view
            // whole, and any other is grafted onto it.
            WalkAnswer::Read(root, tree) => {
                let origin = if root.is_base()
                    && self.watches.get(id).and_then(|watch| watch.state.view()).is_none()
                {
                    self.hold_view(id, tree, step)
                } else if let Some(Commit { prior, diff }) = self.graft(id, &root, &tree, step) {
                    // Sorted against what the walk was sent for, which the note then owes.
                    self.lend(id, step, |state, turn| {
                        state.sort_diff(&root, &diff, &prior, &tree, turn)
                    })
                    .flatten()
                } else {
                    debug_assert!(false, "a view holds no place for an answer: {id:?} at {root:?}");
                    return self.abandon_burst(id, step);
                };
                // Judged once noted, since what was read may have opened the window again.
                self.write_burst(id, step, |held, now, _| held.note_walk_read(origin, now));
                if let Some(watch) = self.watches.get(id)
                    && let Some(burst) = watch.state.held().and_then(HeldAnchor::pre_fire_burst)
                    && let Some(reason) = burst.verdict(self.watches.settle_spec(watch).settle)
                {
                    return self.conclude(id, &reason, step);
                }
            }
            // Read again a `settle` on, but where it was the burst's last: the burst gives up rather
            // than rest again against a region that stays unreadable, and names the first of it. A
            // want of a resource names none, and has said its own line.
            WalkAnswer::Unread(unread) => {
                self.write_burst(id, step, HeldAnchor::note_walk_unread);
                self.name_unread(id, unread.as_ref(), step);
                if let Some(watch) = self.watches.get(id)
                    && let Some(burst) = watch.state.held().and_then(HeldAnchor::pre_fire_burst)
                    && burst.reads_last()
                {
                    if let Some(unread) = unread {
                        step.say(Diagnostic::QuiescenceCeilingUnreadable {
                            watch: watch.reference(id),
                            first_unread: Arc::clone(unread.first()).into(),
                        });
                    }
                    return self.abandon_burst(id, step);
                }
            }
            // A departure the walk read. The next read takes the listing that held the root, one
            // level up, so a root that goes on vanishing climbs to the anchor in at most its depth.
            WalkAnswer::Gone(root) => {
                self.write_burst(id, step, |held, now, _| held.note_walk_read(None, now));
                self.note(id, &EntryNote::Gone(root), NoteOrigin::Own, step);
            }
            // The watch looks for what the name holds in the step's round. Where that is the anchor
            // it holds, nothing was read of it: the burst reads again, and never gives up on this.
            WalkAnswer::Vanished => {
                step.doubts.insert(id);
                self.write_burst(id, step, HeldAnchor::note_walk_unread);
            }
            // The watch rests on the denial and takes no look: an anchor still there would be found,
            // read and denied again, a walk's round trip at a time, for as long as it is denied.
            WalkAnswer::Denied(anchor) => {
                return self.lose_anchor(id, DescentFinding::Denied(anchor), step);
            }
        }
        if self.is_deadline_reached(id) {
            self.send_read(id, Reach::Close, step);
        } else {
            self.write_burst(id, step, |held, _, spec| held.rest_burst(spec));
        }
    }

    /// [`Self::on_read_answer`]'s twin past the fire: the read after `id`'s run answered `answer`,
    /// and the burst ends, whatever that says. It is a cut of the post-command tree, which proves
    /// nothing, so no other read is taken for it.
    fn on_rebase_answer(&mut self, id: WatchId, answer: WalkAnswer, step: &mut Step) {
        // What was found of the anchor while the run was awaited was left to this read, and the watch
        // may stand on an object that left the name. Asked before the answer ends the burst that
        // says so; the look follows in the step's round, and passes by a watch the answer took its
        // anchor from.
        let held = self.watches.get(id).and_then(|watch| watch.state.held());
        if held.is_some_and(HeldAnchor::is_in_doubt) {
            step.doubts.insert(id);
        }
        match answer {
            // Never sorted: what the commands wrote unannounced, owed, would restart a burst after
            // each run without end.
            WalkAnswer::Read(root, tree) => {
                if self.graft(id, &root, &tree, step).is_none() {
                    debug_assert!(false, "a view holds no place for an answer: {id:?} at {root:?}");
                    return self.abandon_burst(id, step);
                }
                self.lend(id, step, |state, turn| state.rebase_baseline(turn));
                self.end_burst(id, step);
            }
            // The view stays the tree the fire was decided on, and the baseline where the run's end
            // left it, never moved blind.
            WalkAnswer::Unread(unread) => {
                self.name_unread(id, unread.as_ref(), step);
                self.abandon_burst(id, step);
            }
            // The root left its name after the walk was sent: a removal while the command ran names
            // the listing that held it, at or above which the walk would have been rooted. What the
            // run absorbed is not left owed: all the walk was sent for was at or under the root,
            // and went with it.
            WalkAnswer::Gone(root) => {
                self.note(id, &EntryNote::Gone(root), NoteOrigin::Own, step);
                self.end_burst(id, step);
            }
            // What the look finds is measured against the baseline the run's end left.
            WalkAnswer::Vanished => {
                step.doubts.insert(id);
                self.abandon_burst(id, step);
            }
            WalkAnswer::Denied(anchor) => {
                self.lose_anchor(id, DescentFinding::Denied(anchor), step);
            }
        }
    }

    /// Each burst due by the step's instant takes what fell ([`WatchState::on_due`]), in the order
    /// it fell. Bursts due at one instant go in their watches' order. Each take moves its burst's
    /// due instant later, or away, and writes no other watch, so the loop ends.
    pub(crate) fn on_due(&mut self, step: &mut Step) {
        while let Some(due @ (_, watch)) =
            self.watches.due().first().copied().filter(|&(at, _)| at <= step.now)
        {
            self.lend(watch, step, WatchState::on_due);
            // In every build: a take that moved nothing would be met here again, without end.
            assert!(
                self.watches.due().first().is_none_or(|&next| next > due),
                "what fell is due still, or what falls next fell sooner (watch = {watch:?})",
            );
        }
    }

    /// Dispatch a [`crate::Input::EffectComplete`] to the watch whose run it is of
    /// ([`WatchState::on_effect_complete`]). A number the registry lacks is a run's kept past its
    /// watch, where one is ([`crate::watch::Watches::note_orphan_completion`]).
    ///
    /// A run kept past its watch has no baseline, so what a failed command was handed joins nothing.
    /// Its last completion says a failure under its watch's name ([`Diagnostic::RunFailed`]) and
    /// that nothing of the watch is left ([`Diagnostic::WatchReaped`]), and drops what it held. A
    /// completion neither a watch nor a kept run awaits is said by its number alone
    /// ([`Diagnostic::EffectCompleteForUnknownWatch`]).
    pub(crate) fn on_effect_complete(&mut self, completion: EffectCompletion, step: &mut Step) {
        let EffectCompletion { watch: id, correlation, outcome } = completion;
        if self
            .lend(id, step, |state, turn| state.on_effect_complete(correlation, outcome, turn))
            .is_some()
        {
            return;
        }
        match self.watches.note_orphan_completion(&mut self.tree, id, correlation, outcome) {
            OrphanVerdict::Decremented => {}
            OrphanVerdict::Ended(watch, end) => {
                if let Some(failures) = end.failures {
                    step.say(Diagnostic::RunFailed {
                        watch: watch.clone(),
                        commands: end.commands,
                        failures,
                    });
                }
                step.say(Diagnostic::WatchReaped { watch });
                step.hold_dropped = true;
            }
            OrphanVerdict::Unawaited => {
                step.say(Diagnostic::EffectCompleteForUnknownWatch { id, correlation, outcome });
            }
        }
    }

    /// The sensor dropped notes (inotify's `IN_Q_OVERFLOW`), and a watch's departure may be among
    /// them: each watch the Tree takes to be bound is asked for again — at once, or by the commit
    /// that still shows its entry ([`reask_watch`]) — and what its answer finds takes its route
    /// ([`Self::on_watch_outcome`]). No watch stands on what it read before the loss, and every burst
    /// in flight is kept: each watch is told in its turn ([`WatchState::on_overflow`]).
    ///
    /// One [`Diagnostic::SensorOverflow`] per call surfaces the event in operator logs — the bursts
    /// the reseed schedules carry no per-watch annotation that they were triggered by overflow.
    pub(crate) fn on_sensor_overflow(&mut self, step: &mut Step) {
        // Taken from the Tree as the overflow found it. A slot the Tree holds unbound is not asked:
        // a refused one waits for a claim to arrive, a departed one for the commit that still shows
        // its entry.
        let bound: Vec<ResourceId> = self.tree.bound().collect();
        // Collected before the first is told, which takes a watch of the registry they are read from.
        let watches: SmallVec<[WatchId; 8]> = self.watches.iter().map(|(id, _)| id).collect();

        for resource in bound {
            reask_watch(&mut self.tree, resource, step);
        }
        for watch in watches {
            self.lend(watch, step, WatchState::on_overflow);
        }

        step.say(Diagnostic::SensorOverflow);
    }

    /// Dispatch a [`crate::Input::ArmAbsorb`]: each watch `watch` runs on, in the order of
    /// [`crate::watch::Watches::firing`], arms its window for `duration` ([`WatchState::on_absorb`]).
    /// A stale `watch`, or a dynamic watch that holds no match, arms nothing.
    pub(crate) fn on_arm_absorb(
        &mut self, watch: WatchId, duration: Option<Duration>, step: &mut Step,
    ) {
        // Collected before the first arm, which takes a watch of the registry `firing` reads.
        let firing: SmallVec<[WatchId; 4]> = self.watches.firing(watch).collect();
        for id in firing {
            self.lend(id, step, |state, turn| state.on_absorb(duration, turn));
        }
    }

    /// True iff the watch's pre-fire burst has reached its deadline ([`Deadline::Reached`]): its
    /// next answer that read is its last, and the outer gate lets it fire past a running descendant.
    pub(crate) fn is_deadline_reached(&self, watch: WatchId) -> bool {
        self.watches
            .get(watch)
            .and_then(|w| w.state.held())
            .and_then(HeldAnchor::pre_fire_burst)
            .is_some_and(|burst| burst.deadline() == Deadline::Reached)
    }
}

#[cfg(test)]
mod tests {
    //! Per-input dispatch tests: each `(state, input)` cell of the transition table gets a focused
    //! test. The engine's flows through its edge are its test binary's (`tests/engine`).

    use crate::Engine;
    use crate::input::Input;
    use crate::probe::ProbeOp;
    use crate::step::StepOutput;
    use crate::testkit::{DEFAULT_EVENTS, Harness, anchor_request};
    use crate::watch::DescentFinding;
    use specter_core::testkit::{dir_snapshot, proven};
    use specter_core::{
        ClassSet, CorrelationId, Departure, Diagnostic, Effect, EffectCompletion, EffectOutcome,
        FsEvent, ProbeFailure, ProbeOutcome, ProbeRead, ProbeResponse, ProofAuthority, ResourceId,
        StateLabel, WatchRequest,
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
        harness.conclude("w");
        harness.disk_mut().write("/anchor/a", 2);
        harness.inject("/anchor/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.end_run("w", EffectOutcome::Ok);
        harness
    }

    /// [`rebasing`], an overflow under the run having put the hold in doubt too: the read's answer
    /// sends the watch down its path.
    fn rebasing_in_doubt() -> Harness {
        let mut harness = reading();
        harness.conclude("w");
        harness.step(Input::SensorOverflow);
        harness.end_run("w", EffectOutcome::Ok);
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
        assert!(matches!(harness.request("w").read, ProbeRead::AnchorFile), "fixture: a stat");

        harness.answer("w", proven(dir_snapshot(&[])));
    }

    // ---- a note at a slot no watch holds ----

    /// A note at a slot no watch holds — one the kernel queued before the slot's watch was let go —
    /// is said unwatched and moves nothing: at a slot that is gone, and at the anchor of a watch
    /// its read was denied, which a note there would otherwise send down its path.
    #[test]
    fn fs_event_for_unwatched_resource_emits_diagnostic() {
        let mut harness = Harness::new(["/p/w/"]);
        harness.attach(anchor_request("w", "/p/w"));
        harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        let watch = harness.watch("w").id();
        let anchor = harness.engine().watches.get(watch).expect("parked").seat.anchor;

        // The null key names no slot, as one reaped since names none.
        for resource in [ResourceId::default(), anchor] {
            let event = FsEvent::Changed(ClassSet::STRUCTURE);
            let out = harness.step(Input::FsEvent { resource, event });

            assert_eq!(out.diagnostics[..], [Diagnostic::EventOnUnwatchedResource { resource }]);
            assert_eq!(harness.watch("w").label(), StateLabel::Parked, "and moves nothing");
        }
    }

    /// A read denied at its anchor, a Seed's, a closing read or the one after a run, rests the watch
    /// on that denial, never on a refusal of the anchor's watch. The denial is the read's answer,
    /// so none is left to cancel; and it takes the anchor from the watch, so a doubt of its hold,
    /// which would find that anchor there and read it again, takes no look.
    #[test]
    fn a_read_denied_at_its_anchor_rests_the_watch_on_the_denial() {
        for mut harness in [seeding(), reading(), rebasing(), rebasing_in_doubt()] {
            let denial = ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
            let denied = harness.answer("w", denial);
            assert!(denied.probe_ops.is_empty(), "{:?}", denied.probe_ops);
            let watch = harness.watch("w").id();
            let parked = harness.engine().watches.get(watch).expect("parked");
            assert_eq!(parked.state.finding(), Some(DescentFinding::Denied(parked.seat.anchor)));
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

            let out = engine.dispatch(input, *t).into_output();
            let sent = out.probe_ops.values().find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request.correlation),
                ProbeOp::Cancel { .. } => None,
            });
            last.probe = sent.or(last.probe);
            if let Some(effect) = out.effects.last() {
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
            let last = Last { probe: Some(harness.request("w").correlation), effect: None };
            let engine = harness.into_engine();
            let resource = engine.watches.get(watch).expect("attached").seat.anchor;
            (engine, watch, resource, now, last)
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
                    let probes_emitted = out
                        .probe_ops
                        .values()
                        .filter(|op| matches!(op, ProbeOp::Probe { .. }))
                        .count();
                    let cancels_emitted = out
                        .probe_ops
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
