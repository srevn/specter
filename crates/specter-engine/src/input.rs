//! What a step is handed ([`Input`]), and which watches that reaches, in what order: each event of
//! a drain, an overflow among them, a walk's answer, a command's end, what falls due, an `absorb`
//! and an operator's look, each told to a watch in its turn.

use crate::Engine;
use crate::step::{Moment, Step};
use crate::tree::Resource;
use crate::watch::{AnswerVerdict, NoteOrigin, OrphanVerdict, RunEnd, WatchState};
use smallvec::SmallVec;
use specter_core::{
    Diagnostic, EffectCompletion, FsEvent, Line, ProbeResponse, ResourceId, WatchId, WatchName,
    WatchSet, WatcherEvent,
};
use std::time::Duration;

/// What one step is handed: what a watch or an actor says, what is due, or an operator's command.
///
/// An actor answers by its watch's number, so a late answer is never a later watch's of the name;
/// an operator asks by the name.
///
/// # The order of a tick
///
/// What one tick takes is stepped in the order the kinds stand in: what came, then what has fallen
/// due, then what is asked, whose kinds have no order among themselves. Each of the first four says
/// why it goes before those below it.
#[derive(Debug)]
pub enum Input {
    /// What a drain of the watcher handed over, whole: one observation of the disk, which names a
    /// slot once at most and tells an overflow last.
    ///
    /// First, so that what was written before an answer or a completion came is told before it. A
    /// command's notes are queued by the time its process can be reaped, so its own writes are its
    /// run's, and so is the unlink of that run's diff file. A write made under a walk opens the
    /// window the walk's answer meets, and the read an overflow asks for takes the walk's place. No
    /// order places three things: another program's change between the command's exit and the tick
    /// that takes its completion, which is taken for the run's; on inotify, a close-after-write
    /// raised at the last close, by whoever holds the descriptor; and a writer the command left
    /// behind.
    WatcherEvents(Vec<WatcherEvent>),
    /// A walk's answer, judged by what stands as it is stepped, though its walk read earlier.
    ///
    /// - Before a completion: a command that ran as the walk read may have written, behind the read,
    ///   what no watch speaks for. A watch its run holds back is held back still, and reads again
    ///   once that run is over. An answer that comes a tick behind that run's end meets no hold.
    /// - Before what is due: its burst's deadline is armed still, though it fell before the tick.
    ///   An answer that finds its window open rests the burst, and the deadline's own closing read
    ///   is the last.
    ProbeResponse(ProbeResponse),
    /// One Effect's completion, as the actuator answers it.
    ///
    /// - Before what is due: a watch its run held back is due at once.
    /// - Before what is asked: while a run is awaited, what a reload finds of its tree may be folded
    ///   as the run's own.
    EffectComplete(EffectCompletion),
    /// What is due is taken: each burst due by the step's `now` ([`Engine::next_due`]), and nothing
    /// where none is.
    ///
    /// Before what is asked: a look may wait on the disk, and by then each read that fell due has
    /// left.
    Due,
    /// The watches the operator wants, whole: the engine brings the watches requests made to them.
    Watches(WatchSet),
    /// Arm the operator `absorb` window on each watch the one named `watch` fires on, its own or, a
    /// dynamic watch's, each of its matches': its next fireable burst, or the one in flight, advances
    /// the baseline silently instead of firing — an expected replication folded into the settled
    /// reference, not echoed ([`Diagnostic::AbsorbArmed`] per window,
    /// [`Diagnostic::QuiescenceAbsorbed`] per fold). A name no watch has arms nothing: nothing there
    /// would run.
    ///
    /// `duration` is the window length: `None` ⇒ one `settle` interval of the watch it arms,
    /// consume-on-first (a one-shot cover for a single replication); `Some(d)` ⇒ a window persisting
    /// `d` (a run of them). The engine derives each `(expiry, mode)`, so the wire carries only the
    /// raw duration.
    ArmAbsorb { watch: WatchName, duration: Option<Duration> },
    /// Each watch looks down its path again, as an operator asks, for what no kernel tells of a path:
    /// a directory further up swapped, a volume mounted over it, leave to search one given back.
    LookAgain,
}

impl Engine {
    /// The pure step: `input` at `now`, deterministic and total, with no call out. What it owes is
    /// left owed ([`Step`]): its asks, and the watches it sends down their paths, for the round
    /// ([`Self::answer_watches`]), and whether a hold may have dropped for the step's end
    /// ([`Self::step`]).
    #[must_use]
    pub(crate) fn dispatch(&mut self, input: Input, now: Moment) -> Step {
        let mut step = Step::new(now);
        match input {
            Input::WatcherEvents(events) => self.on_watcher_events(events, &mut step),
            Input::ProbeResponse(response) => self.on_probe_response(response, &mut step),
            Input::EffectComplete(completion) => self.on_effect_complete(completion, &mut step),
            Input::Due => self.on_due(&mut step),
            Input::Watches(set) => self.on_watches(&set, &mut step),
            Input::ArmAbsorb { watch, duration } => self.on_arm_absorb(&watch, duration, &mut step),
            Input::LookAgain => self.on_look_again(&mut step),
        }
        step
    }

    /// Dispatch a drain of the watcher: each of `events` is told in its turn, and only after the
    /// last does the step's round ask and look for what they owe; what it finds is told as an event's
    /// word too ([`Step::origin`]). Asks put between two could let go of the slot the second names,
    /// which would then reach nobody, or place another watch there, which never raised it. So neither
    /// what a watch holds past a drain nor what it runs on turns on the order the kernel queued the
    /// events in.
    fn on_watcher_events(&mut self, events: Vec<WatcherEvent>, step: &mut Step) {
        step.origin = NoteOrigin::Event;
        for event in events {
            match event {
                WatcherEvent::Fs { resource, event } => self.on_fs_event(resource, event, step),
                WatcherEvent::Overflow => self.on_sensor_overflow(step),
            }
        }
    }

    /// Dispatch `event`, which the kernel watch at `resource` says of its object, to the claims
    /// there: a change to those that asked for it ([`Self::tell_change`]), a departure to each by
    /// its role ([`Self::depart`]).
    ///
    /// At a slot that is gone, or that no claim leans on, it is said, and moves nothing
    /// ([`Diagnostic::EventOnUnwatchedResource`]). No watcher tells of one: a watch let go tells
    /// nothing after ([`specter_core::Watcher::unwatch`]), a step lets none go before its events
    /// are told, and a slot whose own departure leaves it unclaimed is named no more in its drain.
    fn on_fs_event(&mut self, resource: ResourceId, event: FsEvent, step: &mut Step) {
        if !self.tree.get(resource).is_some_and(Resource::is_claimed) {
            step.say(Line {
                watch: None,
                diagnostic: Diagnostic::EventOnUnwatchedResource { resource },
            });
            return;
        }
        match event {
            FsEvent::Changed(classes) => self.tell_change(resource, classes, step),
            FsEvent::Gone(departure) => self.depart(resource, Some(departure), step),
        }
    }

    /// Dispatch a [`ProbeResponse`] to the watch whose walk it answers ([`WatchState::on_answer`]),
    /// and do what of it bears on another watch: a dynamic watch's matches ([`Self::attach_matches`],
    /// [`Self::reconcile_matches`]), or a run ([`Self::fire`]). One whose watch is gone changes
    /// nothing, and is said of none ([`Diagnostic::StaleProbeResponse`]).
    fn on_probe_response(&mut self, response: ProbeResponse, step: &mut Step) {
        let ProbeResponse { owner: id, correlation, outcome } = response;
        match self.lend(id, step, |state, turn| state.on_answer(correlation, outcome, turn)) {
            Some(AnswerVerdict::Done) => {}
            Some(AnswerVerdict::OwesMatches(matches)) => {
                self.attach_matches(id, &matches, step);
            }
            Some(AnswerVerdict::OwesPass(matches)) => self.reconcile_matches(id, matches, step),
            Some(AnswerVerdict::OwesRun(reason)) => self.fire(id, &reason, step),
            None => step.say(Line {
                watch: None,
                diagnostic: Diagnostic::StaleProbeResponse { correlation },
            }),
        }
    }

    /// Dispatch a [`Input::EffectComplete`] to the watch whose run it is of
    /// ([`WatchState::on_effect_complete`]). A number the registry lacks is a run's kept past its
    /// watch, where one is ([`crate::watch::Watches::note_orphan_completion`]).
    ///
    /// A run kept past its watch has no baseline, so what a failed command was handed joins nothing.
    /// Its last completion says, under its watch's name, a failure ([`Diagnostic::RunFailed`]) and
    /// then that nothing of the watch is left ([`Diagnostic::WatchReaped`]), and drops what it held.
    /// A completion neither a watch nor a kept run awaits is said of none
    /// ([`Diagnostic::EffectCompleteUnawaited`]).
    fn on_effect_complete(&mut self, completion: EffectCompletion, step: &mut Step) {
        let EffectCompletion { watch: id, correlation, outcome } = completion;
        if self
            .lend(id, step, |state, turn| state.on_effect_complete(correlation, outcome, turn))
            .is_some()
        {
            return;
        }
        match self.watches.note_orphan_completion(&mut self.tree, id, correlation, outcome) {
            OrphanVerdict::Decremented => {}
            OrphanVerdict::Ended(name, RunEnd { commands, failures }) => {
                if let Some(failures) = failures {
                    step.say(Line {
                        watch: Some(name.clone()),
                        diagnostic: Diagnostic::RunFailed { commands, failures },
                    });
                }
                step.say(Line { watch: Some(name), diagnostic: Diagnostic::WatchReaped });
                step.hold_dropped = true;
            }
            OrphanVerdict::Unawaited => step.say(Line {
                watch: None,
                diagnostic: Diagnostic::EffectCompleteUnawaited { correlation, outcome },
            }),
        }
    }

    /// The kernel dropped notes (inotify's `IN_Q_OVERFLOW`), and an object's departure may be among
    /// them: each kernel watch the Tree takes to be bound is asked for again — at once, or by the
    /// commit that still shows its entry ([`crate::tree::Tree::reask`]) — and what its answer finds
    /// takes its route ([`Self::on_watch_outcome`]). No watch stands on what it read before the loss,
    /// and every burst in flight is kept: each watch is told in its turn
    /// ([`WatchState::on_overflow`]).
    ///
    /// One [`Diagnostic::SensorOverflow`] per call surfaces the event in operator logs — the bursts
    /// the reseed schedules carry no per-watch annotation that they were triggered by overflow.
    fn on_sensor_overflow(&mut self, step: &mut Step) {
        // Taken from the Tree as the overflow found it. A slot the Tree holds unbound is not asked:
        // a refused one waits for a claim to arrive, a departed one for the look its departure sent,
        // where it is an anchor's, or for the commit that still shows its entry.
        let bound: Vec<ResourceId> = self.tree.bound().collect();
        // Collected before the first is told, which takes a watch of the registry they are read from.
        let watches: SmallVec<[WatchId; 8]> = self.watches.iter().map(|(id, _)| id).collect();

        for resource in bound {
            if self.tree.reask(resource) {
                step.ask(resource, None);
            }
        }
        for watch in watches {
            self.lend(watch, step, WatchState::on_overflow);
        }

        step.say(Line { watch: None, diagnostic: Diagnostic::SensorOverflow });
    }

    /// Each burst due by the step's instant takes what fell ([`WatchState::on_due`]), in the order
    /// it fell. Bursts due at one instant go in their watches' order. Each take moves its burst's
    /// due instant later, or away, and writes no other watch, so the loop ends.
    fn on_due(&mut self, step: &mut Step) {
        while let Some(due @ (_, watch)) =
            self.watches.due().first().copied().filter(|&(at, _)| at <= step.now.instant)
        {
            self.lend(watch, step, WatchState::on_due);
            // In every build: a take that moved nothing would be met here again, without end.
            assert!(
                self.watches.due().first().is_none_or(|&next| next > due),
                "what fell is due still, or what falls next fell sooner (watch = {watch:?})",
            );
        }
    }

    /// Dispatch a [`Input::ArmAbsorb`]: each watch the one named `watch` runs on, in the order of
    /// [`crate::watch::Watches::firing`], arms its window for `duration` ([`WatchState::on_absorb`]).
    /// A name no watch has, or a dynamic watch that holds no match, arms nothing.
    fn on_arm_absorb(&mut self, watch: &WatchName, duration: Option<Duration>, step: &mut Step) {
        let Some(id) = self.watches.find_by_name(watch) else { return };
        // Collected before the first arm, which takes a watch of the registry `firing` reads.
        let firing: SmallVec<[WatchId; 4]> = self.watches.firing(id).collect();
        for id in firing {
            self.lend(id, step, |state, turn| state.on_absorb(duration, turn));
        }
    }

    /// Dispatch an [`Input::LookAgain`]: each watch the engine holds, a match among them, looks down
    /// its path in the step's round ([`Self::descend`]), and is told there what stopped it
    /// ([`WatchState::on_look_again`]).
    fn on_look_again(&self, step: &mut Step) {
        step.looks.extend(self.watches.iter().map(|(id, _)| id));
    }
}

#[cfg(test)]
mod tests {
    //! The engine's flows through its edge are its test binary's (`tests/engine`).

    use crate::Engine;
    use crate::input::Input;
    use crate::step::ProbeOp;
    use crate::testkit::{DEFAULT_EVENTS, Harness, anchor_request, moment};
    use proptest::prelude::*;
    use specter_core::testkit::dir_snapshot;
    use specter_core::{
        ClassSet, CorrelationId, Departure, Diagnostic, Effect, EffectCompletion, EffectOutcome,
        FsEvent, Line, ProbeCorrelation, ProbeFailure, ProbeOutcome, ProbeResponse, ProofAuthority,
        ResourceId, StateLabel, WatchId, WatchRequest, WatcherEvent,
    };
    use std::time::{Duration, Instant};

    /// An event at a slot no claim leans on, which no watcher tells of, is said and moves nothing:
    /// at a slot that is gone, and at the anchor of a watch that gave up its claim there, its read
    /// denied.
    #[test]
    fn an_event_at_a_slot_no_claim_leans_on_is_said_and_moves_nothing() {
        let mut harness = Harness::new(["/p/w/"]);
        harness.attach(anchor_request("w", "/p/w"));
        harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        let watch = harness.watch("w").id();
        let anchor = harness.engine().watches.get(watch).expect("parked").seat.anchor;

        // The null key names no slot, as one reaped since names none.
        for resource in [ResourceId::default(), anchor] {
            let event = FsEvent::Changed(ClassSet::STRUCTURE);
            let out =
                harness.step(Input::WatcherEvents(vec![WatcherEvent::Fs { resource, event }]));

            let diagnostic = Diagnostic::EventOnUnwatchedResource { resource };
            assert_eq!(out.lines[..], [Line { watch: None, diagnostic }]);
            assert_eq!(harness.watch("w").label(), StateLabel::Parked, "and moves nothing");
        }
    }

    /// An input the engine is dispatched. None names a slot at random: the resource is always the
    /// one a fresh attach anchors at.
    #[derive(Clone, Debug)]
    enum Action {
        Drain { events: Vec<FsEvent>, overflowed: bool },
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
            (prop::collection::vec(arb_fsevent(), 0..4), prop::bool::weighted(0.2))
                .prop_map(|(events, overflowed)| Action::Drain { events, overflowed }),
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
        probe: Option<ProbeCorrelation>,
        effect: Option<Effect>,
    }

    /// Apply `action` to a freshly-attached single-watch engine, in one step, and note in `last`
    /// what it emitted for the next action to answer.
    fn run_action(
        engine: &mut Engine, watch: WatchId, resource: ResourceId, action: Action, t: &mut Instant,
        last: &mut Last,
    ) {
        let input = match action {
            Action::Drain { events, overflowed } => {
                let events = events.into_iter().map(|event| WatcherEvent::Fs { resource, event });
                let overflow = overflowed.then_some(WatcherEvent::Overflow);
                Input::WatcherEvents(events.chain(overflow).collect())
            }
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

        let out = engine.dispatch(input, moment(*t)).into_output();
        let sent = out.probe_ops.values().find_map(|op| match op {
            ProbeOp::Probe { request } => Some(request.correlation),
            ProbeOp::Cancel { .. } => None,
        });
        last.probe = sent.or(last.probe);
        if let Some(effect) = out.effects.last() {
            last.effect = Some(effect.clone());
        }
    }

    /// `w` on `/`, hearing both classes of its tree's proof: the engine handed over for the pure
    /// step, the watch's number, its anchor's slot, the instant it attached at, and what its attach
    /// left to answer: its Seed's read. Every read the actions answer is a walk of the subtree, which
    /// a listing answers as a walker does. The pure step takes no look, so a denied read alone takes
    /// `/` from the watch, for the rest of the test.
    fn fresh_engine_with_watch() -> (Engine, WatchId, ResourceId, Instant, Last) {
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

        /// No sequence of inputs panics the step, a debug build's tripwires included.
        #[test]
        fn prop_step_is_total(
            actions in prop::collection::vec(arb_action(), 0..32),
        ) {
            let (mut engine, watch, resource, mut t, mut last) =
                fresh_engine_with_watch();
            for action in actions {
                run_action(&mut engine, watch, resource, action, &mut t, &mut last);
            }
        }
    }
}
