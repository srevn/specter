//! What a watch's burst comes to once it concludes: a pin, where it starts no run, or a run, held
//! back, or awaited past its fire until its commands have ended; a dynamic watch's pass, as it
//! closes; and the window of an operator's `absorb`, under which a burst that would run pins.

use crate::discovery::UnsupportedMatch;
use crate::watch::turn::Turn;
use crate::watch::{
    AnchorState, AnswerVerdict, AwaitVerdict, Baseline, HeldAnchor, MintNarration, Reaction, Run,
    RunEnd, StableReason, WatchState,
};
use specter_core::{AbsorbMode, CorrelationId, Diagnostic, EffectOutcome};
use std::time::Duration;

/// A dynamic watch that holds more matches than this makes [`Diagnostic::DiscoveryFanoutThreshold`],
/// once in its lifetime: the pattern is matching more targets than typical — likely a too-broad
/// pattern.
const FANOUT_WARNING_THRESHOLD: usize = 1000;

impl HeldAnchor {
    /// Its burst concluded by `reason` ([`crate::watch::PreFireBurst::verdict`]) over the view its
    /// closing read was taken into. Where it starts no run the watch settles it alone, and pins
    /// ([`Self::pin_burst`]):
    ///
    /// - a dynamic watch runs nothing, and owes a pass over the matches its view lists
    ///   ([`Turn::resolve_matches`]);
    /// - a view its baseline holds ([`Self::differs`]) owes no run, counted where something asked
    ///   the burst for quiet ([`Self::is_asked`]);
    /// - a burst an `absorb` window takes in folds ([`Self::folds`]),
    ///   [`Diagnostic::QuiescenceAbsorbed`]: the window is spent by the first burst that would have
    ///   run.
    ///
    /// Any other owes a run, the engine's to hold back or to start ([`crate::Engine::fire`]).
    pub(super) fn conclude(
        &mut self, reason: StableReason, baseline: &mut Baseline, reaction: &mut Reaction,
        turn: &mut Turn<'_>,
    ) -> AnswerVerdict {
        let verdict = match reaction {
            // Read over the baseline the pin then moves to this view, against which no branch would
            // have opened. A file answers for no match, there or gone, so it owes no pass: one over
            // an empty set would reap every match the watch holds, and close its enumeration.
            Reaction::Mint { state, .. } => turn
                .resolve_matches(self, baseline, state.miss())
                .map_or(AnswerVerdict::Taken, AnswerVerdict::OwesPass),
            // Before the `absorb`: a burst that owes no run spends no window.
            Reaction::Spawn(state) if !self.differs(baseline) => {
                if self.is_asked() {
                    state.note_suppressed();
                }
                AnswerVerdict::Taken
            }
            Reaction::Spawn(state) if self.folds(state) => {
                turn.say(Diagnostic::QuiescenceAbsorbed { watch: turn.reference() });
                state.note_absorb_fold();
                AnswerVerdict::Taken
            }
            Reaction::Spawn(_) => return AnswerVerdict::OwesRun(reason),
        };
        self.pin_burst(&reason, baseline, turn.now(), turn.spec());
        verdict
    }
}

impl WatchState {
    /// Its burst concluded on a run, which is held back ([`crate::watch::HeldAnchor::drain_burst`]).
    pub(crate) fn drain_burst(&mut self, turn: &Turn<'_>) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "drain_burst: no anchor held (watch = {:?})", turn.id());
            return;
        };
        held.drain_burst();
    }

    /// Its burst, concluded by `reason`, crosses its fire and awaits `run`
    /// ([`crate::watch::HeldAnchor::fire_burst`]), counted, for its Effects are out.
    pub(crate) fn fire_burst(&mut self, run: Run, reason: &StableReason, turn: &Turn<'_>) {
        let Self { anchor: AnchorState::Held(held), reaction: Reaction::Spawn(state), .. } = self
        else {
            debug_assert!(false, "fire_burst: a watch that runs nothing (watch = {:?})", turn.id());
            return;
        };
        state.record_fired(run.len(), turn.now());
        held.fire_burst(run, reason);
    }

    /// Its burst, concluded by `reason`, starts no run, and pins
    /// ([`crate::watch::HeldAnchor::pin_burst`]).
    pub(crate) fn pin_burst(&mut self, reason: &StableReason, turn: &Turn<'_>) {
        let Self { anchor: AnchorState::Held(held), baseline, .. } = self else {
            debug_assert!(false, "pin_burst: no anchor held (watch = {:?})", turn.id());
            return;
        };
        held.pin_burst(reason, baseline, turn.now(), turn.spec());
    }

    /// The command of the Effect minted `correlation` ended as `outcome` says, and counts toward
    /// the run the watch awaits ([`crate::watch::HeldAnchor::note_effect_completion`]), whose last
    /// ends it ([`Self::end_run`]). One no run awaits is said
    /// ([`Diagnostic::EffectCompleteUnawaited`]), whatever the watch is and does.
    pub(crate) fn on_effect_complete(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, turn: &mut Turn<'_>,
    ) {
        let counted = self.held_mut().map_or(AwaitVerdict::Unawaited, |held| {
            held.note_effect_completion(correlation, outcome, &turn.seat().path)
        });
        match counted {
            AwaitVerdict::Decremented => {}
            AwaitVerdict::Ended(end) => self.end_run(end, turn),
            // A fault, as one delivered twice is: a run is awaited until its last completion.
            AwaitVerdict::Unawaited => turn.say(Diagnostic::EffectCompleteUnawaited {
                watch: turn.reference(),
                correlation,
                outcome,
            }),
        }
    }

    /// The run the watch awaited is over, and ended as `end`: the watch keeps how, and says so where
    /// a command failed ([`Diagnostic::RunFailed`]); its baseline moves over the run's input, but
    /// for what failed ([`crate::watch::Baseline::rebase`]); and the run's one read is sent
    /// ([`crate::watch::HeldAnchor::read_after_run`]).
    fn end_run(&mut self, end: RunEnd, turn: &mut Turn<'_>) {
        let Self {
            anchor: AnchorState::Held(held),
            baseline,
            reaction: Reaction::Spawn(state),
            ..
        } = self
        else {
            debug_assert!(false, "end_run: a watch that awaits no run (watch = {:?})", turn.id());
            return;
        };
        if let Some(failures) = end.failures {
            turn.say(Diagnostic::RunFailed {
                watch: turn.reference(),
                commands: end.commands,
                failures,
            });
        }
        state.record_ended(end, turn.now());
        // An awaited run commits nothing, so the view is still the tree the fire was decided on,
        // and the baseline moves to it here, once, before the read is sent: one that cannot read
        // leaves the run's input consumed, and a run that left nothing to read ends on this move,
        // what was said since holding its fire-time state there.
        baseline.rebase(held, &turn.seat().path);
        held.read_after_run(turn);
    }

    /// An operator arms the watch's `absorb` window, or arms it again: the last writer wins, over
    /// the whole window, and each is said ([`Diagnostic::AbsorbArmed`]), so a `tail` sees every arm
    /// and not the folds alone. `None` is a one-shot window one `settle` of the watch wide
    /// ([`AbsorbMode::ConsumeOnFirst`]), to cover a single expected replication; `Some(duration)`
    /// one of that width ([`AbsorbMode::PersistUntil`]), to cover a run of them. One of no width
    /// (`--for 0s`) takes in the burst in flight and nothing after it.
    ///
    /// The window takes in a burst it finds before its fire, as one woken inside it
    /// ([`HeldAnchor::folds`]): the replication's events may open a burst before the operator's word
    /// arrives. That burst holds nothing back from then on ([`Self::holds_ancestors_as`]), and
    /// nothing holds it back: one that drains rests for its reconfirm read, which folds.
    ///
    /// A dynamic watch runs nothing to fold: asked of one it is its caller's breach, loud in a debug
    /// build, and arms nothing.
    pub(crate) fn on_absorb(&mut self, duration: Option<Duration>, turn: &mut Turn<'_>) {
        let Reaction::Spawn(state) = &mut self.reaction else {
            debug_assert!(false, "on_absorb: a watch that runs nothing (watch = {:?})", turn.id());
            return;
        };
        let (width, mode) = match duration {
            Some(duration) => (duration, AbsorbMode::PersistUntil),
            None => (turn.spec().settle, AbsorbMode::ConsumeOnFirst),
        };
        state.arm_absorb(turn.now() + width, mode);
        turn.say(Diagnostic::AbsorbArmed { watch: turn.reference(), mode });
        // Read before it folds, as at every release: what no watch speaks for may have moved since
        // it drained, and left out of the fold would be run on later.
        if let Some(held) = self.held_mut().filter(|held| held.is_draining()) {
            held.read_on(turn);
        }
    }

    /// A dynamic watch's pass is over, and leaves it `minted_count` matches, one kept beneath a
    /// denied directory among them. It says, each once in its lifetime, that the pass went on without
    /// a match no watch can anchor, `unsupported` ([`Diagnostic::DiscoveryUnsupportedAnchorKind`]),
    /// and that its matches grew past [`FANOUT_WARNING_THRESHOLD`]; and its enumeration closes, the
    /// set the pass leaves being certified.
    pub(crate) fn close_pass(
        &mut self, minted_count: usize, unsupported: Option<&UnsupportedMatch>, turn: &mut Turn<'_>,
    ) {
        let Reaction::Mint { state, .. } = &mut self.reaction else {
            debug_assert!(false, "close_pass: a watch with no pass (watch = {:?})", turn.id());
            return;
        };
        if let Some(UnsupportedMatch { dir, name, kind }) = unsupported
            && state.narrate_once(MintNarration::UnsupportedAnchorKind)
        {
            turn.say(Diagnostic::DiscoveryUnsupportedAnchorKind {
                watch: turn.reference(),
                path: dir.join(name.as_str()).into(),
                kind: *kind,
            });
        }
        // The count first: a pass below the threshold leaves its line unmade.
        if minted_count > FANOUT_WARNING_THRESHOLD
            && state.narrate_once(MintNarration::FanoutThreshold)
        {
            turn.say(Diagnostic::DiscoveryFanoutThreshold {
                watch: turn.reference(),
                count: minted_count,
            });
        }
        state.close_enumeration();
    }
}
