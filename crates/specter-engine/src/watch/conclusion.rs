//! What the burst of a watch that runs comes to once it concludes: a pin, where it starts no run,
//! or a run, held back, or awaited past its fire until its commands have ended; and the window of
//! an operator's `absorb`, under which a burst that would run pins.

use crate::watch::state::{
    AnchorState, AwaitVerdict, Baseline, HeldAnchor, Reaction, Run, RunEnd, SpawnState,
    StableReason,
};
use crate::watch::turn::Turn;
use crate::watch::{AnswerVerdict, WatchState};
use specter_core::{AbsorbMode, CorrelationId, Diagnostic, EffectOutcome};
use std::time::Duration;

impl HeldAnchor {
    /// The burst of a watch that runs concluded by `reason` ([`StableReason`]) over the view its
    /// closing read was taken into. Where it starts no run the watch settles it alone, and pins
    /// ([`Self::pin_burst`]):
    ///
    /// - a view its baseline holds ([`Self::differs`]) owes no run, counted where something asked
    ///   the burst for quiet ([`Self::is_asked`]);
    /// - a burst an `absorb` window takes in folds ([`Self::folds`]),
    ///   [`Diagnostic::QuiescenceAbsorbed`]: the window is spent by the first burst that would have
    ///   run.
    ///
    /// Any other owes a run, the engine's to hold back or to start ([`crate::Engine::fire`]).
    pub(super) fn conclude(
        &mut self, reason: StableReason, baseline: &mut Baseline, state: &mut SpawnState,
        turn: &mut Turn<'_>,
    ) -> AnswerVerdict {
        // Before the `absorb`: a burst that owes no run spends no window.
        if !self.differs(baseline) {
            if self.is_asked() {
                state.note_suppressed();
            }
        } else if self.folds(state) {
            turn.say(Diagnostic::QuiescenceAbsorbed);
            state.note_absorb_fold();
        } else {
            return AnswerVerdict::OwesRun(reason);
        }
        self.pin_burst(&reason, baseline, turn.now(), turn.spec());
        AnswerVerdict::Done
    }

    /// The run the watch awaited is over, and ended as `end`: the watch keeps how, in `state`, and
    /// says so where a command failed ([`Diagnostic::RunFailed`]); its baseline moves over the run's
    /// input, but for what failed ([`Baseline::rebase`]); and the run's one read is sent
    /// ([`Self::read_after_run`]).
    fn end_run(
        &mut self, end: RunEnd, baseline: &mut Baseline, state: &mut SpawnState,
        turn: &mut Turn<'_>,
    ) {
        if let Some(failures) = end.failures {
            turn.say(Diagnostic::RunFailed { commands: end.commands, failures });
        }
        state.record_ended(end, turn.wall());
        // An awaited run commits nothing, so the view is still the tree the fire was decided on,
        // and the baseline moves to it here, once, before the read is sent: one that cannot read
        // leaves the run's input consumed, and a run that left nothing to read ends on this move,
        // what was said since holding its fire-time state there.
        baseline.rebase(self, &turn.seat().path);
        self.read_after_run(turn);
    }
}

impl WatchState {
    /// Its burst concluded on a run, which is held back ([`HeldAnchor::drain_burst`]).
    pub(crate) fn drain_burst(&mut self, turn: &Turn<'_>) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "drain_burst: no anchor held (watch = {:?})", turn.id());
            return;
        };
        held.drain_burst();
    }

    /// Its burst, concluded by `reason`, crosses its fire and awaits `run`
    /// ([`HeldAnchor::fire_burst`]), whose Effects are out: said in one line
    /// ([`Diagnostic::WatchFired`]), with what last opened the window its deadline cut short, where
    /// that forced it ([`StableReason::forced`]), and counted.
    pub(crate) fn fire_burst(&mut self, run: Run, reason: &StableReason, turn: &mut Turn<'_>) {
        let Self { anchor: AnchorState::Held(held), reaction: Reaction::Spawn(state), .. } = self
        else {
            debug_assert!(false, "fire_burst: a watch that runs nothing (watch = {:?})", turn.id());
            return;
        };
        turn.say(Diagnostic::WatchFired { count: run.len(), forced: reason.forced().cloned() });
        state.record_fired(run.len(), turn.wall());
        held.fire_burst(run, reason);
    }

    /// Its burst, concluded by `reason`, starts no run, and pins ([`HeldAnchor::pin_burst`]).
    pub(crate) fn pin_burst(&mut self, reason: &StableReason, turn: &Turn<'_>) {
        let Self { anchor: AnchorState::Held(held), baseline, .. } = self else {
            debug_assert!(false, "pin_burst: no anchor held (watch = {:?})", turn.id());
            return;
        };
        held.pin_burst(reason, baseline, turn.now(), turn.spec());
    }

    /// The command of the Effect minted `correlation` ended as `outcome` says, and counts toward
    /// the run the watch awaits ([`HeldAnchor::note_effect_completion`]), whose last ends it
    /// ([`HeldAnchor::end_run`]). One no run awaits is said
    /// ([`Diagnostic::EffectCompleteUnawaited`]), whatever the watch is and does.
    pub(crate) fn on_effect_complete(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, turn: &mut Turn<'_>,
    ) {
        if let Self {
            anchor: AnchorState::Held(held),
            baseline,
            reaction: Reaction::Spawn(state),
            ..
        } = self
        {
            match held.note_effect_completion(correlation, outcome, &turn.seat().path) {
                AwaitVerdict::Decremented => return,
                AwaitVerdict::Ended(end) => return held.end_run(end, baseline, state, turn),
                AwaitVerdict::Unawaited => {}
            }
        }
        // A fault, as one delivered twice is: a run is awaited until its last completion.
        turn.say(Diagnostic::EffectCompleteUnawaited { correlation, outcome });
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
        turn.say(Diagnostic::AbsorbArmed { mode });
        // Read before it folds, as at every release: what no watch speaks for may have moved since
        // it drained, and left out of the fold would be run on later.
        if let Some(held) = self.held_mut().filter(|held| held.is_draining()) {
            held.read_on(turn);
        }
    }
}
