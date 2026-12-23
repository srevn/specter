//! What a watch's run comes to as its commands end: each is counted, and the last ends the run, how
//! it ended kept and said, the baseline moved over the run's input and its one read sent.

use crate::watch::turn::Turn;
use crate::watch::{AnchorState, AwaitVerdict, Reaction, RunEnd, WatchState};
use specter_core::{CorrelationId, Diagnostic, EffectOutcome};

impl WatchState {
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
}
