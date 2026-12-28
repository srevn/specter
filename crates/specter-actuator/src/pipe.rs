//! A step's stages, waited on as one job: a lone stage as it ends; a pipe's at once, a thread each,
//! folded as `set -o pipefail` folds them, each failure stopping the stages upstream of it.

use crate::lifecycle::Step;
use crossbeam::channel::unbounded;
use specter_core::{EffectOutcome, Termination};
use std::io;
use std::ops::Range;
use std::thread;
use tracing::field::display;

/// Waits on `step`'s stages and answers how the step ended: a lone stage as it ended, a pipe as
/// [`Pipefail`] folds its stages' reports.
///
/// A pipe's stages are waited on at once, a thread each, so a failure is seen when it happens: a
/// stage upstream of it that blocks without writing (`sleep 60`) would otherwise hold the wait before
/// the failure was ever read. The stage threads are scoped to the wait, so one that died before it
/// reported would make the wait itself panic: a stage whose ending is unknown never folds as one
/// that succeeded.
pub(crate) fn wait(step: &Step) -> EffectOutcome {
    if let [lone] = &*step.stages {
        return lone.wait();
    }
    let file = step.file.as_ref().map(display);
    let (reports, reported) = unbounded();
    thread::scope(|scope| {
        for (index, stage) in step.stages.iter().enumerate() {
            let report = reports.clone();
            let started = thread::Builder::new().name(format!("act-pipe-{index}")).spawn_scoped(
                scope,
                move || {
                    // The receiver outlives the scope, so the send never fails.
                    let _ = report.send((index, stage.wait()));
                },
            );
            if let Err(error) = started {
                return fail_unwaited(step, index, &error);
            }
        }
        // The stage threads hold the only senders left, so the loop ends with the last report.
        drop(reports);
        let mut pipefail = Pipefail::default();
        for (index, outcome) in &reported {
            for upstream in &step.stages[pipefail.record(index, outcome)] {
                if let Err(error) = upstream.stop() {
                    tracing::debug!(
                        watch = %step.watch,
                        file,
                        exec = %upstream.exec.program(),
                        pid = upstream.pid(),
                        ?error,
                        "upstream SIGTERM failed"
                    );
                }
            }
        }
        pipefail.outcome()
    })
}

/// A pipe's stage reports, folded as `set -o pipefail` folds them: the pipe fails when any stage
/// fails, and ends as its rightmost failed stage ended.
///
/// That stage is also the edge of what the failures stop. A stage upstream of it can change neither
/// how the pipe ends nor what reaches the pipe's end, since all it writes flows into the failure; a
/// stage downstream of it can change both, so it is left to read what the failure wrote and to finish
/// on its own. [`wait`] tells each stage upstream of a failure to stop: a stage it stops has a
/// failure downstream of it, so the rightmost failure is never one it caused.
#[derive(Default)]
struct Pipefail {
    /// The rightmost failed stage reported so far, and how it ended.
    rightmost: Option<(usize, Termination)>,
}

impl Pipefail {
    /// Folds in `stage`'s report and returns the stages it newly stops: those upstream of `stage`
    /// that no earlier failure stopped. A success stops none, nor does a failure upstream of one
    /// already folded in.
    #[must_use = "the stages it returns are the caller's to stop"]
    fn record(&mut self, stage: usize, outcome: EffectOutcome) -> Range<usize> {
        let stopped = self.rightmost.map_or(0, |(failed, _)| failed + 1);
        match outcome {
            EffectOutcome::Failed(ended) if stage >= stopped => {
                self.rightmost = Some((stage, ended));
                stopped..stage
            }
            EffectOutcome::Failed(_) | EffectOutcome::Ok => 0..0,
        }
    }

    fn outcome(self) -> EffectOutcome {
        self.rightmost.map_or(EffectOutcome::Ok, |(_, ended)| EffectOutcome::Failed(ended))
    }
}

/// Ends a pipe whose stage `unwaited` got no thread to wait on it, nor did the stages after it. Every
/// stage is killed, so each stage thread already started returns, and the stages no thread waits on
/// are waited on here. The pipe ends `Internal`, as a step does whose own wait thread failed to
/// start.
fn fail_unwaited(step: &Step, unwaited: usize, error: &io::Error) -> EffectOutcome {
    let file = step.file.as_ref().map(display);
    let stage = &step.stages[unwaited];
    tracing::error!(
        watch = %step.watch,
        file,
        exec = %stage.exec.program(),
        pid = stage.pid(),
        ?error,
        "pipe stage thread spawn failed; killing the pipe"
    );
    for stage in &step.stages {
        if let Err(error) = stage.kill() {
            tracing::debug!(
                watch = %step.watch,
                file,
                exec = %stage.exec.program(),
                pid = stage.pid(),
                ?error,
                "SIGKILL of an unwaited pipe failed"
            );
        }
    }
    for stage in &step.stages[unwaited..] {
        stage.wait();
    }
    EffectOutcome::Failed(Termination::Internal)
}

#[cfg(test)]
mod tests {
    //! A pipe's wait over the testkit's mock, which records every signal a stage is sent;
    //! [`super::Pipefail`] on its own, as a value. `os.rs`'s tests drive real children.

    use super::Pipefail;
    use crate::testkit::{MockSpawner, SignalRecord, in_time};
    use specter_core::{EffectOutcome, Termination};

    fn failed(ended: Termination) -> EffectOutcome {
        EffectOutcome::Failed(ended)
    }

    /// The outcome [`Pipefail`] folds `reports` into, in the order they arrive.
    fn fold(reports: impl IntoIterator<Item = (usize, EffectOutcome)>) -> EffectOutcome {
        let mut pipefail = Pipefail::default();
        for (stage, outcome) in reports {
            let _ = pipefail.record(stage, outcome);
        }
        pipefail.outcome()
    }

    /// A failure stops the stages between it and the rightmost failure before it: no stage twice,
    /// none downstream of a failure.
    #[test]
    fn pipefail_stops_each_stage_upstream_of_a_failure_once() {
        assert_eq!(
            Pipefail::default().record(0, failed(Termination::Exit { code: 1 })),
            0..0,
            "a first stage's failure stops nothing"
        );
        let mut pipefail = Pipefail::default();
        assert_eq!(pipefail.record(2, EffectOutcome::Ok), 0..0, "a success stops nothing");
        assert_eq!(pipefail.record(1, failed(Termination::Exit { code: 1 })), 0..1);
        assert_eq!(
            pipefail.record(0, failed(Termination::Signal { signal: 15 })),
            0..0,
            "a failure upstream of one folded in stops nothing"
        );
        assert_eq!(pipefail.record(3, failed(Termination::Exit { code: 3 })), 2..3);
    }

    /// The pipe ends as its rightmost failed stage ended, whichever order the reports arrive in.
    #[test]
    fn pipefail_ends_as_the_rightmost_failure() {
        let upstream = failed(Termination::Signal { signal: 13 });
        let rightmost = failed(Termination::Exit { code: 4 });
        assert_eq!(fold([(0, upstream), (1, rightmost), (2, EffectOutcome::Ok)]), rightmost);
        assert_eq!(fold([(1, rightmost), (2, EffectOutcome::Ok), (0, upstream)]), rightmost);
        assert_eq!(
            fold([(0, EffectOutcome::Ok), (1, EffectOutcome::Ok), (2, EffectOutcome::Ok)]),
            EffectOutcome::Ok
        );
    }

    /// Every stage succeeds: the pipe is `Ok`, and nothing is stopped.
    #[test]
    fn all_ok_outcome_is_ok_and_stops_nothing() {
        let spawner = MockSpawner::new();
        let step = spawner.step(3);
        for stage in &step.stages {
            spawner.complete(stage.pid(), EffectOutcome::Ok).unwrap();
        }
        let outcome = in_time(move || super::wait(&step));
        assert_eq!(outcome, EffectOutcome::Ok);
        assert!(spawner.signals().is_empty(), "nothing is stopped");
    }

    /// The last stage fails while the two before it run until they are signalled, as `sleep 60` does:
    /// its failure stops each once, and the pipe ends as the failure did, not as the stages it
    /// stopped. A wait that took the stages in turn would block on stage 0 and never see the failure.
    #[test]
    fn a_failure_stops_the_live_stages_upstream_of_it() {
        let spawner = MockSpawner::new();
        let step = spawner.step(3);
        let [pid0, pid1, pid2] = [0, 1, 2].map(|index| step.stages[index].pid());
        spawner.complete_on_signal(pid0, failed(Termination::Signal { signal: 15 }));
        spawner.complete_on_signal(pid1, failed(Termination::Signal { signal: 15 }));
        spawner.complete(pid2, failed(Termination::Exit { code: 9 })).unwrap();
        let outcome = in_time(move || super::wait(&step));
        assert_eq!(outcome, failed(Termination::Exit { code: 9 }));
        assert_eq!(
            spawner.signals(),
            [SignalRecord::Term(pid0), SignalRecord::Term(pid1)],
            "each live stage upstream is stopped once, the failed stage not at all"
        );
    }
}
