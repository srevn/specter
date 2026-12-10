//! A stage's deadline, its exec's `timeout`: a thread of its own waits for the stage's end, and where
//! the deadline comes first sends its process SIGTERM, then SIGKILL a grace later, and logs each.
//!
//! The thread shares its step and nothing else — no join handle, no cancellation channel — and ends
//! with its stage: it waits on the stage's end
//! ([`Stage::ends_within`](crate::lifecycle::Stage::ends_within)), and a stage that has ended is
//! sent nothing ([`Stage::stop`](crate::lifecycle::Stage::stop),
//! [`Stage::kill`](crate::lifecycle::Stage::kill)).
//!
//! # Why one thread per stage
//!
//! It mirrors the wait thread: the same lifetime, the same stages shared. A consolidated timer heap
//! would amortise OS thread cost at high pid volumes but adds a coordination point nothing else
//! needs.
//!
//! # A timer that cannot be armed
//!
//! `thread::Builder::spawn` can fail (OOM, EAGAIN, a thread limit) — extremely rare. [`arm_timer`]
//! says so, and its step is killed (`ActuatorState::spawn_step`).
//!
//! # Thread name
//!
//! `act-tmr-{pid}`, named for the stage it times: Linux keeps 15 bytes of a thread's name, and the
//! 8-byte prefix leaves a 7-digit pid whole. Its lines name the step and the stage.

use crate::lifecycle::Step;
use std::io;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tracing::field::display;

/// Arms the timer of stage `index` of `step`: SIGTERM at `deadline`, SIGKILL `grace` later, unless
/// the stage ends first. An error is the timer thread's, which could not start.
///
/// `deadline > Duration::ZERO` is config validation's to uphold (`IssueKind::TimeoutZero`); the
/// `debug_assert!` catches a regression there.
pub(crate) fn arm_timer(
    deadline: Duration, grace: Duration, step: Arc<Step>, index: usize,
) -> io::Result<()> {
    debug_assert!(
        deadline > Duration::ZERO,
        "arm_timer requires deadline > 0; config validation must reject zero",
    );
    let pid = step.stages[index].pid();
    thread::Builder::new()
        .name(format!("act-tmr-{pid}"))
        .spawn(move || run_timer(deadline, grace, &step, index))
        .map(drop)
}

/// The timer thread's body, apart from its spawn so the tests run it on their own thread.
///
/// Every line is a `warn`: the deadline and the grace are bounds the operator set, and a signal that
/// fails is a kernel error past the child's own collapse of a group already gone (an `EPERM` from a
/// group the daemon may not signal), which an operator triaging a stage that outlived its SIGKILL
/// needs.
fn run_timer(deadline: Duration, grace: Duration, step: &Step, index: usize) {
    let stage = &step.stages[index];
    let (watch, file, pid) = (&step.watch, step.file.as_ref().map(display), stage.pid());
    if stage.ends_within(deadline) {
        return;
    }
    tracing::warn!(
        %watch,
        file,
        step = step.index,
        stage = index,
        pid,
        ?deadline,
        "timeout elapsed; SIGTERM"
    );
    if let Err(error) = stage.stop() {
        tracing::warn!(
            %watch,
            file,
            step = step.index,
            stage = index,
            pid,
            ?error,
            "timeout's SIGTERM failed"
        );
    }
    if stage.ends_within(grace) {
        return;
    }
    tracing::warn!(
        %watch,
        file,
        step = step.index,
        stage = index,
        pid,
        ?grace,
        "grace elapsed; SIGKILL"
    );
    if let Err(error) = stage.kill() {
        tracing::warn!(
            %watch,
            file,
            step = step.index,
            stage = index,
            pid,
            ?error,
            "timeout's SIGKILL failed"
        );
    }
}

#[cfg(test)]
mod tests {
    //! The timer over a stage of the testkit's mock, which records every signal a process is sent.
    //! Each timer runs on a thread of its own and fails its test where it does not return in time.

    use super::run_timer;
    use crate::testkit::{MockSpawner, SignalRecord, in_time};
    use specter_core::{EffectOutcome, Termination};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    /// A timer returns as its stage ends, its deadline and its grace as far as a `Duration` reaches:
    /// no thread outlives its stage asleep, and no deadline is added to an instant.
    #[test]
    fn a_timer_returns_as_its_stage_ends_however_far_its_deadline() {
        let spawner = MockSpawner::new();
        let step = Arc::new(spawner.step(1));
        let timed = Arc::clone(&step);
        let returned = thread::spawn(move || {
            in_time(move || run_timer(Duration::MAX, Duration::MAX, &timed, 0));
        });
        // The stage ends once its timer waits on it, as one that ends long before its deadline does.
        thread::sleep(Duration::from_millis(20));
        spawner.complete(step.stages[0].pid(), EffectOutcome::Ok).unwrap();
        step.stages[0].wait();
        returned.join().expect("the timer returns as its stage ends");
        assert!(spawner.signals().is_empty(), "a stage that ended in time is sent nothing");
    }

    /// A stage still running at its deadline is sent SIGTERM, and SIGKILL once its grace has passed.
    #[test]
    fn a_stage_past_its_deadline_is_sent_sigterm_then_sigkill_a_grace_later() {
        let spawner = MockSpawner::new();
        let step = spawner.step(1);
        let pid = step.stages[0].pid();
        in_time(move || {
            run_timer(Duration::from_millis(1), Duration::from_millis(1), &step, 0);
        });
        assert_eq!(spawner.signals(), [SignalRecord::Term(pid), SignalRecord::Kill(pid)]);
    }

    /// A stage that ends of its SIGTERM is not killed, however long its grace, and ends stopped.
    #[test]
    fn a_stage_that_ends_in_its_grace_is_not_killed() {
        let spawner = MockSpawner::new();
        let step = Arc::new(spawner.step(1));
        let pid = step.stages[0].pid();
        spawner.complete_on_signal(pid, EffectOutcome::Failed(Termination::Signal { signal: 15 }));
        let waited = Arc::clone(&step);
        let wait = thread::spawn(move || waited.stages[0].wait());
        let timed = Arc::clone(&step);
        in_time(move || run_timer(Duration::from_millis(1), Duration::MAX, &timed, 0));
        assert_eq!(wait.join().unwrap(), EffectOutcome::Failed(Termination::Stopped));
        assert_eq!(spawner.signals(), [SignalRecord::Term(pid)]);
    }
}
