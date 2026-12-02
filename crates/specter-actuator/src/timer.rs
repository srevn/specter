//! A stage's `timeout`: a thread of its own waits for the stage's end, and where the deadline comes
//! first sends its process SIGTERM, then SIGKILL a grace later, and logs each.
//!
//! The thread shares its step's stages and nothing else — no join handle, no cancellation channel —
//! and ends with its stage: it waits on the stage's end ([`Stage::ends_within`]), and a stage that
//! has ended is sent nothing ([`Stage::stop`], [`Stage::kill`]).
//!
//! # Why one thread per timed stage
//!
//! It mirrors the wait thread: the same lifetime, the same stages shared. A consolidated timer heap
//! would amortise OS thread cost at high pid volumes but adds a coordination point nothing else
//! needs.
//!
//! # Spawn-failure policy
//!
//! `thread::Builder::spawn` can fail (OOM, EAGAIN, ulimit) — extremely rare. [`arm_timer`] treats
//! this as **best-effort**: logs at `tracing::error!` and proceeds without timer enforcement for
//! that single stage. The alternative (kill the child to fail the plan) would race the step's wait
//! thread, risking a double-`EffectComplete` for the same Effect. The user-visible regression is
//! "this one stage ran without its deadline"; the plan otherwise completes normally. The policy lives
//! at one site (this module) — callers don't choose it per call.
//!
//! # Thread name
//!
//! `act-tmr-{pid}`, named for the stage it times: Linux keeps 15 bytes of a thread's name, and the
//! 8-byte prefix leaves a 7-digit pid whole. The key, cursor and stage are in its lines.

use crate::lifecycle::Stage;
use specter_core::DedupKey;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// The stage a timer times — stage `stage` of its step — as its lines say it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TimerContext {
    pub key: DedupKey,
    pub cursor: u32,
    pub stage: usize,
}

/// Arms the timer of stage `ctx.stage` of `stages`: SIGTERM at `deadline`, SIGKILL `grace` later,
/// unless the stage ends first.
///
/// `deadline > Duration::ZERO` is config validation's to uphold (`IssueKind::TimeoutZero`); the
/// `debug_assert!` catches a regression there.
pub(crate) fn arm_timer(
    deadline: Duration, grace: Duration, stages: Arc<[Stage]>, ctx: TimerContext,
) {
    debug_assert!(
        deadline > Duration::ZERO,
        "arm_timer requires deadline > 0; config validation must reject zero",
    );
    let pid = stages[ctx.stage].pid();
    if let Err(e) = thread::Builder::new()
        .name(format!("act-tmr-{pid}"))
        .spawn(move || run_timer(deadline, grace, &stages[ctx.stage], ctx))
    {
        let TimerContext { key, cursor, stage } = ctx;
        tracing::error!(
            ?key,
            cursor,
            stage,
            pid,
            ?deadline,
            ?e,
            "step timer thread spawn failed; deadline not enforced",
        );
    }
}

/// The timer thread's body, apart from its spawn so the tests run it on their own thread.
///
/// Every line is a `warn`: the deadline and the grace are bounds the operator set, and a signal that
/// fails is a kernel error past the child's own collapse of a vanished process (an `EPERM` on a
/// recycled pid), which an operator triaging a stage that outlived its SIGKILL needs.
fn run_timer(deadline: Duration, grace: Duration, stage: &Stage, ctx: TimerContext) {
    let TimerContext { key, cursor, stage: index } = ctx;
    let pid = stage.pid();
    if stage.ends_within(deadline) {
        return;
    }
    tracing::warn!(?key, cursor, stage = index, pid, ?deadline, "timeout elapsed; SIGTERM");
    if let Err(e) = stage.stop() {
        tracing::warn!(?key, cursor, stage = index, pid, ?e, "timeout's SIGTERM failed");
    }
    if stage.ends_within(grace) {
        return;
    }
    tracing::warn!(?key, cursor, stage = index, pid, ?grace, "grace elapsed; SIGKILL");
    if let Err(e) = stage.kill() {
        tracing::warn!(?key, cursor, stage = index, pid, ?e, "timeout's SIGKILL failed");
    }
}

#[cfg(test)]
mod tests {
    //! The timer over a stage of the testkit's mock, which records every signal a process is sent.
    //! Each timer runs on a thread of its own and fails its test where it does not return in time.

    use super::{TimerContext, run_timer};
    use crate::testkit::{MockSpawner, SignalRecord, in_time};
    use specter_core::{DedupKey, EffectOutcome, Termination};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn ctx() -> TimerContext {
        TimerContext { key: DedupKey::default(), cursor: 0, stage: 0 }
    }

    /// A timer returns as its stage ends, its deadline and its grace as far as a `Duration` reaches:
    /// no thread outlives its stage asleep, and no deadline is added to an instant.
    #[test]
    fn a_timer_returns_as_its_stage_ends_however_far_its_deadline() {
        let spawner = MockSpawner::new();
        let stages: Arc<[_]> = spawner.stages(1).into();
        let timed = Arc::clone(&stages);
        let returned = thread::spawn(move || {
            in_time(move || run_timer(Duration::MAX, Duration::MAX, &timed[0], ctx()));
        });
        // The stage ends once its timer waits on it, as one that ends long before its deadline does.
        thread::sleep(Duration::from_millis(20));
        spawner.complete(stages[0].pid(), EffectOutcome::Ok).unwrap();
        stages[0].wait();
        returned.join().expect("the timer returns as its stage ends");
        assert!(spawner.signals().is_empty(), "a stage that ended in time is sent nothing");
    }

    /// A stage still running at its deadline is sent SIGTERM, and SIGKILL once its grace has passed.
    #[test]
    fn a_stage_past_its_deadline_is_sent_sigterm_then_sigkill_a_grace_later() {
        let spawner = MockSpawner::new();
        let stages: Arc<[_]> = spawner.stages(1).into();
        let pid = stages[0].pid();
        let timed = Arc::clone(&stages);
        in_time(move || {
            run_timer(Duration::from_millis(1), Duration::from_millis(1), &timed[0], ctx());
        });
        assert_eq!(spawner.signals(), [SignalRecord::Term(pid), SignalRecord::Kill(pid)]);
    }

    /// A stage that ends of its SIGTERM is not killed, however long its grace.
    #[test]
    fn a_stage_that_ends_in_its_grace_is_not_killed() {
        let spawner = MockSpawner::new();
        let stages: Arc<[_]> = spawner.stages(1).into();
        let pid = stages[0].pid();
        spawner.complete_on_signal(pid, EffectOutcome::Failed(Termination::Signal(15)));
        let waited = Arc::clone(&stages);
        let wait = thread::spawn(move || waited[0].wait());
        let timed = Arc::clone(&stages);
        in_time(move || run_timer(Duration::from_millis(1), Duration::MAX, &timed[0], ctx()));
        assert_eq!(wait.join().unwrap(), EffectOutcome::Failed(Termination::Signal(15)));
        assert_eq!(spawner.signals(), [SignalRecord::Term(pid)]);
    }
}
