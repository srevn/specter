//! A spawned step as the pool holds it: what its lines name it by, and its stages, each process's
//! life kept once for all that stop, kill or wait on it.

use crate::spawner::Child;
use compact_str::CompactString;
use specter_core::{EffectOutcome, Termination};
use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How long a stage told to stop is given to end before it is killed, by its timer and by shutdown
/// alike.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(5);

/// A spawned step, shared by the pool, its wait and its timers: its stages, in the pipe's order,
/// and what each line about it names — its watch, a per-file Effect's file, and its op's place in
/// the program.
pub(crate) struct Step {
    pub(crate) watch: CompactString,
    pub(crate) file: Option<CompactString>,
    pub(crate) index: u32,
    pub(crate) stages: Box<[Stage]>,
}

/// One process of a step, shared by all that stop, kill or wait on it.
///
/// Its life is kept here, once: nothing is sent to a stage that has ended, a stage is told to stop
/// once however many ask, and its end wakes whoever waits for it. The kernel reaps the process inside
/// the child's wait, before the life says it has ended: a signal sent in that window reaches what
/// is left of the group the process led, whose number no process takes while it lasts, or once that
/// is gone a group formed under the number since; nothing short of a process descriptor closes it.
///
/// The lock guards the life and no call: every signal is decided under it and sent outside, so
/// nothing panics while it is held, and a poisoned lock still holds a valid life, read through.
pub(crate) struct Stage {
    /// Read once from the child, so no line the stage writes calls into the child outside its wait's
    /// catch.
    pid: u32,
    child: Box<dyn Child>,
    life: Mutex<Life>,
    ended: Condvar,
}

/// Where a stage's life stands. It moves forward only: from `Running` to `Ended`, or through
/// `Stopping`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Life {
    Running,
    /// Told to stop, and sent its one SIGTERM.
    Stopping,
    /// Its process was reaped, or its wait failed: nothing is sent to its number again.
    Ended,
}

impl Stage {
    pub(crate) fn new(child: Box<dyn Child>) -> Self {
        Self { pid: child.pid(), child, life: Mutex::new(Life::Running), ended: Condvar::new() }
    }

    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    /// Tells the stage to stop: SIGTERM, once, and never once it has ended.
    pub(crate) fn stop(&self) -> io::Result<()> {
        let mut life = self.life();
        if *life != Life::Running {
            return Ok(());
        }
        *life = Life::Stopping;
        drop(life);
        self.child.signal_term()
    }

    /// SIGKILL, unless the stage has ended.
    pub(crate) fn kill(&self) -> io::Result<()> {
        if *self.life() == Life::Ended {
            return Ok(());
        }
        self.child.signal_kill()
    }

    /// Waits for the stage's process and reaps it — the one reap a stage gets — then ends its life,
    /// waking whoever waits for the end. A wait that fails or panics ends the stage `Internal`: its
    /// process may be gone, so nothing is sent to its number after. A stage told to stop has failed
    /// whatever its process exits with, and one that exits 0 ends `Stopped`.
    ///
    /// One caller a stage: its step's wait thread, or whoever could not start the thread that would
    /// have waited on it. A second call breaches that: it asserts in a debug build, and answers
    /// `Internal` without waiting on the number again.
    pub(crate) fn wait(&self) -> EffectOutcome {
        if *self.life() == Life::Ended {
            tracing::error!(pid = self.pid, "a stage was waited on after its end");
            debug_assert!(false, "stage {} was waited on after its end", self.pid);
            return EffectOutcome::Failed(Termination::Internal);
        }
        let outcome = match std::panic::catch_unwind(AssertUnwindSafe(|| self.child.wait())) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => {
                tracing::warn!(pid = self.pid, ?e, "a stage's wait failed; it ends Internal");
                EffectOutcome::Failed(Termination::Internal)
            }
            Err(_) => {
                tracing::error!(pid = self.pid, "a stage's wait panicked; it ends Internal");
                EffectOutcome::Failed(Termination::Internal)
            }
        };
        let life = std::mem::replace(&mut *self.life(), Life::Ended);
        self.ended.notify_all();
        match (life, outcome) {
            (Life::Stopping, EffectOutcome::Ok) => EffectOutcome::Failed(Termination::Stopped),
            (_, outcome) => outcome,
        }
    }

    /// Waits for the stage's end, at most `timeout`: whether it came. A `timeout` too far for an
    /// instant to hold waits for the end alone.
    pub(crate) fn ends_within(&self, timeout: Duration) -> bool {
        let (life, _) = self
            .ended
            .wait_timeout_while(self.life(), timeout, |life| *life != Life::Ended)
            .unwrap_or_else(PoisonError::into_inner);
        *life == Life::Ended
    }

    fn life(&self) -> MutexGuard<'_, Life> {
        self.life.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    //! A stage's life over the testkit's mock, which records every signal a process is sent, so a
    //! test pins the stage's rule and not a copy of it in the child; and over a stub child where a
    //! wait must answer at once.

    use super::Stage;
    use crate::spawner::Child;
    use crate::testkit::{MockSpawner, SignalRecord};
    use specter_core::{EffectOutcome, Termination};
    use std::io;
    use std::panic::AssertUnwindSafe;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A child whose every wait answers at once with what `answer` makes, counting the waits, and
    /// that nothing may signal.
    struct Stub {
        waits: Arc<AtomicU32>,
        answer: fn() -> io::Result<EffectOutcome>,
    }

    impl Child for Stub {
        fn pid(&self) -> u32 {
            1
        }
        fn wait(&self) -> io::Result<EffectOutcome> {
            self.waits.fetch_add(1, Ordering::SeqCst);
            (self.answer)()
        }
        fn signal_term(&self) -> io::Result<()> {
            unreachable!("a stage that ended is sent nothing")
        }
        fn signal_kill(&self) -> io::Result<()> {
            unreachable!("a stage that ended is sent nothing")
        }
    }

    /// A stage over a stub whose waits answer `answer`, and the count of its waits.
    fn stub(answer: fn() -> io::Result<EffectOutcome>) -> (Stage, Arc<AtomicU32>) {
        let waits = Arc::new(AtomicU32::new(0));
        (Stage::new(Box::new(Stub { waits: Arc::clone(&waits), answer })), waits)
    }

    /// Two asks to stop send one SIGTERM, a kill is sent while the stage lives, and nothing is sent
    /// once it has ended.
    #[test]
    fn a_stage_is_told_to_stop_once_and_sent_nothing_once_it_has_ended() {
        let spawner = MockSpawner::new();
        let stages = spawner.stages(1);
        let (stage, pid) = (&stages[0], stages[0].pid());
        stage.stop().unwrap();
        stage.stop().unwrap();
        stage.kill().unwrap();
        let sent = [SignalRecord::Term(pid), SignalRecord::Kill(pid)];
        assert_eq!(spawner.signals(), sent);

        spawner.complete(pid, EffectOutcome::Failed(Termination::Signal(9))).unwrap();
        stage.wait();
        stage.stop().unwrap();
        stage.kill().unwrap();
        assert_eq!(spawner.signals(), sent, "nothing is sent once it has ended");
    }

    /// A stage told to stop that exits 0 has failed, as one that traps the signal and finishes does;
    /// one never told to stop that exits 0 has not.
    #[test]
    fn a_stage_told_to_stop_that_exits_0_has_failed() {
        let spawner = MockSpawner::new();
        let stages = spawner.stages(2);
        let (stopped, untold) = (&stages[0], &stages[1]);
        stopped.stop().unwrap();
        for stage in [stopped, untold] {
            spawner.complete(stage.pid(), EffectOutcome::Ok).unwrap();
        }
        assert_eq!(stopped.wait(), EffectOutcome::Failed(Termination::Stopped));
        assert_eq!(untold.wait(), EffectOutcome::Ok);
    }

    /// A stage waited on twice waits on its number once.
    #[test]
    fn a_second_wait_waits_on_nothing() {
        let (stage, waits) = stub(|| Ok(EffectOutcome::Ok));
        assert_eq!(stage.wait(), EffectOutcome::Ok);
        let second = std::panic::catch_unwind(AssertUnwindSafe(|| stage.wait()));
        assert_eq!(waits.load(Ordering::SeqCst), 1, "the second wait waits on nothing");
        // A debug build asserts the breach; a release one answers it `Internal`.
        assert!(
            matches!(second, Err(_) | Ok(EffectOutcome::Failed(Termination::Internal))),
            "{second:?}"
        );
    }

    /// A stage whose wait fails, as an `ECHILD` would, or panics ends `Internal` all the same, and
    /// its life with it: nothing is sent to its number after.
    #[test]
    fn a_stage_whose_wait_fails_or_panics_ends_internal() {
        let (failing, _) = stub(|| Err(io::Error::from(io::ErrorKind::Other)));
        let (panicking, _) = stub(|| panic!("a child whose wait panics"));
        for stage in [failing, panicking] {
            assert_eq!(stage.wait(), EffectOutcome::Failed(Termination::Internal));
            stage.stop().unwrap();
            stage.kill().unwrap();
        }
    }
}
