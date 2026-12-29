//! A spawned step as the pool holds it: what its lines name it by, and its stages, each process's
//! life kept once for all that stop, kill or wait on it.

use crate::spawner::Child;
use specter_core::{EffectOutcome, EntryPath, ExecAction, Termination, WatchName};
use std::fmt::{self, Display};
use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How long a stage told to stop is given to end before it is killed, by its timer and by shutdown
/// alike.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(5);

/// A spawned step, shared by the pool, its wait and its timers: its stages, in the pipe's order,
/// and what each line about it names beside them, its watch and a per-file Effect's file.
pub(crate) struct Step {
    pub(crate) watch: WatchName,
    pub(crate) file: Option<EntryPath>,
    pub(crate) stages: Box<[Stage]>,
}

impl Step {
    /// Its stages' programs, as a shell writes a pipe (`tar | ssh`): what a line about the whole
    /// step names it by.
    pub(crate) fn programs(&self) -> impl Display + '_ {
        fmt::from_fn(|f| {
            let mut joiner = "";
            for stage in &self.stages {
                write!(f, "{joiner}{}", stage.exec.program())?;
                joiner = " | ";
            }
            Ok(())
        })
    }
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
    /// What it runs: the program a line names it by, and the deadline its timer stops it at.
    pub(crate) exec: ExecAction,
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
    pub(crate) fn new(exec: ExecAction, child: Box<dyn Child>) -> Self {
        let pid = child.pid();
        Self { exec, pid, child, life: Mutex::new(Life::Running), ended: Condvar::new() }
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
    /// waking whoever waits for the end. A stage told to stop ends `Stopped`, however its process
    /// then ended: of the SIGTERM, trapping it, or killed after its grace. A wait that fails or
    /// panics ends the stage `Internal`, told to stop or not: its process may be gone, so nothing
    /// is sent to its number after.
    ///
    /// One caller a stage: the thread that waits on it, or whoever killed it for want of one. A
    /// second call breaches that: it asserts in a debug build, and answers `Internal` without waiting
    /// on the number again.
    pub(crate) fn wait(&self) -> EffectOutcome {
        let (exec, pid) = (self.exec.program(), self.pid);
        if *self.life() == Life::Ended {
            tracing::error!(%exec, pid, "a stage was waited on after its end");
            debug_assert!(false, "stage {pid} was waited on after its end");
            return EffectOutcome::Failed(Termination::Internal);
        }
        let reaped = std::panic::catch_unwind(AssertUnwindSafe(|| self.child.wait()));
        let life = std::mem::replace(&mut *self.life(), Life::Ended);
        self.ended.notify_all();
        match (reaped, life) {
            (Ok(Ok(_)), Life::Stopping) => EffectOutcome::Failed(Termination::Stopped),
            (Ok(Ok(outcome)), _) => outcome,
            (Ok(Err(error)), _) => {
                tracing::warn!(%exec, pid, %error, "a stage's wait failed; it ends Internal");
                EffectOutcome::Failed(Termination::Internal)
            }
            (Err(_), _) => {
                tracing::error!(%exec, pid, "a stage's wait panicked; it ends Internal");
                EffectOutcome::Failed(Termination::Internal)
            }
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

/// Kills each of `stages`, which no thread waits on, and reaps it.
pub(crate) fn kill_unwaited(stages: &[Stage]) {
    for stage in stages {
        if let Err(error) = stage.kill() {
            tracing::warn!(
                exec = %stage.exec.program(),
                pid = stage.pid(),
                %error,
                "SIGKILL of an unwaited stage failed"
            );
        }
    }
    for stage in stages {
        stage.wait();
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
    use specter_core::testkit::exec;
    use specter_core::{EffectOutcome, Termination};
    use std::io;
    use std::panic::AssertUnwindSafe;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A child whose every wait answers at once with what `answer` makes, counting its waits and
    /// the signals it is sent.
    #[derive(Debug)]
    struct Stub {
        waits: Arc<AtomicU32>,
        signals: Arc<AtomicU32>,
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
            self.signals.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn signal_kill(&self) -> io::Result<()> {
            self.signals.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A stage over a stub whose waits answer `answer`, and the counts of its waits and its signals.
    fn stub(answer: fn() -> io::Result<EffectOutcome>) -> (Stage, Arc<AtomicU32>, Arc<AtomicU32>) {
        let (waits, signals) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let child = Stub { waits: Arc::clone(&waits), signals: Arc::clone(&signals), answer };
        (Stage::new(exec(["/bin/true"]), Box::new(child)), waits, signals)
    }

    #[test]
    fn a_step_is_named_by_its_programs_as_a_shell_writes_a_pipe() {
        let spawner = MockSpawner::new();
        assert_eq!(spawner.step(1).programs().to_string(), "/bin/true");
        assert_eq!(spawner.step(2).programs().to_string(), "/bin/true | /bin/true");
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

        spawner.complete(pid, EffectOutcome::Failed(Termination::Signal { signal: 9 })).unwrap();
        stage.wait();
        stage.stop().unwrap();
        stage.kill().unwrap();
        assert_eq!(spawner.signals(), sent, "nothing is sent once it has ended");
    }

    /// A stage told to stop ends `Stopped`, however its process then ended: trapping the signal and
    /// exiting 0 or 3, dying of it, or killed after its grace. One never told to stop ends as its
    /// process did, an outside SIGTERM's death among them.
    #[test]
    fn a_stage_told_to_stop_ends_stopped_however_its_process_ended() {
        let endings = [
            EffectOutcome::Ok,
            EffectOutcome::Failed(Termination::Exit { code: 3 }),
            EffectOutcome::Failed(Termination::Signal { signal: 15 }),
            EffectOutcome::Failed(Termination::Signal { signal: 9 }),
        ];
        let spawner = MockSpawner::new();
        let stages = spawner.stages(endings.len() + 1);
        let (untold, told) = stages.split_last().expect("stages");
        for (stage, ending) in told.iter().zip(endings) {
            stage.stop().unwrap();
            spawner.complete(stage.pid(), ending).unwrap();
            assert_eq!(stage.wait(), EffectOutcome::Failed(Termination::Stopped), "{ending:?}");
        }
        let outside = EffectOutcome::Failed(Termination::Signal { signal: 15 });
        spawner.complete(untold.pid(), outside).unwrap();
        assert_eq!(untold.wait(), outside);
    }

    /// A stage waited on twice waits on its number once.
    #[test]
    fn a_second_wait_waits_on_nothing() {
        let (stage, waits, _) = stub(|| Ok(EffectOutcome::Ok));
        assert_eq!(stage.wait(), EffectOutcome::Ok);
        let second = std::panic::catch_unwind(AssertUnwindSafe(|| stage.wait()));
        assert_eq!(waits.load(Ordering::SeqCst), 1, "the second wait waits on nothing");
        // A debug build asserts the breach; a release one answers it `Internal`.
        assert!(
            matches!(second, Err(_) | Ok(EffectOutcome::Failed(Termination::Internal))),
            "{second:?}"
        );
    }

    /// A stage whose wait fails, as an `ECHILD` would, or panics ends `Internal` all the same, told
    /// to stop or not, and its life with it: nothing is sent to its number after.
    #[test]
    fn a_stage_whose_wait_fails_or_panics_ends_internal() {
        let failing: fn() -> io::Result<EffectOutcome> =
            || Err(io::Error::from(io::ErrorKind::Other));
        let panicking: fn() -> io::Result<EffectOutcome> = || panic!("a child whose wait panics");
        for (answer, told) in
            [(failing, false), (panicking, false), (failing, true), (panicking, true)]
        {
            let (stage, _, signals) = stub(answer);
            if told {
                stage.stop().unwrap();
            }
            assert_eq!(stage.wait(), EffectOutcome::Failed(Termination::Internal), "told: {told}");
            let sent = signals.load(Ordering::SeqCst);
            stage.stop().unwrap();
            stage.kill().unwrap();
            assert_eq!(signals.load(Ordering::SeqCst), sent, "nothing is sent once it has ended");
        }
    }
}
