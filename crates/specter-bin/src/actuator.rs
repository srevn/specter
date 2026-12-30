//! The actuator's thread, and the driver's hold on it ([`ActuatorThread`]).

use crossbeam::channel::{Sender, bounded, unbounded};
use specter_actuator::{EffectCompletionSender, RunWiring, SubprocessActuator};
use specter_core::Effect;
use std::io;
use std::num::NonZeroUsize;
use std::thread::{self, JoinHandle};

/// What the driver tells the actuator: what to run, to stop, and to kill what still runs.
#[derive(Debug)]
#[must_use]
pub(crate) struct ActuatorIO {
    /// It has no bound: the step that hands its Effects on holds them all already, so one would spare
    /// no memory, and only drop an Effect.
    effects: Sender<Effect>,
    stop: Sender<()>,
    kill: Sender<()>,
}

impl ActuatorIO {
    /// Both ends of each channel.
    pub(crate) fn pair() -> (Self, RunWiring) {
        let (effects, effects_rx) = unbounded();
        // Room for one: told again while it waits to be read, an order is the same one.
        let (stop, stop_rx) = bounded(1);
        let (kill, kill_rx) = bounded(1);
        (Self { effects, stop, kill }, RunWiring { effects_rx, stop_rx, kill_rx })
    }
}

/// The driver's hold on the actuator, which it tells by a call. One that has ended takes nothing,
/// and says that it has by the drop of its sink ([`Self::start`]).
///
/// Let go of, as where the driver's loop fails or panics, it is a stop as any: what runs has its
/// grace, and the thread is waited for, with no termination heard meanwhile; for good behind a start
/// that hangs.
#[derive(Debug)]
#[must_use = "the actuator stops when this drops: hold it for as long as the daemon runs"]
pub(crate) struct ActuatorThread {
    actuator: ActuatorIO,
    /// `None` once it was joined, or left.
    thread: Option<JoinHandle<()>>,
}

impl ActuatorThread {
    /// Start the actuator on a thread of its own, which sends each completion on `sink`, and drops
    /// that as it ends, by a panic's unwind too.
    pub(crate) fn start(
        concurrency: NonZeroUsize, open_file_limit: Option<usize>,
        sink: impl EffectCompletionSender + Send + 'static,
    ) -> io::Result<Self> {
        let (actuator, wiring) = ActuatorIO::pair();
        let thread = thread::Builder::new().name("act-pool".into()).spawn(move || {
            SubprocessActuator::new(concurrency, open_file_limit).run(wiring, &sink);
        })?;
        Ok(Self::new(actuator, thread))
    }

    /// The hold on `thread`, which `actuator` reaches.
    pub(crate) const fn new(actuator: ActuatorIO, thread: JoinHandle<()>) -> Self {
        Self { actuator, thread: Some(thread) }
    }

    /// Have it run `effect`, once its turn comes.
    pub(crate) fn submit(&self, effect: Effect) {
        let _ = self.actuator.effects.send(effect);
    }

    /// Have it start nothing more, and stop what runs.
    pub(crate) fn stop(&self) {
        let _ = self.actuator.stop.try_send(());
    }

    /// Have it kill what still runs.
    pub(crate) fn kill(&self) {
        let _ = self.actuator.kill.try_send(());
    }

    /// Let the thread run on, and a command with it: nobody waits for it any more.
    pub(crate) fn leave(&mut self) {
        self.thread = None;
    }

    /// Wait for the thread's end, but for one that was left.
    ///
    /// # Errors
    ///
    /// That it panicked, with the panic's text.
    pub(crate) fn join(&mut self) -> io::Result<()> {
        self.thread.take().map_or(Ok(()), JoinHandle::join).map_err(|payload| {
            // Its text, where it is a string: the `Box<dyn Any>` it comes in prints as `Any { .. }`.
            let message = payload
                .downcast_ref::<&'static str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("(non-string panic payload)");
            io::Error::other(format!("the actuator's thread panicked: {message}"))
        })
    }
}

impl Drop for ActuatorThread {
    fn drop(&mut self) {
        self.stop();
        if let Err(error) = self.join() {
            tracing::error!("{error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ActuatorIO, ActuatorThread};
    use crate::testkit::MockLog;
    use crossbeam::channel::{TryRecvError, unbounded};
    use specter_actuator::testkit::EngineIn;
    use specter_core::testkit::{effect, exec_actions, key, non_zero};
    use specter_core::{Effect, EffectOutcome, Termination};
    use std::fs;
    use std::panic::panic_any;
    use std::thread;
    use std::time::{Duration, Instant};
    use tracing::Level;

    /// Let go of, as where the driver's loop fails or panics, the hold is a stop, and waits: each
    /// of two commands that take a while over their SIGTERM has cleaned up, how it ended is told,
    /// and behind the last of them that the thread has.
    #[test]
    fn a_hold_let_go_of_gives_each_command_its_grace_and_waits() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let (sink, told) = unbounded();
        let actuator =
            ActuatorThread::start(non_zero(2), None, EngineIn(sink)).expect("the thread starts");
        // Said to run once the trap is set: a SIGTERM ahead of it would end the shell at once.
        let slow = "trap 'sleep 0.3; : > cleaned; exit' TERM; : > running; \
                    while :; do sleep 0.05; done";
        let anchors = [1, 2].map(|watch| {
            let anchor = scratch.path().join(watch.to_string());
            fs::create_dir(&anchor).expect("an anchor");
            actuator.submit(Effect {
                watch: key(watch),
                actions: exec_actions([["/bin/sh", "-c", slow]]),
                anchor_path: anchor.as_path().into(),
                ..effect()
            });
            anchor
        });
        let patience = Instant::now() + Duration::from_secs(10);
        while !anchors.iter().all(|anchor| anchor.join("running").exists()) {
            assert!(Instant::now() < patience, "both run");
            thread::sleep(Duration::from_millis(5));
        }

        drop(actuator);

        assert!(
            anchors.iter().all(|anchor| anchor.join("cleaned").exists()),
            "each has cleaned up"
        );
        let ends: Vec<_> = told.try_iter().map(|end| end.outcome).collect();
        assert_eq!(ends, [EffectOutcome::Failed(Termination::Stopped); 2]);
        assert_eq!(told.try_recv().err(), Some(TryRecvError::Disconnected), "the thread has ended");
    }

    /// Let go of over a thread that panicked, the hold says the panic's text, which a loop that
    /// failed of something else has not. It is a `String`, as a formatted panic's is; a literal's
    /// is told by `the_loop_ends_with_its_actuator_or_at_a_third_termination`.
    #[test]
    fn a_hold_let_go_of_says_what_its_thread_panicked_with() {
        let log = MockLog::default();
        let panicked = thread::spawn(|| panic_any(String::from("boom")));
        tracing::subscriber::with_default(log.clone(), || {
            drop(ActuatorThread::new(ActuatorIO::pair().0, panicked));
        });
        let said = "the actuator's thread panicked: boom".to_owned();
        assert_eq!(log.take_lines(), [(Level::ERROR, said)]);
    }
}
