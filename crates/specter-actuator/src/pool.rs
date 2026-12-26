//! Subprocess pool controller — single thread, drains submits + reaps + shutdown, owns slot state.
//!
//! Channel topology (`N` = resolved concurrency, [`default_concurrency`]):
//!
//! ```text
//! bin --(effects, unbounded)--> Controller
//! Controller --(EffectCompleteSender)--> Engine
//! Controller <--(reap_rx, bounded(N))-- WaitThread × N
//! bin --(shutdown, bounded(1) broadcast)--> Controller
//! ```
//!
//! The engine-bound completion edge is a trait ([`crate::EffectCompleteSender`]), which the bin
//! implements, rather than a concrete channel; the pool builds each [`crate::EffectCompletion`] from
//! its Effect when the Effect's plan ends.
//!
//! Shutdown sequence: SIGTERM all running, drain reaps for 5s, SIGKILL stragglers, drain remaining
//! reaps.

mod state;
use crate::EffectCompleteSender;
use crate::env::EnvSnapshot;
use crate::lifecycle::STOP_GRACE;
use crate::os::OsSpawner;
use crate::spawner::Spawner;
use crossbeam::channel::{Receiver, Sender};
use nix::sys::resource::{RLIM_INFINITY, rlim_t};
use specter_core::Effect;
use state::{ActuatorState, ReapedStep};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Production default for [`SubprocessActuator::new`] when the bin's `--concurrency` flag is unset:
/// `2 × available_parallelism()`.
///
/// Falls back to `4` if either query fails. The bin calls this and passes the [`NonZeroUsize`] result
/// into [`SubprocessActuator::new`] directly — the `0`-as-sentinel pattern is typed away; everything
/// below the constructor receives a [`NonZeroUsize`] and trusts it.
#[must_use]
pub fn default_concurrency() -> NonZeroUsize {
    let fallback = NonZeroUsize::new(4).expect("4 is non-zero");
    std::thread::available_parallelism()
        .ok()
        .and_then(|n| NonZeroUsize::new(n.get().saturating_mul(2)))
        .unwrap_or(fallback)
}

/// Channels the actuator's controller owns for the lifetime of [`SubprocessActuator::run`].
///
/// Bundles the four reactive-surface channels — the effects pipe and the three shutdown-handshake
/// legs — that the bin passes as a unit, made beside the driver's halves of them
/// (`actuator::ActuatorIO::pair` in `specter-bin`): the actuator's contract is one owned struct,
/// not four positional arguments.
#[derive(Debug)]
#[must_use]
pub struct RunWiring {
    /// Effects pipe. The controller drains [`Effect`]s via `select!` against the shutdown legs.
    ///
    /// A run's Effects are sent one after another, and a watch's next run once each Effect of its
    /// last is answered: the pool tells a run by its watch alone, and gives its commands one diff
    /// file.
    pub effects_rx: Receiver<Effect>,
    /// Soft-shutdown pulse. Drained once at the start of the graceful stop arm (SIGTERM-then-wait
    /// fanout with the grace window).
    pub shutdown_rx: Receiver<()>,
    /// Hard-shutdown pulse. Operator double-Ctrl-C: pre-empts the grace window and proceeds directly
    /// to phase 3's SIGKILL fanout.
    pub hard_shutdown_rx: Receiver<()>,
    /// Phase-3 fanout confirmation. The controller pulses once after SIGKILL fanout completes; the
    /// bin's hard-exit path waits on the paired receiver before `process::exit(130)` so the parent
    /// never aborts mid-fanout.
    pub hard_shutdown_done_tx: Sender<()>,
}

/// Build the reap back-channel sized to the resolved concurrency.
///
/// One slot per running step: every wait thread sends exactly one [`ReapedStep`] in its lifetime
/// (`state::wait_step`), and the step's plan holds one of the cap's permits until the controller
/// takes that report: no more reports wait than the channel holds, so a wait thread's send never
/// waits on the controller.
fn reap_channel(concurrency: NonZeroUsize) -> (Sender<ReapedStep>, Receiver<ReapedStep>) {
    crossbeam::channel::bounded::<ReapedStep>(concurrency.get())
}

/// The actuator's controller, one per process, blocking in [`Self::run`] for the bin's lifetime.
///
/// It holds what every step of every plan reads; what changes — slots, queue, permits — is the
/// `pool::state::ActuatorState` that [`Self::run`] makes for its call. Its fields are settings with
/// no invariant across them, `pub(crate)` so the testkit builds one by name.
#[derive(Debug)]
pub struct SubprocessActuator {
    pub(crate) concurrency: NonZeroUsize,
    /// The operator env captured at startup, read for every `${env.<NAME>}` substitution.
    pub(crate) env_snapshot: EnvSnapshot,
    /// The operator's `$TMPDIR` captured at startup, where every diff file is made.
    pub(crate) temp_dir: PathBuf,
    /// The daemon's pid, in every diff file's name.
    pub(crate) pid: u32,
    /// The grace a stage told to stop is given before it is killed ([`STOP_GRACE`] in production):
    /// its timer's, and shutdown's, whose drains it also bounds.
    pub(crate) stop_grace: Duration,
    /// The soft open-file limit every command starts with, where the daemon raised its own
    /// ([`OsSpawner::open_file_limit`]).
    pub(crate) open_file_limit: Option<rlim_t>,
}

impl SubprocessActuator {
    /// Construct with `concurrency` global permits. The bin resolves "unset → default" via
    /// [`default_concurrency`] before this call; the [`NonZeroUsize`] type retires the
    /// `0`-as-sentinel pattern, so everything below receives a non-zero value and trusts it.
    /// `open_file_limit` is the soft open-file limit the daemon was started with, where it has since
    /// raised its own: every command starts with it.
    ///
    /// Captures the env snapshot, the temp directory and the pid once here, so the spawn path makes
    /// no `getenv` / `getpid` syscall per Effect.
    #[must_use]
    pub fn new(concurrency: NonZeroUsize, open_file_limit: Option<usize>) -> Self {
        Self {
            concurrency,
            env_snapshot: EnvSnapshot::capture(),
            temp_dir: std::env::temp_dir(),
            pid: std::process::id(),
            stop_grace: STOP_GRACE,
            // A limit past what the kernel's type holds is none.
            open_file_limit: open_file_limit.map(|n| rlim_t::try_from(n).unwrap_or(RLIM_INFINITY)),
        }
    }

    /// Block until shutdown. Drains [`Effect`]s off `wiring.effects_rx` into the pool, reaps wait
    /// threads, propagates [`crate::EffectCompletion`] envelopes through `engine_in`. Returns when
    /// `wiring.effects_rx` disconnects or `wiring.shutdown_rx` signals; performs the SIGTERM → 5s
    /// grace → SIGKILL sequence on the way out. If `wiring.hard_shutdown_rx` fires (operator pressed
    /// Ctrl-C twice within `HARD_EXIT_WINDOW`), there is no grace, or no more of it: the SIGTERM
    /// phase still runs (cheap; gives well-behaved children a chance to exit cleanly), then phase 3
    /// SIGKILLs everything still alive.
    ///
    /// `wiring.hard_shutdown_done_tx` is the back-channel to the bin's hard exit: the actuator pulses
    /// it once at the close of phase 3 SIGKILL fanout (trigger-agnostic — pulse fires whenever phase
    /// 3 runs, regardless of soft/hard origin). The hard exit waits for this pulse (or the
    /// sender-drop that follows thread exit) before `process::exit(130)`, so the parent never aborts
    /// mid-fanout and leaves orphans on PID 1.
    ///
    /// `engine_in` is borrowed for the call; its owner keeps it past the call's end. Only the
    /// controller calls `engine_in.send(...)`, so a single-threaded `&dyn` is sufficient.
    pub fn run(&self, wiring: RunWiring, engine_in: &dyn EffectCompleteSender) {
        self.run_with(wiring, engine_in, &OsSpawner { open_file_limit: self.open_file_limit });
    }

    /// [`Self::run`] over `spawner` — the entry the pool's tests reach with their mock.
    pub(crate) fn run_with(
        &self, wiring: RunWiring, engine_in: &dyn EffectCompleteSender, spawner: &dyn Spawner,
    ) {
        let RunWiring { effects_rx, shutdown_rx, hard_shutdown_rx, hard_shutdown_done_tx } = wiring;
        let (reap_tx, reap_rx) = reap_channel(self.concurrency);
        // Declared after `reap_rx`, so it drops first: a panic unwinding `run` signals the jobs still
        // running while their wait threads' reports can still be sent.
        let mut state = ActuatorState::new(self, spawner, engine_in, reap_tx);
        let grace = loop {
            crossbeam::select! {
                recv(effects_rx) -> message => match message {
                    Ok(effect) => state.on_submit(effect),
                    Err(crossbeam::channel::RecvError) => {
                        // The driver went and asked for no stop: one it asks for is pulsed before
                        // it lets go of its senders. Said, so that the log tells the two apart.
                        tracing::info!("effects_rx disconnected; entering shutdown");
                        break self.stop_grace;
                    }
                },
                recv(reap_rx) -> message => match message {
                    Ok(reaped) => {
                        // What was sent next is taken before an end is judged. A run's Effects come
                        // one after another, so where the reaped plan's run goes on and no more of
                        // it waits in the pool, that Effect is its own, and keeps the watch's slot,
                        // the run's diff file in it.
                        if let Ok(effect) = effects_rx.try_recv() {
                            state.on_submit(effect);
                        }
                        state.on_reap(reaped);
                    }
                    Err(_) => unreachable!(
                        "the state's sender keeps reap_rx connected for `run`'s lifetime",
                    ),
                },
                recv(shutdown_rx) -> _ => break self.stop_grace,
                recv(hard_shutdown_rx) -> _ => break Duration::ZERO,
            }
        };
        self.shutdown(&mut state, grace, &reap_rx, &hard_shutdown_rx, &hard_shutdown_done_tx);
    }

    /// Stops every step that runs and drains its reap: SIGTERM, `grace` to end in, SIGKILL. A hard
    /// stop's grace is none.
    fn shutdown(
        &self, state: &mut ActuatorState<'_>, grace: Duration, reap_rx: &Receiver<ReapedStep>,
        hard_shutdown_rx: &Receiver<()>, hard_shutdown_done_tx: &Sender<()>,
    ) {
        // Phase 1: SIGTERM all running.
        tracing::info!("shutdown phase 1: SIGTERM running children");
        for stage in state.running_stages() {
            if let Err(error) = stage.stop() {
                tracing::debug!(pid = stage.pid(), ?error, "SIGTERM failed");
            }
        }
        // Phase 2: drain reaps for `grace`, which a hard stop asked for meanwhile cuts short. No
        // pump: what waits in the slots is not started, and goes with the state.
        let deadline = Instant::now() + grace;
        while state.has_running() {
            crossbeam::select! {
                recv(reap_rx) -> message => match message {
                    Ok(reaped) => state.on_shutdown_reap(reaped),
                    Err(crossbeam::channel::RecvError) => break,
                },
                recv(hard_shutdown_rx) -> _ => break,
                default(deadline.saturating_duration_since(Instant::now())) => break,
            }
        }
        // Phase 3: SIGKILL stragglers, then pulse the back-channel. Trigger-agnostic: the pulse says
        // that phase 3 ran, not that a hard stop was asked for. The hard exit alone reads it; a soft
        // shutdown's fills the bounded(1) slot, and nobody drains it.
        //
        // Pulse-before-phase-4: SIGKILL is uninterruptible, so the kernel will reap regardless of
        // whether the actuator finishes phase 4's reap drain. Pulsed after it, the hard exit would
        // wait on that drain's deadline; here it is let go within microseconds of the last
        // `signal_kill`.
        if state.has_running() {
            tracing::info!("shutdown phase 3: SIGKILL stragglers");
            for stage in state.running_stages() {
                if let Err(error) = stage.kill() {
                    tracing::debug!(pid = stage.pid(), ?error, "SIGKILL failed");
                }
            }
            let _ = hard_shutdown_done_tx.try_send(());
        }
        // Phase 4: drain remaining reaps. SIGKILL is uninterruptible (kernel guarantee), so the wait
        // threads must return eventually. Cap with a wall-clock guard to avoid hanging on misbehaving
        // mocks; in production this loop terminates within microseconds of phase 3.
        let final_deadline = Instant::now() + self.stop_grace;
        while state.has_running() {
            let Ok(reaped) = reap_rx.recv_deadline(final_deadline) else {
                tracing::warn!("shutdown phase 4: final-drain deadline elapsed");
                break;
            };
            state.on_shutdown_reap(reaped);
        }
        tracing::info!("shutdown complete");
    }
}

#[cfg(test)]
mod tests {
    use super::RunWiring;
    use crate::SubprocessActuator;
    use crate::env::EnvSnapshot;
    use crate::testkit::{
        EngineIn, MockSpawner, SignalRecord, SpawnRecord, actuator, file_effect, per_file_effect,
        pipe_program, steps_program, subtree_effect,
    };
    use compact_str::CompactString;
    use crossbeam::channel::{Receiver, Sender, bounded, unbounded};
    use specter_core::program::{BranchTarget, MultiStage, ProgramBuilder, SpawnBody};
    use specter_core::testkit::{
        non_zero, predicate_then_program, single_exec_program, true_program,
    };
    use specter_core::{
        ActionProgram, ArgPart, ArgTemplate, Effect, EffectCompletion, EffectOutcome, ExecAction,
        Termination,
    };
    use std::num::NonZeroUsize;
    use std::path::Path;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    // ---------- helpers ----------

    /// Spawn the controller in a thread; return the channels + a join handle. `concurrency` is the
    /// global cap.
    struct Harness {
        effects_tx: Sender<Effect>,
        shutdown_tx: Sender<()>,
        hard_shutdown_tx: Sender<()>,
        hard_shutdown_done_rx: Receiver<()>,
        engine_in: Receiver<EffectCompletion>,
        spawner: Arc<MockSpawner>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Harness {
        fn new(concurrency: NonZeroUsize) -> Self {
            Self::over(actuator(concurrency))
        }

        /// Spawn the controller thread around `actuator` and wire the channels.
        fn over(actuator: SubprocessActuator) -> Self {
            Self::with_engine(actuator, unbounded())
        }

        /// [`Self::over`], each completion sent on the channel it is handed: one of no room holds
        /// the controller at each until the test takes it.
        fn with_engine(
            actuator: SubprocessActuator,
            (engine_tx, engine_rx): (Sender<EffectCompletion>, Receiver<EffectCompletion>),
        ) -> Self {
            let (effects_tx, effects_rx) = unbounded::<Effect>();
            let (shutdown_tx, shutdown_rx) = bounded::<()>(1);
            let (hard_shutdown_tx, hard_shutdown_rx) = bounded::<()>(1);
            let (hard_shutdown_done_tx, hard_shutdown_done_rx) = bounded::<()>(1);
            let engine_in = EngineIn(engine_tx);
            let spawner = Arc::new(MockSpawner::new());
            let spawner_clone = Arc::clone(&spawner);
            let join = thread::Builder::new()
                .name("test-actuator-controller".into())
                .spawn(move || {
                    let wiring = RunWiring {
                        effects_rx,
                        shutdown_rx,
                        hard_shutdown_rx,
                        hard_shutdown_done_tx,
                    };
                    actuator.run_with(wiring, &engine_in, spawner_clone.as_ref());
                })
                .expect("spawn controller");
            Self {
                effects_tx,
                shutdown_tx,
                hard_shutdown_tx,
                hard_shutdown_done_rx,
                engine_in: engine_rx,
                spawner,
                join: Some(join),
            }
        }

        fn submit(&self, effect: Effect) {
            self.effects_tx.send(effect).expect("submit");
        }

        /// Drop the controller's `effects_rx` peer by overwriting `self.effects_tx` with an orphan
        /// sender (one whose receiver was immediately dropped). The original tx — the actuator
        /// thread's only producer — drops here, so the controller's `effects_rx` observes
        /// `Disconnected` on the next select.
        ///
        /// The orphan tx is retained on `self` so an accidental subsequent `submit()` fails loudly
        /// with `SendError` instead of silently succeeding against a dead actuator.
        fn close_effects_tx_for_test(&mut self) {
            let (orphan_tx, orphan_rx) = bounded::<Effect>(1);
            drop(orphan_rx);
            let _original_tx = std::mem::replace(&mut self.effects_tx, orphan_tx);
        }

        fn shutdown(&mut self) {
            let _ = self.shutdown_tx.send(());
            if let Some(handle) = self.join.take() {
                handle.join().expect("controller join");
            }
        }

        /// Block until `MockSpawner` has recorded at least `count` spawns. Times out after
        /// `duration`; returns the actual recorded list.
        fn wait_for_spawns(&self, count: usize, duration: Duration) -> Vec<SpawnRecord> {
            let deadline = Instant::now() + duration;
            loop {
                let spawns = self.spawner.spawns();
                if spawns.len() >= count {
                    return spawns;
                }
                assert!(Instant::now() < deadline, "expected {count} spawns; saw {}", spawns.len());
                thread::sleep(Duration::from_millis(5));
            }
        }

        /// Block until the engine receives at least `count` `EffectComplete` messages.
        fn wait_for_effect_completes(
            &self, count: usize, duration: Duration,
        ) -> Vec<EffectCompletion> {
            let deadline = Instant::now() + duration;
            let mut received = Vec::new();
            while received.len() < count {
                match self.engine_in.recv_deadline(deadline) {
                    Ok(completion) => received.push(completion),
                    Err(crossbeam::channel::RecvTimeoutError::Timeout) => {
                        panic!("expected {count} EffectCompletes; saw {}", received.len())
                    }
                    Err(crossbeam::channel::RecvTimeoutError::Disconnected) => break,
                }
            }
            received
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            if self.join.is_some() {
                self.shutdown();
            }
        }
    }

    // ---------- submits ----------

    #[test]
    fn submit_to_empty_slot_spawns_immediately() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        assert_eq!(spawns.len(), 1);
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).expect("complete");
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    #[test]
    fn reap_with_no_pending_emits_completion_and_clears_slot() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
        harness.shutdown();
    }

    // ---------- concurrency ----------

    #[test]
    fn concurrency_cap_blocks_excess() {
        let mut harness = Harness::new(non_zero(2));
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        harness.submit(per_file_effect(2, 2, true_program(), Path::new("/")));
        harness.submit(per_file_effect(3, 3, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns.len(), 2, "only 2 spawns under cap=2");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 2, "third blocked");
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        let spawns3 = harness.wait_for_spawns(3, Duration::from_secs(1));
        assert_eq!(spawns3.len(), 3, "third spawned after first reap released permit");
        harness.spawner.complete(spawns3[1].pid, EffectOutcome::Ok).unwrap();
        harness.spawner.complete(spawns3[2].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(3, Duration::from_secs(1));
        harness.shutdown();
    }

    #[test]
    fn per_watch_serializes_two_per_file_effects() {
        let mut harness = Harness::new(non_zero(4));
        // One watch: two per-file Effects, one slot.
        harness.submit(per_file_effect(7, 1, true_program(), Path::new("/")));
        harness.submit(per_file_effect(7, 2, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 1, "a watch's Effects run one at a time");
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        let spawns2 = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns2.len(), 2, "second spawn after first reap");
        harness.spawner.complete(spawns2[1].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(2, Duration::from_secs(1));
        harness.shutdown();
    }

    #[test]
    fn per_watch_does_not_serialize_distinct_watches() {
        let mut harness = Harness::new(non_zero(4));
        // Distinct watches run beside each other.
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        harness.submit(per_file_effect(2, 2, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns.len(), 2, "distinct watches run concurrently");
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.spawner.complete(spawns[1].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(2, Duration::from_secs(1));
        harness.shutdown();
    }

    // ---------- shutdown ----------

    #[test]
    fn shutdown_with_no_running_returns_immediately() {
        let mut harness = Harness::new(non_zero(4));
        harness.shutdown();
        assert!(harness.spawner.signals().is_empty(), "no signals when nothing is running");
    }

    // ---------- effects_rx disconnect (engine-thread-exit path) ----------

    #[test]
    fn effects_rx_disconnect_exits_controller_cleanly() {
        // The actuator's `effects_rx` observing Disconnected (driver-side `effects_tx` dropped)
        // routes through the new explicit `Err` arm. Distinct from the `shutdown_rx` and
        // `hard_shutdown_rx` arms exercised by the existing shutdown tests. The trigger is the
        // engine-thread-exit path: production reaches this state when the driver's `ActuatorIO` drops
        // without a prior soft pulse (panic mid-`run`, or a future shutdown shape that bypasses the
        // pulse).
        let mut harness = Harness::new(non_zero(4));
        harness.close_effects_tx_for_test();

        // Controller exits via the effects_rx Disconnected arm; the shutdown phase observes no
        // running children and returns fast.
        let join = harness.join.take().expect("controller thread handle");
        join.join().expect("clean exit on effects_rx disconnect");
    }

    #[test]
    fn shutdown_sigterms_running_then_drains_reap() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        let pid = spawns[0].pid;
        // Trigger shutdown; it'll send SIGTERM then wait up to grace.
        let shutdown_tx = harness.shutdown_tx.clone();
        let spawner = Arc::clone(&harness.spawner);
        let waiter_thread = thread::spawn(move || {
            // After shutdown trigger, briefly wait, then complete the child (mock waiters block until
            // told). This simulates the child responding to SIGTERM gracefully.
            thread::sleep(Duration::from_millis(50));
            spawner
                .complete(pid, EffectOutcome::Failed(Termination::Signal { signal: 15 }))
                .unwrap();
        });
        shutdown_tx.send(()).unwrap();
        harness.join.take().unwrap().join().expect("controller join after graceful shutdown");
        waiter_thread.join().unwrap();
        let signals = harness.spawner.take_signals();
        assert!(
            signals.iter().any(|s| matches!(s, SignalRecord::Term(p) if *p == pid)),
            "SIGTERM delivered: {signals:?}"
        );
    }

    #[test]
    fn shutdown_sigkills_stragglers_once_the_stop_grace_expires() {
        // Use a short grace so the test runs quickly.
        let mut harness = Harness::over(SubprocessActuator {
            stop_grace: Duration::from_millis(150),
            ..actuator(non_zero(4))
        });
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        let pid = spawns[0].pid;

        let shutdown_tx = harness.shutdown_tx.clone();
        let spawner = Arc::clone(&harness.spawner);
        // After the grace window, complete the child (simulating SIGKILL forcing it down). The
        // controller should have sent SIGKILL by then.
        let waiter_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            // Complete with signal=9 (the result of SIGKILL).
            spawner
                .complete(pid, EffectOutcome::Failed(Termination::Signal { signal: 9 }))
                .unwrap();
        });
        shutdown_tx.send(()).unwrap();
        harness.join.take().unwrap().join().expect("controller join after forced shutdown");
        waiter_thread.join().unwrap();

        let signals = harness.spawner.take_signals();
        assert!(
            signals.iter().any(|s| matches!(s, SignalRecord::Term(p) if *p == pid)),
            "SIGTERM first: {signals:?}"
        );
        assert!(
            signals.iter().any(|s| matches!(s, SignalRecord::Kill(p) if *p == pid)),
            "SIGKILL after grace: {signals:?}"
        );
    }

    #[test]
    fn hard_shutdown_skips_grace_and_sigkills_immediately() {
        // Operator double-Ctrl-C: the bin's hard exit fires `hard_shutdown_actuator_tx` before it
        // exits. The actuator must SIGTERM all running children (phase 1), bypass the 5s grace wait
        // (phase 2), SIGKILL stragglers (phase 3), and emit the `hard_shutdown_done_tx` pulse so
        // the hard exit can proceed instead of relying on a sleep heuristic. With a long grace (5s)
        // configured, this test asserts that SIGKILL lands *well* before the grace would have
        // elapsed.
        let mut harness = Harness::over(SubprocessActuator {
            stop_grace: Duration::from_secs(5),
            ..actuator(non_zero(4))
        });
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        let pid = spawns[0].pid;

        let hard_tx = harness.hard_shutdown_tx.clone();
        let spawner = Arc::clone(&harness.spawner);
        // Resolve the child only after we expect SIGKILL to have landed. Cap latency low so the
        // assertion below catches a regression (5-second grace not bypassed).
        let waiter_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            spawner
                .complete(pid, EffectOutcome::Failed(Termination::Signal { signal: 9 }))
                .unwrap();
        });

        let t0 = Instant::now();
        hard_tx.send(()).unwrap();
        harness.join.take().unwrap().join().expect("controller join after hard shutdown");
        let elapsed = t0.elapsed();
        waiter_thread.join().unwrap();

        let signals = harness.spawner.take_signals();
        assert!(
            signals.iter().any(|s| matches!(s, SignalRecord::Term(p) if *p == pid)),
            "phase 1 SIGTERM still runs: {signals:?}"
        );
        assert!(
            signals.iter().any(|s| matches!(s, SignalRecord::Kill(p) if *p == pid)),
            "phase 3 SIGKILL after hard-shutdown: {signals:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "hard-shutdown bypassed the grace period (elapsed: {elapsed:?})"
        );
        // Phase 3 SIGKILL fanout pulse must reach the back-channel — the hard exit's proof that the
        // kernel has been told to kill everyone, no sleep-heuristic required.
        assert!(
            harness.hard_shutdown_done_rx.try_recv().is_ok(),
            "phase 3 fanout pulse must reach hard_shutdown_done_rx"
        );
    }

    #[test]
    fn shutdown_drops_pending_effects() {
        let mut harness = Harness::new(non_zero(1));
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        // Submit a second effect on the same file — it becomes pending.
        harness.submit(per_file_effect(1, 2, true_program(), Path::new("/")));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 1, "pending stays pending while running");

        // Trigger shutdown; complete the running child.
        let shutdown_tx = harness.shutdown_tx.clone();
        let spawner = Arc::clone(&harness.spawner);
        let pid = spawns[0].pid;
        let waiter_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            spawner.complete(pid, EffectOutcome::Ok).unwrap();
        });
        shutdown_tx.send(()).unwrap();
        harness.join.take().unwrap().join().expect("controller join");
        waiter_thread.join().unwrap();

        // Only the running effect's EffectComplete should arrive — pending is silently dropped on
        // shutdown.
        assert_eq!(harness.engine_in.try_iter().count(), 1, "only running's reap was emitted");
        // Total spawns: 1 (pending was never spawned).
        assert_eq!(harness.spawner.spawns().len(), 1);
    }

    // ---------- refused starts ----------

    #[test]
    fn spawn_failure_releases_permit() {
        // After a spawn failure the permit must be released — otherwise subsequent submits would
        // never spawn.
        let mut harness = Harness::new(non_zero(1));
        harness.spawner.refuse_next(libc::ENOENT);
        harness.submit(per_file_effect(1, 1, true_program(), Path::new("/")));
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.submit(per_file_effect(2, 2, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        // Engine receives one more EffectComplete (the prior call drained the first); waiting for
        // one more here is the right count.
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    #[test]
    fn spawn_failure_does_not_block_the_same_watchs_next_effect() {
        // After a spawn failure on watch 7's Effect 1, its Effect 2 must spawn promptly: the failed
        // plan's end frees its slot for the next Effect.
        let mut harness = Harness::new(non_zero(4));
        harness.spawner.refuse_next(libc::ENOENT);
        harness.submit(per_file_effect(7, 1, true_program(), Path::new("/")));
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.submit(per_file_effect(7, 2, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    // ---------- tmp diff file ----------

    #[test]
    fn effect_with_diff_passes_specter_diff_path() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(file_effect("a.rs", &[("a.rs", 1)], 7, true_program(), Path::new("/")));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        let path = spawns[0].var("SPECTER_DIFF_PATH").expect("SPECTER_DIFF_PATH set");
        let contents = std::fs::read_to_string(path).expect("the actuator wrote the file");
        assert!(contents.starts_with("created\ta.rs\t1"));
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(!Path::new(path).exists(), "gone once its command is answered");
        harness.shutdown();
    }

    /// An end is judged once what was sent next has been taken, so a run's commands read one diff
    /// file though the second still stands in the channel as the first ends. Another watch's
    /// completion, which the test has yet to take, holds the controller while both come in; which
    /// of them it then meets first is `select!`'s to draw, so it is asked a dozen times.
    #[test]
    fn an_end_is_judged_once_what_was_sent_next_is_taken() {
        let mut harness = Harness::with_engine(actuator(non_zero(2)), bounded(0));
        let effect = |watch, correlation| {
            per_file_effect(watch, correlation, true_program(), Path::new("/"))
        };
        for spawned in (0..36).step_by(3) {
            harness.submit(effect(1, 1));
            harness.submit(effect(2, 2));
            let spawns = harness.wait_for_spawns(spawned + 2, Duration::from_secs(1));
            harness.spawner.complete(spawns[spawned].pid, EffectOutcome::Ok).unwrap();
            thread::sleep(Duration::from_millis(2)); // the controller comes to its completion
            // Sent before the first ends, so the rule holds on a machine however slow.
            harness.submit(effect(2, 3));
            harness.spawner.complete(spawns[spawned + 1].pid, EffectOutcome::Ok).unwrap();
            thread::sleep(Duration::from_millis(2)); // the first one's end is reported
            harness.wait_for_effect_completes(2, Duration::from_secs(1));

            let spawns = harness.wait_for_spawns(spawned + 3, Duration::from_secs(1));
            harness.spawner.complete(spawns[spawned + 2].pid, EffectOutcome::Ok).unwrap();
            harness.wait_for_effect_completes(1, Duration::from_secs(1));
            let [first, second] = [1, 2]
                .map(|nth| spawns[spawned + nth].var("SPECTER_DIFF_PATH").expect("a diff file"));
            assert_eq!(first, second, "one run, one file");
        }
        harness.shutdown();
    }

    #[test]
    fn effect_without_diff_does_not_set_specter_diff_path() {
        let mut harness = Harness::new(non_zero(4));
        let effect = subtree_effect(1, 1, true_program(), Path::new("/"));
        harness.submit(effect);
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        assert_eq!(spawns[0].var("SPECTER_DIFF_PATH"), None);
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    // ---------- multi-step plans ----------

    /// Multi-step happy path: a 3-step plan reaps each step Ok, the actuator advances through steps
    /// 0 → 1 → 2 in sequence, and emits exactly one `EffectComplete::Ok` after the last step.
    #[test]
    fn three_step_plan_runs_steps_sequentially_and_emits_one_complete() {
        let mut harness = Harness::new(non_zero(4));
        let plan = steps_program([["/bin/true"]; 3]);
        harness.submit(per_file_effect(1, 1, plan, Path::new("/")));

        // Step 0 spawns, reaps Ok → step 1 spawns, reaps Ok → step 2 spawns, reaps Ok → terminal
        // EffectComplete.
        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();
        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();
        let spawns2 = harness.wait_for_spawns(3, Duration::from_secs(1));
        harness.spawner.complete(spawns2[2].pid, EffectOutcome::Ok).unwrap();

        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert_eq!(completions.len(), 1, "exactly one EffectComplete per Effect");
        assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
        // Verify no extra EffectCompletes are queued.
        thread::sleep(Duration::from_millis(50));
        assert!(harness.engine_in.try_recv().is_err(), "no extra EffectComplete after terminal");
        harness.shutdown();
    }

    /// Stop-on-fail: a 3-step plan whose step 1 fails terminates the plan immediately. Step 2 is
    /// never spawned. Engine sees one `EffectComplete::Failed`.
    #[test]
    fn three_step_plan_stops_on_first_failure() {
        let mut harness = Harness::new(non_zero(4));
        let plan = steps_program([["/bin/true"]; 3]);
        harness.submit(per_file_effect(2, 1, plan, Path::new("/")));

        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();
        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        harness
            .spawner
            .complete(spawns1[1].pid, EffectOutcome::Failed(Termination::Exit { code: 7 }))
            .unwrap();

        // No third spawn — the plan halted on step 1's failure.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 2, "step 2 was not spawned");

        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(matches!(
            completions[0].outcome,
            EffectOutcome::Failed(Termination::Exit { code: 7 })
        ));
        harness.shutdown();
    }

    /// A plan's steps read one diff file, which stands until the last of them has ended.
    #[test]
    fn multi_step_plan_shares_temp_diff_path_and_cleans_at_terminus() {
        let mut harness = Harness::new(non_zero(4));
        let plan = steps_program([["/bin/true"]; 2]);
        harness.submit(file_effect("a.rs", &[("a.rs", 1)], 7, plan, Path::new("/")));

        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        let path0 = spawns0[0].var("SPECTER_DIFF_PATH").expect("SPECTER_DIFF_PATH set on step 0");
        assert!(Path::new(path0).exists(), "tmp file exists during step 0");
        harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();

        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        let path1 = spawns1[1].var("SPECTER_DIFF_PATH").expect("SPECTER_DIFF_PATH set on step 1");
        assert_eq!(path0, path1, "step 1 sees the same tmp path as step 0");
        assert!(Path::new(path0).exists(), "tmp file persists across steps");
        harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(!Path::new(path0).exists(), "gone once its plan is answered");
        harness.shutdown();
    }

    /// Multi-step plan + cap=1 + another watch's plan beside it: the plan holds its permit to its
    /// end, so the other watch's plan starts only after the multi-step plan terminates. A submit
    /// the controller takes between a step's end and its report is `pool/state.rs`'s
    /// `a_plan_keeps_its_permit_between_its_steps`.
    #[test]
    fn multi_step_plan_runs_to_terminus_before_concurrent_watch_starts() {
        let mut harness = Harness::new(non_zero(1)); // cap=1: one global permit
        // Watch A: 2-step plan. Step 0 spawns, holding the only permit.
        let plan = steps_program([["/bin/true"]; 2]);
        harness.submit(per_file_effect(5, 1, plan, Path::new("/")));
        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));

        // Watch B: 1-step plan submitted concurrently. Has to wait for the permit.
        harness.submit(per_file_effect(6, 2, true_program(), Path::new("/")));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 1, "B is blocked on the only permit");

        // Reap A's step 0. Step 1 of A spawns next on the plan's permit, B still blocked.
        harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();
        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            harness.spawner.spawns().len(),
            2,
            "A's step 1 runs on A's permit; B still blocked"
        );

        // Reap A's step 1. Plan A terminates; permit released; pump runs B's step 0.
        harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();
        let spawns2 = harness.wait_for_spawns(3, Duration::from_secs(1));
        harness.spawner.complete(spawns2[2].pid, EffectOutcome::Ok).unwrap();

        // Two EffectCompletes total: one for A's 2-step plan, one for B's.
        harness.wait_for_effect_completes(2, Duration::from_secs(1));
        harness.shutdown();
    }

    /// A plan ends with the step that runs as the daemon stops: told to stop, the step ends `Stopped`
    /// though it exits 0, and no later step spawns.
    #[test]
    fn shutdown_mid_plan_abandons_remaining_steps() {
        let mut harness = Harness::new(non_zero(4));
        let plan = steps_program([["/bin/true"]; 3]);
        harness.submit(per_file_effect(7, 1, plan, Path::new("/")));
        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));

        // Trigger shutdown; complete step 0 mid-shutdown.
        let shutdown_tx = harness.shutdown_tx.clone();
        let spawner = Arc::clone(&harness.spawner);
        let pid = spawns0[0].pid;
        let waiter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            spawner.complete(pid, EffectOutcome::Ok).unwrap();
        });
        shutdown_tx.send(()).unwrap();
        harness.join.take().unwrap().join().expect("controller join");
        waiter.join().unwrap();

        let received: Vec<_> = harness.engine_in.try_iter().collect();
        assert_eq!(received.len(), 1, "exactly one EffectComplete from drained step 0");
        assert_eq!(received[0].outcome, EffectOutcome::Failed(Termination::Stopped));
        assert_eq!(harness.spawner.spawns().len(), 1, "no later step spawns");
    }

    // ---------- ${env.<NAME>} strict + default ----------

    /// Build a single-op program whose argv is the one given [`ArgPart`]. The actuator-level env
    /// tests need to inject precise `EnvVar` placeholders without routing through the config layer.
    fn env_var_program(name: &str, default: Option<&str>) -> Arc<ActionProgram> {
        single_exec_program(
            [ArgTemplate::new([ArgPart::EnvVar {
                name: name.into(),
                default: default.map(CompactString::from),
            }])],
            Duration::MAX,
        )
    }

    /// Strict-unset: a step that references an unset env var with no default never starts, and no
    /// errno says why: the system is not asked for it.
    #[test]
    fn env_var_unset_no_default_terminates_plan_failed_before_spawn() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(
            1,
            1,
            env_var_program("UNSET_VAR_AVOID_AMBIENT_COLLISION", None),
            Path::new("/"),
        ));
        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        let ended = Termination::Unstarted { errno: None };
        assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
        assert!(harness.spawner.spawns().is_empty(), "no spawn recorded for unresolved env");
        harness.shutdown();
    }

    /// Default-bearing form renders the default literal into argv — the spawn proceeds normally and
    /// reaps Ok.
    #[test]
    fn env_var_unset_with_default_renders_default_in_argv() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(
            2,
            2,
            env_var_program("UNSET_VAR_AVOID_AMBIENT_COLLISION", Some("/tmp")),
            Path::new("/"),
        ));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        assert_eq!(spawns[0].argv, vec!["/tmp".to_string()]);
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    /// Snapshot-present: env value substitutes into argv. Confirms the resolver reads from the
    /// injected snapshot, not the ambient process env.
    #[test]
    fn env_var_present_substitutes_from_injected_snapshot() {
        let mut harness = Harness::over(SubprocessActuator {
            env_snapshot: EnvSnapshot::from_vars_os([("SPECTER_TEST_X".into(), "value-x".into())]),
            ..actuator(non_zero(4))
        });
        harness.submit(per_file_effect(
            3,
            3,
            env_var_program("SPECTER_TEST_X", None),
            Path::new("/"),
        ));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        assert_eq!(spawns[0].argv, vec!["value-x".to_string()]);
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    // ---------- per-step timeout ----------

    /// Build a single-op program with `timeout` set. Mirrors what the config layer would emit for
    /// `{ exec = ["..."], timeout = "..." }`.
    fn timeout_program(timeout: Duration) -> Arc<ActionProgram> {
        let mut builder = ProgramBuilder::new();
        let handle = builder.emit(SpawnBody::Exec(ExecAction::new(
            [ArgTemplate::new([ArgPart::literal("/bin/true")])],
            timeout,
        )));
        builder.patch_on_ok(handle, BranchTarget::Escape).unwrap();
        builder.patch_on_failed(handle, BranchTarget::Terminate).unwrap();
        Arc::new(builder.build().unwrap())
    }

    /// A child that doesn't complete within `timeout` receives SIGTERM from the per-step timer
    /// thread. The `MockSpawner` tracks the signal; the test confirms SIGTERM arrives by the time
    /// we observe it (poll-with-deadline since the timer is a separate thread).
    #[test]
    fn step_timeout_sigterms_unfinished_child_after_deadline() {
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(
            10,
            10,
            timeout_program(Duration::from_millis(50)),
            Path::new("/"),
        ));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        let pid = spawns[0].pid;

        // Wait for the timer to fire — at most deadline+slack. The signal lands asynchronously from
        // a detached thread.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if harness
                .spawner
                .signals()
                .iter()
                .any(|s| matches!(s, SignalRecord::Term(p) if *p == pid))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timer never delivered SIGTERM; got {:?}",
                harness.spawner.signals(),
            );
            thread::sleep(Duration::from_millis(10));
        }

        // Complete the child so the wait thread can shut down and reap; completing here drains the
        // engine channel so the harness's shutdown drop is clean.
        harness
            .spawner
            .complete(pid, EffectOutcome::Failed(Termination::Signal { signal: 15 }))
            .unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));
        harness.shutdown();
    }

    /// A stage that ends before its deadline is sent nothing: its timer returns as it ends.
    #[test]
    fn step_timeout_short_circuits_when_child_completes_before_deadline() {
        // Long deadline; complete the child immediately.
        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(
            11,
            11,
            timeout_program(Duration::from_mins(1)),
            Path::new("/"),
        ));
        let spawns = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(1));

        // Allow the controller a moment in case the timer thread is still in flight. Even so we
        // expect zero signals: the 60s deadline dominates.
        thread::sleep(Duration::from_millis(50));
        assert!(
            !harness
                .spawner
                .signals()
                .iter()
                .any(|s| matches!(s, SignalRecord::Term(_) | SignalRecord::Kill(_))),
            "timer must not signal a naturally-completed child; got {:?}",
            harness.spawner.signals(),
        );
        harness.shutdown();
    }

    // ---------- conditional dispatch (predicate edges) ----------

    /// Build a program for `when=W; then=[T]` (no else): predicate op (Exec) with `on_failed =
    /// Escape` (the "branch, not guard" outcome elision — predicate Failed terminates the plan Ok
    /// without propagation), then the then-Exec.
    fn predicate_then_no_else(when_label: &str, then_label: &str) -> Arc<ActionProgram> {
        predicate_then_program(
            ExecAction::new([ArgTemplate::new([ArgPart::literal(when_label)])], Duration::MAX),
            ExecAction::new([ArgTemplate::new([ArgPart::literal(then_label)])], Duration::MAX),
        )
    }

    /// Build a program for `when=W; then=[T]; else=[E]`: three ops in CFG-shape.
    ///
    /// - op 0: predicate `W`, its argv the one part `when` — `on_ok = Continue(1)` (then),
    ///   `on_failed = Continue(2)` (else).
    /// - op 1: then-Exec `T` — `on_ok = Escape` (skip else), `on_failed = Terminate`.
    /// - op 2: else-Exec `E` — `on_ok = Escape`, `on_failed = Terminate`.
    fn predicate_then_else(
        when: ArgPart, then_label: &str, else_label: &str,
    ) -> Arc<ActionProgram> {
        let mut builder = ProgramBuilder::new();
        let predicate = builder
            .emit(SpawnBody::Exec(ExecAction::new([ArgTemplate::new([when])], Duration::MAX)));
        // then enters at cursor 1
        let then_first = builder.continue_to_next();
        builder.patch_on_ok(predicate, then_first).unwrap();
        let then_handle = builder.emit(SpawnBody::Exec(ExecAction::new(
            [ArgTemplate::new([ArgPart::literal(then_label)])],
            Duration::MAX,
        )));
        // else enters at cursor 2 — patch predicate's on_failed to it, and then-Exec's on_ok is
        // Escape (skip past else).
        let else_first = builder.continue_to_next();
        builder.patch_on_failed(predicate, else_first).unwrap();
        builder.patch_on_ok(then_handle, BranchTarget::Escape).unwrap();
        builder.patch_on_failed(then_handle, BranchTarget::Terminate).unwrap();
        let else_handle = builder.emit(SpawnBody::Exec(ExecAction::new(
            [ArgTemplate::new([ArgPart::literal(else_label)])],
            Duration::MAX,
        )));
        builder.patch_on_ok(else_handle, BranchTarget::Escape).unwrap();
        builder.patch_on_failed(else_handle, BranchTarget::Terminate).unwrap();
        Arc::new(builder.build().unwrap())
    }

    /// Predicate reaping Ok enters the then-branch: the actuator spawns the then-exec after the
    /// predicate reaps. Exactly one `EffectComplete` is emitted (Ok) at plan terminus.
    #[test]
    fn predicate_ok_spawns_then_branch_and_terminates_ok() {
        let mut harness = Harness::new(non_zero(4));
        let program = predicate_then_else(ArgPart::literal("/bin/check"), "/bin/then", "/bin/else");
        harness.submit(per_file_effect(1, 1, program, Path::new("/")));

        // Predicate (cursor 0) spawns first.
        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        assert_eq!(spawns0[0].argv, vec!["/bin/check".to_string()]);
        harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();

        // Predicate Ok → enter then-branch. Then-exec spawns.
        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns1[1].argv, vec!["/bin/then".to_string()]);
        harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();

        // The then-exec's `on_ok` escapes past the else: the plan ends Ok.
        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
        // Else-exec was never spawned.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(harness.spawner.spawns().len(), 2, "else-exec must not run when predicate Ok");
        harness.shutdown();
    }

    /// Predicate reaping Failed jumps to the else-branch (no propagation). The else-exec spawns;
    /// the predicate's Failed outcome does NOT surface as `EffectComplete::Failed`. Plan terminates
    /// Ok after else-exec reaps Ok.
    #[test]
    fn predicate_failed_spawns_else_branch_outcome_does_not_propagate() {
        let mut harness = Harness::new(non_zero(4));
        let program = predicate_then_else(ArgPart::literal("/bin/check"), "/bin/then", "/bin/else");
        harness.submit(per_file_effect(2, 1, program, Path::new("/")));

        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness
            .spawner
            .complete(spawns0[0].pid, EffectOutcome::Failed(Termination::Exit { code: 99 }))
            .unwrap();

        // Predicate Failed → jump to else_start. Else-exec spawns; then-exec is skipped.
        let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns1[1].argv, vec!["/bin/else".to_string()]);
        harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();

        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(
            matches!(completions[0].outcome, EffectOutcome::Ok),
            "predicate Failed must not propagate to EffectComplete; got {:?}",
            completions[0],
        );
        harness.shutdown();
    }

    /// Predicate reaping Failed with no else-branch terminates the plan Ok (predicate's `on_failed =
    /// Escape` — the "branch, not guard" outcome elision). The reaped Failed outcome stays out of
    /// `EffectComplete`.
    #[test]
    fn predicate_failed_no_else_terminates_ok_without_propagation() {
        let mut harness = Harness::new(non_zero(4));
        let program = predicate_then_no_else("/bin/check", "/bin/then");
        harness.submit(per_file_effect(3, 1, program, Path::new("/")));

        let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
        harness
            .spawner
            .complete(spawns0[0].pid, EffectOutcome::Failed(Termination::Exit { code: 7 }))
            .unwrap();

        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert!(
            matches!(completions[0].outcome, EffectOutcome::Ok),
            "predicate Failed past plan end must terminate Ok; got {:?}",
            completions[0],
        );
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            harness.spawner.spawns().len(),
            1,
            "then-exec must not run when predicate Failed"
        );
        harness.shutdown();
    }

    /// A predicate its `timeout` stopped has failed though it exits 0, as one that traps its SIGTERM
    /// and finishes does: its plan takes the predicate's failed edge, past the conditional, and its
    /// `then` never runs.
    #[test]
    fn a_predicate_its_timeout_stopped_takes_its_failed_edge() {
        let mut harness = Harness::new(non_zero(4));
        let program = predicate_then_program(
            ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/check")])],
                Duration::from_millis(200),
            ),
            ExecAction::new([ArgTemplate::new([ArgPart::literal("/bin/then")])], Duration::MAX),
        );
        harness.submit(per_file_effect(12, 1, program, Path::new("/")));
        let pid = harness.wait_for_spawns(1, Duration::from_secs(1))[0].pid;
        harness.spawner.complete_on_signal(pid, EffectOutcome::Ok);

        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(10));
        assert!(
            completions[0].outcome == EffectOutcome::Ok,
            "a predicate's failure does not propagate; got {:?}",
            completions[0],
        );
        assert_eq!(harness.spawner.signals().first(), Some(&SignalRecord::Term(pid)), "stopped");
        assert_eq!(
            harness.spawner.spawns().len(),
            1,
            "then must not run when its predicate failed"
        );
        harness.shutdown();
    }

    /// A predicate that never started has said neither yes nor no, whether the system refused it or
    /// was never asked for it, a variable it names not being set: its plan fails there, and neither
    /// branch runs.
    #[test]
    fn a_predicate_that_never_started_fails_its_plan_and_runs_no_branch() {
        let unset =
            ArgPart::EnvVar { name: "UNSET_VAR_AVOID_AMBIENT_COLLISION".into(), default: None };
        for (when, refusal) in [(ArgPart::literal("/bin/check"), Some(libc::ENOENT)), (unset, None)]
        {
            let mut harness = Harness::new(non_zero(4));
            if let Some(errno) = refusal {
                harness.spawner.refuse_next(errno);
            }
            let program = predicate_then_else(when, "/bin/then", "/bin/else");
            harness.submit(per_file_effect(4, 1, program, Path::new("/")));

            let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
            let ended = Termination::Unstarted { errno: refusal };
            assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
            assert_eq!(harness.spawner.spawns(), [], "neither branch runs");
            harness.shutdown();
        }
    }

    /// Multi-instruction plan with a conditional in the middle: `[Exec(A), Predicate(B), Exec(C)]`
    /// (B with no else, jump past C). When B fires Ok, C runs as the predicate's then-branch. When
    /// B fires Failed, the plan terminates Ok after B (without running C).
    ///
    /// This pins the "predicate is one instruction within a larger sequence" shape — the predicate
    /// slot at cursor 1 doesn't end the plan in either outcome; the dispatcher decides based on the
    /// conditional's structure.
    #[test]
    fn predicate_within_sequence_skips_or_runs_then() {
        let prog_path = || {
            // CFG-shape mirror of `[exec=a, when=b then=[exec=c]]`: op 0: Exec(a) — on_ok =
            // Continue(1), on_failed = Terminate op 1: predicate b — on_ok = Continue(2) (then),
            // on_failed = Escape (no-else branch elision) op 2: Exec(c) — on_ok = Escape, on_failed =
            // Terminate
            let mut builder = ProgramBuilder::new();
            let a = builder.emit(SpawnBody::Exec(ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/a")])],
                Duration::MAX,
            )));
            let after_a = builder.continue_to_next();
            builder.patch_on_ok(a, after_a).unwrap();
            builder.patch_on_failed(a, BranchTarget::Terminate).unwrap();
            let predicate = builder.emit(SpawnBody::Exec(ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/b")])],
                Duration::MAX,
            )));
            let after_predicate = builder.continue_to_next();
            builder.patch_on_ok(predicate, after_predicate).unwrap();
            builder.patch_on_failed(predicate, BranchTarget::Escape).unwrap();
            let c = builder.emit(SpawnBody::Exec(ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/c")])],
                Duration::MAX,
            )));
            builder.patch_on_ok(c, BranchTarget::Escape).unwrap();
            builder.patch_on_failed(c, BranchTarget::Terminate).unwrap();
            Arc::new(builder.build().unwrap())
        };

        // Path 1: B reaps Ok → C runs.
        {
            let mut harness = Harness::new(non_zero(4));
            harness.submit(per_file_effect(10, 1, prog_path(), Path::new("/")));
            let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
            assert_eq!(spawns0[0].argv, vec!["/bin/a".to_string()]);
            harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();
            let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
            assert_eq!(spawns1[1].argv, vec!["/bin/b".to_string()]);
            harness.spawner.complete(spawns1[1].pid, EffectOutcome::Ok).unwrap();
            let spawns2 = harness.wait_for_spawns(3, Duration::from_secs(1));
            assert_eq!(spawns2[2].argv, vec!["/bin/c".to_string()]);
            harness.spawner.complete(spawns2[2].pid, EffectOutcome::Ok).unwrap();
            let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
            assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
            harness.shutdown();
        }

        // Path 2: B reaps Failed → C is skipped, plan terminates Ok.
        {
            let mut harness = Harness::new(non_zero(4));
            harness.submit(per_file_effect(11, 1, prog_path(), Path::new("/")));
            let spawns0 = harness.wait_for_spawns(1, Duration::from_secs(1));
            harness.spawner.complete(spawns0[0].pid, EffectOutcome::Ok).unwrap();
            let spawns1 = harness.wait_for_spawns(2, Duration::from_secs(1));
            harness
                .spawner
                .complete(spawns1[1].pid, EffectOutcome::Failed(Termination::Exit { code: 1 }))
                .unwrap();
            // C must not spawn.
            thread::sleep(Duration::from_millis(50));
            assert_eq!(harness.spawner.spawns().len(), 2, "C must not run when predicate B fails");
            let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
            assert!(
                matches!(completions[0].outcome, EffectOutcome::Ok),
                "predicate Failed past plan end ⇒ Ok terminus; got {:?}",
                completions[0],
            );
            harness.shutdown();
        }
    }

    // ---------- pipe dispatch (Pipe body) ----------
    //
    // A single op with `SpawnBody::Pipe` spawns its N stages in one call, waited on as one job, each
    // stage with its own optional timer. These tests exercise the dispatcher wiring against the
    // testkit `MockSpawner`.

    /// Two-stage pipe with both stages Ok: aggregated outcome is Ok; the actuator emits exactly one
    /// `EffectComplete` (the engine's per-Effect accounting is unchanged under pipe vs single-exec).
    #[test]
    fn pipe_two_stages_both_ok_emits_single_ok_completion() {
        let program = pipe_program([["/bin/a"], ["/bin/b"]]);

        let mut harness = Harness::new(non_zero(4));
        harness.submit(per_file_effect(50, 1, program, Path::new("/")));
        // Both stages spawn at once.
        let spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
        assert_eq!(spawns.len(), 2);
        assert_eq!(spawns[0].argv, vec!["/bin/a".to_string()]);
        assert_eq!(spawns[1].argv, vec!["/bin/b".to_string()]);
        harness.spawner.complete(spawns[0].pid, EffectOutcome::Ok).unwrap();
        harness.spawner.complete(spawns[1].pid, EffectOutcome::Ok).unwrap();
        let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
        assert_eq!(completions.len(), 1, "exactly one EffectComplete per pipe");
        assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
        harness.shutdown();
    }

    /// Pipe followed by another action in the same program: pipe Ok ⇒ next action runs; pipe Failed
    /// ⇒ next action is skipped (stop-on-failure semantics, same as a plain Exec).
    #[test]
    fn pipe_followed_by_exec_runs_only_on_pipe_ok() {
        let pipe_stages: Arc<[ExecAction]> = Arc::from(vec![
            ExecAction::new([ArgTemplate::new([ArgPart::literal("/bin/a")])], Duration::MAX),
            ExecAction::new([ArgTemplate::new([ArgPart::literal("/bin/b")])], Duration::MAX),
        ]);
        let program = {
            let mut builder = ProgramBuilder::new();
            let pipe = builder.emit(SpawnBody::Pipe(
                MultiStage::new(pipe_stages).expect("test pipe has >=2 stages"),
            ));
            let after = builder.continue_to_next();
            builder.patch_on_ok(pipe, after).unwrap();
            builder.patch_on_failed(pipe, BranchTarget::Terminate).unwrap();
            let exec_after = builder.emit(SpawnBody::Exec(ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/after")])],
                Duration::MAX,
            )));
            builder.patch_on_ok(exec_after, BranchTarget::Escape).unwrap();
            builder.patch_on_failed(exec_after, BranchTarget::Terminate).unwrap();
            Arc::new(builder.build().unwrap())
        };

        // Path 1: pipe Ok → /bin/after runs.
        {
            let mut harness = Harness::new(non_zero(4));
            harness.submit(per_file_effect(53, 1, Arc::clone(&program), Path::new("/")));
            let pipe_spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
            harness.spawner.complete(pipe_spawns[0].pid, EffectOutcome::Ok).unwrap();
            harness.spawner.complete(pipe_spawns[1].pid, EffectOutcome::Ok).unwrap();
            let after_spawns = harness.wait_for_spawns(3, Duration::from_secs(1));
            assert_eq!(after_spawns[2].argv, vec!["/bin/after".to_string()]);
            harness.spawner.complete(after_spawns[2].pid, EffectOutcome::Ok).unwrap();
            let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
            assert!(matches!(completions[0].outcome, EffectOutcome::Ok));
            harness.shutdown();
        }

        // Path 2: pipe Failed → /bin/after must NOT run.
        {
            let mut harness = Harness::new(non_zero(4));
            harness.submit(per_file_effect(54, 1, program, Path::new("/")));
            let pipe_spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
            harness
                .spawner
                .complete(pipe_spawns[0].pid, EffectOutcome::Failed(Termination::Exit { code: 1 }))
                .unwrap();
            harness.spawner.complete(pipe_spawns[1].pid, EffectOutcome::Ok).unwrap();
            let completions = harness.wait_for_effect_completes(1, Duration::from_secs(1));
            assert!(matches!(completions[0].outcome, EffectOutcome::Failed(_)));
            // /bin/after must not have spawned. Recorded spawns = 2 (the two pipe stages); a third
            // would mean stop-on-fail broke for SpawnPipe.
            thread::sleep(Duration::from_millis(50));
            assert_eq!(
                harness.spawner.spawns().len(),
                2,
                "post-pipe SpawnExec must not run when pipe Failed",
            );
            harness.shutdown();
        }
    }

    /// Per-stage timeout: each stage of a pipe is timed by its own exec's deadline. Stage 1's timer
    /// fires at its deadline and signals SIGTERM, on stage 1's pid alone.
    #[test]
    fn pipe_stage_timeout_sigterms_unfinished_stage() {
        let timeout = Duration::from_millis(60);
        let stages: Arc<[ExecAction]> = Arc::from(vec![
            ExecAction::new([ArgTemplate::new([ArgPart::literal("/bin/a")])], Duration::MAX),
            ExecAction::new([ArgTemplate::new([ArgPart::literal("/bin/b")])], timeout),
        ]);
        let program = {
            let mut builder = ProgramBuilder::new();
            let pipe = builder
                .emit(SpawnBody::Pipe(MultiStage::new(stages).expect("test pipe has >=2 stages")));
            builder.patch_on_ok(pipe, BranchTarget::Escape).unwrap();
            builder.patch_on_failed(pipe, BranchTarget::Terminate).unwrap();
            Arc::new(builder.build().unwrap())
        };

        // A short stop grace, so the SIGKILL escalation also lands inside the test window if SIGTERM
        // doesn't take effect.
        let mut harness = Harness::over(SubprocessActuator {
            stop_grace: Duration::from_millis(20),
            ..actuator(non_zero(4))
        });
        harness.submit(per_file_effect(55, 1, program, Path::new("/")));
        let spawns = harness.wait_for_spawns(2, Duration::from_secs(1));
        let stage0_pid = spawns[0].pid;
        let stage1_pid = spawns[1].pid;

        // Wait for the per-stage timer to deliver SIGTERM to stage 1.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let signals = harness.spawner.signals();
            if signals.contains(&SignalRecord::Term(stage1_pid)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected SIGTERM from per-stage timer on stage 1; signals={signals:?}",
            );
            thread::sleep(Duration::from_millis(5));
        }
        // Stage 0's deadline is far off, so nothing has signalled it yet. This runs before stage 1
        // completes: once stage 1 has failed, stage 0 is upstream of a failure and is stopped.
        let signals = harness.spawner.signals();
        assert!(
            !signals.contains(&SignalRecord::Term(stage0_pid)),
            "stage 0, its deadline far off, must not receive timer-driven SIGTERM",
        );

        // Complete both stages so the pipe's wait ends: stage 1 as its timeout's SIGTERM ends it,
        // then stage 0, which the mock leaves running after the SIGTERM stage 1's failure sends it.
        harness
            .spawner
            .complete(stage1_pid, EffectOutcome::Failed(Termination::Signal { signal: 15 }))
            .unwrap();
        harness.spawner.complete(stage0_pid, EffectOutcome::Ok).unwrap();
        harness.wait_for_effect_completes(1, Duration::from_secs(2));
        harness.shutdown();
    }
}
