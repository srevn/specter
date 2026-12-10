//! The actuator end to end, with real subprocesses: each module submits Effects to a
//! `SubprocessActuator` as the bin runs it and reads the completions it sends the engine.

mod atomicity;
mod concurrency;
mod env;
mod failures;
mod pipe;
mod shutdown;

use crossbeam::channel::{Receiver, RecvTimeoutError, Sender, bounded, never, unbounded};
use specter_actuator::testkit::EngineIn;
use specter_actuator::{RunWiring, SubprocessActuator};
use specter_core::{Effect, EffectCompletion};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Process-wide monotonic correlation counter for tests. Production correlations come from the
/// engine; tests need their own unique stream so parallel tests within one binary don't collide on
/// the actuator's `(pid, correlation)`-keyed tmp file path.
static NEXT_CORRELATION: AtomicU64 = AtomicU64::new(0xdead_0000);

fn next_correlation() -> u64 {
    NEXT_CORRELATION.fetch_add(1, Ordering::SeqCst)
}

struct Harness {
    effects_tx: Sender<Effect>,
    shutdown_tx: Sender<()>,
    engine_in: Receiver<EffectCompletion>,
    join: Option<thread::JoinHandle<()>>,
}

impl Harness {
    fn new(concurrency: NonZeroUsize) -> Self {
        let (effects_tx, effects_rx) = unbounded::<Effect>();
        let (shutdown_tx, shutdown_rx) = bounded::<()>(1);
        // No test stops the actuator hard: its hard stop is `never()`, not a channel whose sender
        // is dropped, which `run` reads as a hard stop. So the pulse that ends one has no reader.
        let (hard_shutdown_done_tx, _) = bounded::<()>(1);
        let (engine_tx, engine_rx) = unbounded();
        let engine_in = EngineIn(engine_tx);
        let join = thread::Builder::new()
            .name("test-actuator-controller".into())
            .spawn(move || {
                let actuator = SubprocessActuator::new(concurrency, None);
                actuator.run(
                    RunWiring {
                        effects_rx,
                        shutdown_rx,
                        hard_shutdown_rx: never(),
                        hard_shutdown_done_tx,
                    },
                    &engine_in,
                );
            })
            .expect("spawn controller");
        Self { effects_tx, shutdown_tx, engine_in: engine_rx, join: Some(join) }
    }

    fn submit(&self, effect: Effect) {
        self.effects_tx.send(effect).expect("submit");
    }

    fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(());
        if let Some(handle) = self.join.take() {
            handle.join().expect("controller join");
        }
    }

    fn wait_for_effect_completes(&self, count: usize, duration: Duration) -> Vec<EffectCompletion> {
        let deadline = Instant::now() + duration;
        let mut received = Vec::new();
        while received.len() < count {
            match self.engine_in.recv_deadline(deadline) {
                Ok(completion) => received.push(completion),
                Err(RecvTimeoutError::Timeout) => {
                    panic!("expected {count} EffectCompletes; saw {}", received.len())
                }
                Err(RecvTimeoutError::Disconnected) => break,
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
