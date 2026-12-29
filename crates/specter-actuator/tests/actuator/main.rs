//! The actuator end to end, with real subprocesses: each module submits Effects to a
//! `SubprocessActuator` as the bin runs it and reads the completions it sends the engine.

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
use std::thread;
use std::time::{Duration, Instant};

struct Harness {
    effects_tx: Sender<Effect>,
    stop_tx: Sender<()>,
    completions: Receiver<EffectCompletion>,
    join: Option<thread::JoinHandle<()>>,
}

impl Harness {
    fn new(concurrency: NonZeroUsize) -> Self {
        let (effects_tx, effects_rx) = unbounded::<Effect>();
        let (stop_tx, stop_rx) = bounded::<()>(1);
        let (tx, completions) = unbounded();
        let sink = EngineIn(tx);
        let join = thread::Builder::new()
            .name("test-actuator-controller".into())
            .spawn(move || {
                let actuator = SubprocessActuator::new(concurrency, None);
                // No test has it kill: `never()`, where a channel whose sender is dropped would.
                let wiring = RunWiring { effects_rx, stop_rx, kill_rx: never() };
                actuator.run(wiring, &sink);
            })
            .expect("spawn controller");
        Self { effects_tx, stop_tx, completions, join: Some(join) }
    }

    fn submit(&self, effect: Effect) {
        self.effects_tx.send(effect).expect("submit");
    }

    fn shutdown(&mut self) {
        let _ = self.stop_tx.send(());
        if let Some(handle) = self.join.take() {
            handle.join().expect("controller join");
        }
    }

    fn wait_for_effect_completes(&self, count: usize, duration: Duration) -> Vec<EffectCompletion> {
        let deadline = Instant::now() + duration;
        let mut received = Vec::new();
        while received.len() < count {
            match self.completions.recv_deadline(deadline) {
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
