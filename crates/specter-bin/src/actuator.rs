//! Driver-actuator channel topology.
//!
//! The driver thread owns what it waits for directly, so cross-thread coordination is limited to
//! the two seams where blocking syscalls cannot collapse onto it: the engine ↔ actuator seam (this
//! module — the actuator's threads spawn subprocesses and wait on `waitpid`) and the engine ↔ prober
//! seam (the prober pool's workers block on `lstat` / `readdir` during the directory walk). Each
//! seam's answers come over a channel that ends the driver's wait
//! ([`crate::driver::Reactor::channel`]).
//!
//! Two channel-bundle types pair through one [`ActuatorIO::pair`] call:
//!
//! - [`ActuatorIO`] — driver-side handles. Lives on [`crate::driver::EngineDriver`] for the daemon's
//!   lifetime; [`crate::driver::EngineDriver::dispatch_signal`] pulses `shutdown_actuator_tx` /
//!   `hard_shutdown_actuator_tx` and waits on `hard_shutdown_done_rx`. `effects_tx` carries every
//!   emitted [`Effect`].
//! - [`RunWiring`] — actuator-thread handles. Owned by the actuator's
//!   [`specter_actuator::SubprocessActuator::run`] for the lifetime of the call. There is no bin-side
//!   mirror name: the actuator's own contract is the one struct that crosses the seam.
//!
//! The completions' sink is NOT in either struct: it is the actuator's
//! [`specter_actuator::EffectCompletionSender`], passed alongside the [`RunWiring`] into the
//! actuator-thread spawn. Prober traffic does NOT live here.
//!
//! # Capacities
//!
//! - `effects_tx` has **no bound**: every Effect a step emits reaches the actuator, a per-file fire
//!   over thousands of files whole. The step that emitted them already holds them all, so a bound
//!   would buy no memory, only an Effect dropped; the driver's
//!   [`crate::driver::EngineDriver::forward`] sends, and `Disconnected` is terminal.
//! - **Shutdown legs** are `bounded(1)` — coalesces redundant pulses at the kernel queue layer; the
//!   consumer drains via `try_recv` before the next pulse can land.

use crossbeam::channel::{Receiver, Sender, bounded, unbounded};
use specter_actuator::RunWiring;
use specter_core::Effect;

/// Driver-side actuator-coordination channel bundle.
///
/// Holds the four channel halves the driver thread uses to talk to the actuator: the effects pipe
/// and the three shutdown-handshake legs (soft pulse, hard pulse, confirm-receive). Constructed by
/// [`Self::pair`] paired with [`RunWiring`].
#[derive(Debug)]
#[must_use]
pub(crate) struct ActuatorIO {
    /// Effects pipe. The driver dispatches every emitted [`Effect`] here; the actuator's controller
    /// drains it via `select!` against its shutdown legs. Unbounded — see the module rustdoc.
    pub effects_tx: Sender<Effect>,
    /// Soft-shutdown pulse. The driver pulses once on the first SIGINT / SIGTERM observation; the
    /// actuator's controller drains this to enter its graceful-stop arm (SIGTERM-then-wait fanout
    /// with a grace window).
    pub shutdown_actuator_tx: Sender<()>,
    /// Hard-shutdown pulse. The driver pulses on the second SIGINT / SIGTERM within
    /// [`crate::signals::HARD_EXIT_WINDOW`]. The actuator's controller pre-empts its grace window
    /// and runs SIGKILL fanout against every running child.
    pub hard_shutdown_actuator_tx: Sender<()>,
    /// Hard-shutdown confirmation receiver. The actuator pulses once after SIGKILL fanout completes.
    /// The driver's hard-exit path waits on this (bounded by
    /// [`crate::signals::HARD_SHUTDOWN_CONFIRM_TIMEOUT`]) before calling [`std::process::exit`] so
    /// the parent doesn't abort while children are still being signaled.
    pub hard_shutdown_done_rx: Receiver<()>,
}

impl ActuatorIO {
    /// Allocate the four channel pairs and distribute halves into the driver-side ([`ActuatorIO`])
    /// and the actuator's owned [`RunWiring`] in one move.
    pub(crate) fn pair() -> (Self, RunWiring) {
        let (effects_tx, effects_rx) = unbounded::<Effect>();
        let (shutdown_actuator_tx, shutdown_rx) = bounded::<()>(1);
        let (hard_shutdown_actuator_tx, hard_shutdown_rx) = bounded::<()>(1);
        let (hard_shutdown_done_tx, hard_shutdown_done_rx) = bounded::<()>(1);
        (
            Self {
                effects_tx,
                shutdown_actuator_tx,
                hard_shutdown_actuator_tx,
                hard_shutdown_done_rx,
            },
            RunWiring { effects_rx, shutdown_rx, hard_shutdown_rx, hard_shutdown_done_tx },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossbeam::channel::TrySendError;

    /// All three shutdown legs are `bounded(1)` — redundant pulses coalesce at the channel layer. A
    /// second `try_send` on a pending slot returns `Full` rather than queueing.
    #[test]
    fn pair_creates_bounded_shutdown_legs_at_1() {
        let (io, _wiring) = ActuatorIO::pair();
        io.shutdown_actuator_tx.try_send(()).expect("first slot fits");
        assert!(matches!(io.shutdown_actuator_tx.try_send(()), Err(TrySendError::Full(()))));

        io.hard_shutdown_actuator_tx.try_send(()).expect("first slot fits");
        assert!(matches!(io.hard_shutdown_actuator_tx.try_send(()), Err(TrySendError::Full(()))));
    }

    /// The actuator-side `hard_shutdown_done_tx` pulse reaches the driver-side
    /// `hard_shutdown_done_rx`. Pins the confirmation edge the hard-exit path relies on.
    #[test]
    fn pair_routes_hard_shutdown_confirmation() {
        let (io, wiring) = ActuatorIO::pair();
        wiring.hard_shutdown_done_tx.try_send(()).expect("actuator can pulse the confirm leg");
        assert!(io.hard_shutdown_done_rx.try_recv().is_ok());
    }
}
