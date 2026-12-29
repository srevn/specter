//! The driver's ends of the actuator's channels ([`ActuatorIO`]), made beside the actuator's own
//! ([`RunWiring`]). What the actuator answers comes back over a channel that wakes the driver
//! ([`crate::driver::Reactor::channel`]).

use crossbeam::channel::{Sender, bounded, unbounded};
use specter_actuator::RunWiring;
use specter_core::Effect;

/// What the driver tells the actuator: what to run, to stop, and to kill what still runs.
#[derive(Debug)]
#[must_use]
pub(crate) struct ActuatorIO {
    /// It has no bound: the step that hands its Effects on holds them all already, so one would spare
    /// no memory, and only drop an Effect.
    pub(crate) effects: Sender<Effect>,
    pub(crate) stop: Sender<()>,
    pub(crate) kill: Sender<()>,
}

impl ActuatorIO {
    /// Both ends of each channel.
    pub(crate) fn pair() -> (Self, RunWiring) {
        let (effects, effects_rx) = unbounded();
        // Each is told once: its send finds room, or an actuator that has gone.
        let (stop, stop_rx) = bounded(1);
        let (kill, kill_rx) = bounded(1);
        (Self { effects, stop, kill }, RunWiring { effects_rx, stop_rx, kill_rx })
    }
}
