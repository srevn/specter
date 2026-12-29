//! The two halves of the driver's loop: a wait for what brings the thread back
//! ([`EngineDriver::wait`]), and a tick ([`EngineDriver::tick`]), which reads every source, whichever
//! ended the wait, steps the engine through what they held, and does what is asked.

use super::reactor::{Interest, Wake};
use super::{EngineDriver, Stop, now};
use specter_engine::Input;
use specter_sensor::{FsWatcher, Prober};
use std::io;
use std::ops::ControlFlow;
use std::os::fd::AsFd;

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Wait until something brings the thread back: a signal, the watcher, what the engine is due
    /// at, the listener or a client, each asked as the wait begins. An actor's message does by
    /// itself.
    ///
    /// What is waited for here is what [`Self::tick`] reads. A source it did not read would end every
    /// wait; one it reads that is not named here is heard only as something else ends one.
    pub(super) fn wait(&mut self) -> io::Result<()> {
        let signal = Wake::Ready(self.signals.as_fd(), Interest::READABLE);
        let wakes = [signal, self.watcher.waits_for()]
            .into_iter()
            .chain(self.engine.next_due().map(Wake::Due))
            .chain(self.hub.waits_for());
        self.reactor.wait(wakes)
    }

    /// Read every source; step what came and what has fallen due, in the order [`Input`] gives; then
    /// do what is asked, by a signal and by a client. `Break` once the actuator has ended, with
    /// whether the stop was asked: the daemon ends.
    ///
    /// # Errors
    ///
    /// The watcher's drain's.
    pub(super) fn tick(&mut self) -> io::Result<ControlFlow<Stop>> {
        // In the reverse of the order they are stepped in. Read in that order, what came between
        // two reads would be stepped a tick behind what came after it.
        let completions = self.completions.read();
        let answers = self.answers.read();
        let events = self.watcher.drain()?;
        // Once, so that one time tells a run, its line and a reload; and after the drain, or a window
        // would be counted from before the write that opened it.
        let now = now();

        self.step(Input::WatcherEvents(events), now);
        // Let go once a stop has begun: a run starts on an answer alone, and the actuator starts
        // none. The rest is stepped still, for what falls due, left due, would end each wait at once.
        if !self.is_stopping() {
            for answer in answers {
                self.step(Input::ProbeResponse(answer), now);
            }
        }
        for completion in completions {
            self.step(Input::EffectComplete(completion), now);
        }
        self.step(Input::Due, now);

        for signal in self.signals.read() {
            self.dispatch_signal(signal, now);
        }
        // Behind the signals: a client is told the engine as the tick's own steps left it, a reload's
        // among them.
        self.serve_clients(now);

        // Behind the clients, so that the tick that ends the daemon is to them one like any other:
        // a stream is sent the lines of the runs the stop ended, and a request that is due is
        // answered. The stop is the one asked for where a termination began it; an end with none is
        // said here.
        if self.completions.is_closed() {
            if self.is_stopping() {
                return Ok(ControlFlow::Break(Stop::Asked));
            }
            tracing::error!("the actuator ended unasked; shutting down");
            return Ok(ControlFlow::Break(Stop::Unasked));
        }

        Ok(ControlFlow::Continue(()))
    }
}
