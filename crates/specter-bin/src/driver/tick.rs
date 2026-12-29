//! What the driver's thread waits for ([`EngineDriver::wait`]), and one pass through its drain order
//! ([`EngineDriver::tick`]): every source read, whichever ended the wait, the engine stepped through
//! what they held, and the clients served. New inbound-path work lands here.
//!
//! # The clients come last
//!
//! What a client is answered is the engine as this tick's own steps left it: `status.watch_active`
//! counts a burst that one of them began, and none that one ended. And what the steps said to a
//! stream leaves with the responses, in one write a client.
//!
//! The gate comes after them, so the tick that ends the daemon is to its clients one like any other:
//! a stream is sent the lines of the runs the stop ended, and a request that is due is answered.
//!
//! # Drain order rationale
//!
//! - **Every note queued before a completion or a probe answer was taken is stepped before it**:
//!   the watcher is read after the channels, and its events are stepped before what those held. A
//!   command's notes are queued by the time its process can be reaped, so its own writes are stepped
//!   before its completion, and the pool's unlink of a run's diff file before the run's last, as
//!   the run's; a write made during a walk is stepped before the walk's answer; and an overflow
//!   reseeds before it, the reseed's read taking the place of the walk's. No order places three
//!   things: another program's change between the command's exit and the driver taking its
//!   completion, stepped before the completion and so taken for the run's; on inotify, a
//!   close-after-write raised at the last close, by whoever holds the descriptor; and a writer the
//!   command left behind.
//! - **What is due AFTER the sensor's inputs.** A walk's answer meets its burst's deadline armed
//!   though the deadline fell before the tick: the walk read before it fell, so an answer that finds
//!   its window open rests the burst, and the deadline's own closing read is the last.
//! - **Signal dispatch AFTER what is due.** A SIGHUP arriving as a burst falls due reloads after
//!   what fell takes effect: the reload's apply runs on the same tick, *after* the due step's
//!   emission, and waits on that one step alone.
//!
//! # Disconnect policy
//!
//! - **The completions' sink gone** is the actuator's end
//!   ([`super::reactor::WakingSource::is_closed`]): its thread owns the sink, so a clean exit and a
//!   panic's unwind both drop it. The tick stops by it: [`Stop::Asked`] where a termination began
//!   the stop, [`Stop::Unasked`] where none did.
//! - **The answers' sink** is there for as long as the driver holds the prober, whose workers share
//!   it.
//! - **`effects_tx`'s `Disconnected`** in [`EngineDriver::forward`] is the actuator's end met by a
//!   send, once its run is over and before its sink drops: the step's later Effects go unsent, its
//!   lines are said, and the tick goes on to the gate above, this one or the next.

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

    /// One pass through the drain order. `Break` where step 6 finds the actuator ended, with whether
    /// the stop was asked: the daemon ends.
    ///
    /// # Errors
    ///
    /// The watcher's drain's.
    pub(super) fn tick(&mut self) -> io::Result<ControlFlow<Stop>> {
        // The watcher after the channels: read any earlier, a write queued in between would be
        // stepped after the completion it preceded.
        let answers = self.answers.read();
        let completions = self.completions.read();
        let events = self.watcher.drain()?;
        // Once, so that one time tells a run, its line and a reload; and after the drain, or a window
        // would be counted from before the write that opened it.
        let now = now();

        // 1. Sensor inputs — the watcher's drain whole, one step, then each walk's answer. Once a
        //    stop has begun the answers are let go: a run starts on one alone, and the actuator
        //    starts none. The rest is stepped still: what falls due (2), left due, would have each
        //    wait end at once.
        self.step(Input::WatcherEvents(events), now);
        if !self.is_stopping() {
            for answer in answers {
                self.step(Input::ProbeResponse(answer), now);
            }
        }

        // 2. What is due — one step takes every burst due at `now`, in the order it fell.
        if self.engine.next_due().is_some_and(|at| at <= now.instant) {
            self.step(Input::Due, now);
        }

        // 3. Signals.
        for signal in self.signals.read() {
            self.dispatch_signal(signal, now);
        }

        // 4. Effect completions.
        for completion in completions {
            self.step(Input::EffectComplete(completion), now);
        }

        // 5. The clients.
        self.serve_clients(now);

        // 6. The actuator's end, behind the completions queued ahead of it, what they said sent.
        //    The stop is the one asked for where a termination began it; an end with none is said
        //    here.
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
