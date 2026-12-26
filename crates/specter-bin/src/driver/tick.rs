//! One pass through the driver's drain order — the load-bearing single-iteration body, and the module
//! new inbound-path work lands in.
//!
//! [`EngineDriver::tick`] consults the [`super::Reactor`] for the multi-source mio poll, then drains
//! the partitioned [`super::reactor::DrainedTick`] in canonical order: listener accept → sensor
//! inputs → what is due → signals → effect completions → actuator-gone gate → the clients. `reload`
//! itself lives in [`super::reload`]; downstream dispatch, and the config file's own watch's run,
//! in [`super::forward`]; IPC dispatch in [`super::ipc`].
//!
//! # The clients come last
//!
//! What a client is answered is the engine as this tick's own steps left it: `status.watch_active`
//! counts a burst that one of them began, and none that one ended. And what the steps said to a
//! stream leaves with the responses, in one write a client.
//!
//! # Drain order rationale
//!
//! - **Every note queued before a completion or a probe answer was taken is stepped before it.**
//!   The reactor reads the watcher after the channels in every poll, ready or not
//!   ([`super::Reactor::poll_and_drain`]), and this tick steps fs events before probe answers and
//!   completions. A command's notes are queued by the time its process can be reaped, so its own
//!   writes and the pool's unlink of its diff file are stepped before its completion, as the run's;
//!   a write made during a walk is stepped before the walk's answer; and an overflow reseeds before
//!   it, the reseed's read taking the place of the walk's. No order places three things: another
//!   program's change between the command's exit and the driver taking its completion, stepped before
//!   the completion and so taken for the run's; on inotify, a close-after-write raised at the last
//!   close, by whoever holds the descriptor; and a writer the command left behind.
//! - **What is due AFTER the sensor's inputs.** A walk's answer meets its burst's deadline armed
//!   though the deadline fell before the tick: the walk read before it fell, so an answer that finds
//!   its window open rests the burst, and the deadline's own closing read is the last.
//! - **Signal dispatch AFTER what is due.** A SIGHUP arriving as a burst falls due reloads after
//!   what fell takes effect: the reload's apply runs on the same tick, *after* the due step's
//!   emission, and waits on that one step alone.
//!
//! # Disconnect policy
//!
//! The kernel-side inputs (watcher, signal pipe, waker, channel receivers) are owned directly by
//! the Reactor; the listener and per-conn streams are owned by the Hub. Both live on this thread —
//! there is no upstream sender that can disconnect. The two wake'd channels (`prober_response_rx`,
//! `effect_complete_rx`) and the outbound `effects_tx` are the only producer-driven seams.
//!
//! - **`effect_complete_rx` Disconnected** is the load-bearing actuator-gone signal. The actuator
//!   thread owns a [`super::WakingSink`], whose drop closes the channel BEFORE pulsing the wake edge
//!   (the close-then-wake symmetry of the send-then-wake protocol). The Reactor's drain surfaces
//!   the Disconnected as [`super::reactor::DrainedTick::actuator_gone`], and the tick stops there:
//!   [`super::Stop::Asked`] where a termination began the stop, [`super::Stop::Unasked`] where none
//!   did. A clean actuator exit (its `run` returned) and a crash (a panic unwound the closure)
//!   converge on this one path.
//! - **`prober_response_rx` Disconnected** is benign — the prober's workers hold the channel's sink
//!   for as long as the driver holds the prober. The drain absorbs the variant silently.
//! - **`effects_tx`'s `Disconnected`** in [`super::EngineDriver::forward`] is the same end met by a
//!   send, once the actuator's run is over and before its sink drops: the step's later Effects go
//!   unsent, its lines are said, and the tick goes on to the gate above, this one or the next.

use super::{EngineDriver, Stop};
use specter_engine::Input;
use specter_sensor::{FsWatcher, Prober};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// One pass through the drain order. `Break` where the reactor fails, or where step 4b reads
    /// the actuator's end, with whether the stop was asked: the daemon ends.
    pub(super) fn tick(&mut self) -> ControlFlow<Stop> {
        let now = Instant::now();

        // Compute the block-until timeout. `None` blocks forever (mio honors `None` directly);
        // `Some(ZERO)` polls once non-blockingly so the next iteration's drains run without a
        // spurious wait.
        let timeout = self.block_timeout(now);

        // Block on mio + drain every ready static Source non-blockingly. `poll_and_drain` partitions
        // the ready set into per-source buckets on [`super::reactor::DrainedTick`]; the listener's
        // readiness surfaces as a bool flag (the accept itself runs through
        // [`super::Hub::drain_accept`] below).
        let drained = match self.reactor.poll_and_drain(timeout) {
            Ok(d) => d,
            Err(error) => {
                tracing::error!(?error, "the reactor failed; shutting down");
                return ControlFlow::Break(Stop::Unasked);
            }
        };
        // Refresh `now` after the block — `poll_and_drain` may have waited up to `timeout`, and every
        // step downstream is taken at this value.
        let now = Instant::now();

        // 0. The listener — first, so that a client whose request came with it is answered in this
        //    very tick (5). Read again once a pause it took has passed.
        if drained.listener_ready || self.ipc.paused_until().is_some_and(|until| until <= now) {
            self.ipc.drain_accept(now);
        }

        // 1. Sensor inputs — the watcher's drain whole, one step, then each walk's answer. Once a
        //    stop has begun the answers are let go: a run starts on one alone, and the actuator
        //    starts none. The rest is stepped still: what falls due (2), left due, would have each
        //    poll wait for nothing.
        self.step(Input::WatcherEvents(drained.watcher_events), now);
        if self.first_termination.is_none() {
            for response in drained.probe_responses {
                self.step(Input::ProbeResponse(response), now);
            }
        }

        // 2. What is due — one step takes every burst due at `now`, in the order it fell.
        if self.engine.next_due().is_some_and(|at| at <= now) {
            self.step(Input::Due, now);
        }

        // 3. Signals.
        for signal in drained.signals {
            self.dispatch_signal(signal, now);
        }

        // 4. Effect completions — already drained off the TOKEN_WAKER arm into
        //    `drained.effect_completions`.
        for completion in drained.effect_completions {
            self.step(Input::EffectComplete(completion), now);
        }

        // 4b. Actuator-gone signal. The drain above set `drained.actuator_gone` iff
        // `effect_complete_rx` observed Disconnected (the actuator thread's sink dropped, closing
        // its channel). The check sits AFTER the completion drain so any in-flight completions queued
        // ahead of the disconnect still flow through `engine.step` — losing those would orphan
        // post-fire transitions on the way out. The stop is the one asked for where a termination
        // began it; an end with none is said here. The hard-exit handshake stays installed up to
        // and through this point because the SignalPipe lives on the Reactor lives on this driver —
        // the second-SIGINT escalation reaches `resolve_signal`'s HardExit arm naturally.
        if drained.actuator_gone {
            if self.first_termination.is_some() {
                return ControlFlow::Break(Stop::Asked);
            }
            tracing::error!("the actuator ended unasked; shutting down");
            return ControlFlow::Break(Stop::Unasked);
        }

        // 5. The clients: the next request of each answered, then what is queued for each written.
        self.serve_clients(now);

        ControlFlow::Continue(())
    }

    /// Compute the block-until duration handed to [`super::Reactor::poll_and_drain`].
    ///
    /// Two cases:
    /// - **No deadline armed**: `None` — mio blocks until any Source readies.
    /// - **Deadline armed (what the engine and the hub are next due at, a drain the watcher is
    ///   due)**: the `min` of the active deadlines, clamped to a non-negative duration from `now`.
    ///   `saturating_duration_since` returns `ZERO` if the deadline already elapsed — the next poll
    ///   is non-blocking, and the body's drain pass acts on it immediately.
    pub(super) fn block_timeout(&self, now: Instant) -> Option<Duration> {
        [self.engine.next_due(), self.ipc.next_due(now), self.reactor.watcher_due(now)]
            .into_iter()
            .flatten()
            .min()
            .map(|d| d.saturating_duration_since(now))
    }
}
