//! [`Reactor`] — owner of the mio [`Poll`] surface and every kernel-driven
//! [`Source`](mio::event::Source) the driver reacts to that is not an IPC connection.
//!
//! Constructed once by `App::run`; owned by [`super::EngineDriver`] for the rest of the daemon's
//! lifetime. Holds the Poll, every static fd source (watcher, config-watcher, signal pipe), the
//! cross-thread channel receivers, and the canonical `Arc<mio::Waker>` (held as the `waker` field)
//! the prober + actuator wake-bearing senders clone via [`Reactor::wake_handle`]. The IPC listener
//! and per-conn map live on [`super::Hub`], which registers against a [`Registry::try_clone()`]
//! handle minted through [`Reactor::registry_clone`]; both halves share the same underlying selector.
//!
//! # Drop order
//!
//! Field order on [`Reactor`] is the drop order, and the explicit [`Drop`] impl below performs
//! `Registry::deregister` for every static [`Source`](mio::event::Source) BEFORE the field-order
//! drop reaches their owning fields. The discipline:
//!
//! 1. **`Drop::drop` runs first** — explicit `deregister` for the watcher fd (where its pace has
//!    not taken it out of the poll), the config-watcher fd (when present), and the signal pipe fd.
//!    Errors are best-effort (`NotFound` is benign on an already-closed fd). The deregisters use
//!    the Poll's own registry, which is still live at this point.
//! 2. **`signals`** drops — closes the [`SignalPipe`]'s read end and unregisters our handler chain
//!    entries from `signal_hook_registry`. The registry's static handler table itself is
//!    process-global and is not torn down by the unregister — other deliveries (e.g. test rigs
//!    holding their own [`SignalPipe`]) are unaffected.
//! 3. **`config_watcher`** drops (if present) — closes the kqueue / inotify fd that the config-side
//!    watcher held.
//! 4. **`watcher`** drops — closes the kqueue / inotify fd.
//! 5. **`events`** and **`watcher_wake`** drop — plain values; no resource implications.
//! 6. **`waker`** drops — releases the Reactor's `Arc<mio::Waker>` reference. Any external clones
//!    still held in [`WakingSink`](crate::driver::WakingSink)s contribute the remaining refcount;
//!    the underlying [`mio::Waker`] closes when the last clone drops. Placed BEFORE `poll` in field
//!    order so the refcount decrement happens while the selector is still alive — matching mio's
//!    "Source dies before Selector" lifecycle convention.
//! 7. **`poll`** drops — the underlying selector loses one Arc-reference. The [`super::Hub`] has
//!    already dropped (field order on [`super::EngineDriver`] puts `ipc` before `reactor`), so its
//!    [`Registry::try_clone()`] handle has released its Arc-reference too. The selector closes here
//!    as the last reference dies.
//! 8. **`prober_response_rx` / `effect_complete_rx`** drop together with the surrounding struct —
//!    pure crossbeam `Receiver` drops, which signal `Disconnected` to the paired senders (the prober
//!    pool's worker threads, the actuator's controller thread). Those threads exit their loops on
//!    the next observed `Disconnected`, so Reactor drop is the structural shutdown signal for both.
//!
//! The Reactor anchors the canonical `Arc<mio::Waker>` via its `waker` field;
//! [`Reactor::wake_handle`] emits clones for external senders. Late `wake()` calls against a
//! torn-down Poll are silent no-ops (mio's documented contract).
//!
//! # Lifetime anchoring
//!
//! Every kernel-fd source registered against this Poll has its Rust-side ownership structurally
//! bounded below by this Reactor's lifetime. The watcher, config-watcher, signal pipe, and the Waker
//! are direct fields; the Hub's listener and per-conn streams are downstream via the
//! [`EngineDriver`](super::EngineDriver) field order. No external consumer needs to track an fd's
//! lifetime to reason about whether the kernel state is still observable — if the Reactor exists,
//! the kernel state is intact.
//!
//! The `waker` field is the structural cap on the "Waker lifetime ≥ Poll lifetime" invariant mio's
//! rustdoc requires (`mio-1.2.0/src/waker.rs:16-17`). Linux exposes the contract: `mio::Waker` is
//! an [`OwnedFd`](std::os::fd::OwnedFd) wrapping the eventfd, and closing it auto-removes the fd
//! from epoll's interest AND ready lists — a Drop-fired `wake()` against the last Arc clone would
//! be stranded. macOS satisfies the contract incidentally: the `NOTE_TRIGGER` event is queued on
//! the kqueue's own state, so the Waker's selector-clone close does not lose the pending trigger.
//! The Reactor's anchor closes the platform divergence — no permutation of external
//! [`WakingSink`](crate::driver::WakingSink) drop orderings can take the Arc refcount to 0 while
//! `Poll` is alive, so a Drop-fired wake always reaches the next `poll.poll()` call.

use crate::driver::WakeHandle;
use crossbeam::channel::Receiver;
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Registry, Token};
use specter_core::{EffectCompletion, ProbeResponse};
use specter_sensor::{
    ConfigWatcher, DefaultConfigWatcher, DefaultWatcher, FsWatcher, WatcherEvent,
};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

use crate::signals::SignalPipe;

/// Static token assignments for the always-present Sources. Per-conn tokens (allocated on
/// [`super::Hub`]) start at [`super::ipc::hub::TOKEN_CONN_BASE`]; the gap between `0..=4` (static)
/// and `0x100..` (per-conn) makes the dispatch arm `token if token.0 >= TOKEN_CONN_BASE` an
/// unambiguous catch-all without colliding with the static set.
pub(super) const TOKEN_WATCHER: Token = Token(0);
pub(super) const TOKEN_CONFIG_WATCHER: Token = Token(1);
pub(super) const TOKEN_SIGNAL: Token = Token(2);
pub(super) const TOKEN_WAKER: Token = Token(3);
/// Listener token. Defined here alongside the other static tokens so the dispatch loop's arm set is
/// grep-able to one file; consumed by [`super::Hub::new`] for the listener registration.
pub(super) const TOKEN_LISTENER: Token = Token(4);

/// Owner of the mio reactor surface for kernel-driven, non-IPC sources. See module rustdoc for the
/// drop-order discipline the field order + explicit [`Drop`] impl encode.
///
/// Generic over `W: FsWatcher` so tests can substitute the sensor crate's
/// `specter_sensor::testkit::MockFsWatcher` (whose `UnixStream::pair()` readiness substrate lets
/// reactor-integration tests run against a real `mio::Poll` for free). Production uses the platform
/// [`DefaultWatcher`] — the type parameter's default keeps app.rs free of `<DefaultWatcher>`
/// boilerplate.
///
/// [`FsWatcher`] already requires `Send + AsFd`, so the bound is minimal — the trait carries the
/// `AsFd` surface every register call needs and the Send required to construct on one thread and
/// move onto the driver thread.
pub(crate) struct Reactor<W: FsWatcher = DefaultWatcher> {
    /// The signal pipeline's reactor-visible surface. Owns the read end of the signal-hook pipe that
    /// the `sa_sigaction` handlers write to. The handlers stay installed for the life of this value;
    /// drop unregisters our chain entries from `signal_hook_registry`.
    signals: SignalPipe,
    /// Optional config watcher — absent under `--no-config-watch` (then `None`) or on watcher-init
    /// failure (then logged + `None`). When present, registered against the Poll registry at
    /// construction; [`Self::poll_and_drain`] dispatches via [`Self::drain_config_watcher`].
    config_watcher: Option<DefaultConfigWatcher>,
    /// The kqueue / inotify watcher (or a `MockFsWatcher` in tests). Always present (its init failure
    /// is a startup-fatal `ExitCode::from(1)` upstream of Reactor construction).
    watcher: W,
    /// Pre-allocated event buffer. Owned on Reactor so the per-tick `poll` call reuses the
    /// allocation. `Events::with_capacity(64)` covers the steady-state burst (≤5 static sources +
    /// ≤8 IPC conns × 2 directions); the kernel coalesces ready edges so the worst case is bounded.
    events: Events,
    /// Whether the watcher's descriptor is in the poll, or out of it while the watcher is busy.
    watcher_wake: WatcherWake,
    /// Anchored [`WakeHandle`] — the Reactor IS the canonical owner; external wake-bearing sinks
    /// receive clones via [`Self::wake_handle`]. Carries one live `Arc<mio::Waker>` reference for
    /// the Reactor's lifetime, so no permutation of external [`super::WakingSink`] drops can take
    /// the refcount to 0 while [`Poll`] is alive. See the module rustdoc's "Lifetime anchoring"
    /// section for the cross-platform rationale.
    ///
    /// Field order places `waker` BEFORE `poll`: on Reactor drop the Arc-refcount decrement happens
    /// while the selector is still alive, matching mio's "Source dies before Selector" lifecycle
    /// convention.
    waker: WakeHandle,
    /// The mio reactor. Drops last (after the explicit [`Drop`] runs its deregisters) so registered
    /// Sources can finalize their fd close ahead of the underlying selector's invalidation.
    poll: Poll,
    /// Receiver for the prober pool's wake'd channel. Drained on the `TOKEN_WAKER` arm.
    prober_response_rx: Receiver<ProbeResponse>,
    /// Receiver for the actuator's wake'd channel. Drained on the `TOKEN_WAKER` arm.
    effect_complete_rx: Receiver<EffectCompletion>,
}

/// What ends a poll for the watcher: its descriptor's edge, or, while drains keep reading records
/// within a pace ([`FsWatcher::PACE`]) of one another, an instant. `until` is a pace after the last
/// drain that read a record.
///
/// A lone record, and records further apart than a pace, wake the poll as they come; records closer
/// than that cost a drain a pace, and one more that reads none once they stop. Every return of the
/// poll drains the watcher, so no record waits past a pace.
#[derive(Clone, Copy)]
enum WatcherWake {
    /// Its descriptor's edge. A drain that reads a record before `until` takes the descriptor out
    /// of the poll; none has read one where `until` is none.
    Edge { until: Option<Instant> },
    /// An instant: the descriptor is out of the poll, which `until` bounds. A drain that reads a
    /// record moves it a pace on, and the first at or after it that reads none puts the descriptor
    /// back.
    Paced { until: Instant },
}

/// Partitioned drain output of one [`Reactor::poll_and_drain`] call.
///
/// The mio reactor's `iter()` yields events in unspecified Token order. `poll_and_drain` dispatches
/// each ready event to its `drain_*` helper, then drains the watcher, ready or not; each helper
/// appends to the matching `DrainedTick` field. The caller ([`super::EngineDriver::tick`]) then
/// consumes each field in the canonical order — listener accept → sensor inputs → signals → effects
/// → IPC — to preserve the per-tick drain discipline the engine's lossy-hint contract depends on.
/// The watcher's events, the prober's answers and the actuator's completions each keep their source's
/// type; the tick lifts each into the engine's input where it steps it.
///
/// Consumption discipline: every field is drained with `std::mem::take` (or by-value `drain`) so a
/// second read returns an empty Vec, making "drain each source at most once per tick" structurally
/// enforced rather than caller-disciplined. The `listener_ready` and `config_event_pulse` bools are
/// non-draining (the consumer reads them as gates rather than walking them).
#[derive(Default)]
pub(super) struct DrainedTick {
    /// The watcher's events, in the order its drain handed them over ([`FsWatcher::drain_ready`]).
    pub(super) watcher_events: Vec<WatcherEvent>,
    /// The prober's answers, in the order its channel took them.
    pub(super) probe_responses: Vec<ProbeResponse>,
    /// The actuator's completions, in the order its channel took them.
    pub(super) effect_completions: Vec<EffectCompletion>,
    /// Signals queued on the signal-hook pipe since the last `poll_and_drain` call. The tick walks
    /// them in arrival order; dispatch on each is one `EngineDriver::dispatch_signal` call.
    pub(super) signals: Vec<i32>,
    /// `true` iff the config watcher drained at least one substantive event this tick. The tick
    /// re-arms its `config_settle_until` deadline on `true`; `false` carries no information.
    pub(super) config_event_pulse: bool,
    /// `true` iff `TOKEN_LISTENER` fired this tick. The tick delegates accept to
    /// [`super::Hub::drain_accept`] gated on this bool — making the accept step explicit in `tick.rs`
    /// rather than implicit inside the dispatch loop here.
    pub(super) listener_ready: bool,
    /// `true` iff `Reactor::drain_effect_completions` observed
    /// [`crossbeam::channel::TryRecvError::Disconnected`] this tick.
    ///
    /// The actuator thread owns its [`super::WakingSink`]: when the thread's closure exits (clean
    /// or panic), the sink drops, closing the channel before it pulses the wake edge. The driver's
    /// next `try_recv` on the paired `effect_complete_rx` returns Disconnected, surfacing here as
    /// `true`, and the tick stops there — the actuator-gone signal that closes the
    /// [`super::EngineDriver::run`] loop end-to-end.
    ///
    /// `false` in steady state and after a no-op drain (Empty arm). The drain visits queued
    /// completions FIRST (Ok arm) and only sets this flag when the Disconnected variant lands, so a
    /// healthy pulse-with-completions tick never trips the flag.
    pub(super) actuator_gone: bool,
    /// Per-conn tokens whose readiness this tick included WRITABLE. The tick's drain pass walks these
    /// calling [`super::Hub::drain_writable`] on each.
    pub(super) ready_writes: Vec<Token>,
    /// Per-conn tokens whose readiness this tick included READABLE. The tick's drain pass walks these
    /// calling [`super::Hub::read_conn_into_lines`] on each.
    pub(super) ready_reads: Vec<Token>,
}

impl<W: FsWatcher> Reactor<W> {
    /// Construct the Reactor, allocating its [`mio::Poll`] and anchoring its [`WakeHandle`].
    ///
    /// `watcher` is any [`FsWatcher`] (production passes [`DefaultWatcher`]; tests pass
    /// `MockFsWatcher`). `config_watcher` is the platform default type — the bin does not currently
    /// mock it. `signals` is the bin's [`SignalPipe`] returned from
    /// [`crate::signals::register_signal_handlers`]. `prober_response_rx` / `effect_complete_rx`
    /// are the consumer halves of the wake'd channels whose [`super::WakingSink`]s `App::run` builds
    /// over [`Self::wake_handle`] clones.
    ///
    /// The constructor mints the [`WakeHandle`] (the sole call site of [`WakeHandle::new`] in the
    /// bin, which is itself the sole call site of [`mio::Waker::new`] — making mio's "one Waker per
    /// Poll" contract structural by typing) and anchors it as the `waker` field. Downstream consumers
    /// receive clones via [`Self::wake_handle`]; the Hub registers against a
    /// [`Registry::try_clone()`] obtained through [`Self::registry_clone`].
    ///
    /// # Errors
    ///
    /// Propagates [`io::Error`] from `Poll::new`, [`WakeHandle::new`], or any of the three static
    /// `Source` registrations. All paths are programmer-error or kernel-pressure failures (`EMFILE`
    /// on the Waker fd) — the caller treats any error as startup-fatal.
    pub(crate) fn new(
        watcher: W, config_watcher: Option<DefaultConfigWatcher>, signals: SignalPipe,
        prober_response_rx: Receiver<ProbeResponse>,
        effect_complete_rx: Receiver<EffectCompletion>,
    ) -> io::Result<Self> {
        let poll = Poll::new()?;
        let waker = WakeHandle::new(poll.registry(), TOKEN_WAKER)?;

        register(poll.registry(), &watcher, TOKEN_WATCHER)?;
        if let Some(config_watcher) = &config_watcher {
            register(poll.registry(), config_watcher, TOKEN_CONFIG_WATCHER)?;
        }
        register(poll.registry(), &signals, TOKEN_SIGNAL)?;

        Ok(Self {
            signals,
            config_watcher,
            watcher,
            events: Events::with_capacity(64),
            watcher_wake: WatcherWake::Edge { until: None },
            waker,
            poll,
            prober_response_rx,
            effect_complete_rx,
        })
    }

    /// Mint a clone of the anchored [`WakeHandle`].
    ///
    /// Total fn — [`Arc::clone`](std::sync::Arc::clone) is infallible and structurally cheap (one
    /// atomic refcount bump). Every downstream wake-bearing sink calls this to receive a clone whose
    /// lifetime is bounded BELOW by the Reactor's: the Arc refcount has a floor of 1 (the Reactor's
    /// own `waker` field) for the entire span of the Reactor's existence, so no permutation of
    /// external clone-drop orderings can take the refcount to 0 while [`Poll`] is alive. See the
    /// module rustdoc's "Lifetime anchoring" section for the cross-platform rationale.
    #[must_use]
    pub(crate) fn wake_handle(&self) -> WakeHandle {
        self.waker.clone()
    }

    /// Mint a [`Registry::try_clone()`] handle for the [`super::Hub`].
    ///
    /// Fallible — [`Registry::try_clone`] is a syscall that can fail under kernel pressure (selector
    /// clone OOM). Callers translate the error to startup-fatal; this method exists so the call site
    /// sees the fallibility explicitly rather than hiding it behind a tuple-return contract the
    /// constructor would carry forever.
    ///
    /// The returned [`Registry`] handle shares the underlying selector with the Reactor's [`Poll`]
    /// — registrations against either land in the same kernel-side state.
    ///
    /// # Errors
    ///
    /// Propagates [`io::Error`] from [`Registry::try_clone`].
    pub(crate) fn registry_clone(&self) -> io::Result<Registry> {
        self.poll.registry().try_clone()
    }

    /// Block on mio's Poll with `timeout`, drain every ready static Source non-blockingly, then the
    /// watcher whether or not it was ready, and return the partitioned drained state.
    ///
    /// `timeout` follows mio's convention: `None` blocks forever; `Some(Duration::ZERO)` polls once
    /// non-blockingly; any positive duration is the upper wait bound. While the watcher is busy its
    /// descriptor is out of the poll ([`WatcherWake`]), and `timeout` must not pass
    /// [`Self::watcher_due`].
    ///
    /// Every static-source drain helper is internally drain-to-empty. The mio reactor's
    /// edge-triggered convention REQUIRES drain-to-empty on every ready fd: a partial drain leaves
    /// kernel-side state non-empty, the next arrival can't transition empty→ non-empty, and the edge
    /// silently misses. Each `drain_*` helper loops internally until the underlying source reports
    /// none left.
    ///
    /// Listener and per-conn readiness are surfaced as flags / token vectors on the returned
    /// [`DrainedTick`]; the caller delegates to [`super::Hub`] for accept / per-conn drain.
    ///
    /// # Errors
    ///
    /// Propagates the [`io::Error`] of `poll.poll`, of any drain that reports a non-`WouldBlock`
    /// syscall error, or of the watcher's registration in the poll, its kind kept and its source
    /// named in its message. The caller treats any error as terminal for the Reactor (mio errors
    /// here are programmer-error / kernel-pressure).
    pub(super) fn poll_and_drain(&mut self, timeout: Option<Duration>) -> io::Result<DrainedTick> {
        let mut out = DrainedTick::default();
        match self.poll.poll(&mut self.events, timeout) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                // EINTR — a signal arrived mid-poll. The signal is queued on the signal-hook pipe
                // and will surface on the next iteration's TOKEN_SIGNAL event. Return an empty
                // DrainedTick; the caller's loop re-blocks.
                return Ok(out);
            }
            Err(error) => {
                return Err(io::Error::new(error.kind(), format!("poll failed: {error}")));
            }
        }
        // Snapshot every ready event's `(token, readable, writable)` tuple into a local vector BEFORE
        // invoking any `&mut self` drain helper. Each per-Source drain (`drain_watcher` etc.) needs
        // `&mut self` to reach `self.watcher` / `self.signals` / channel receivers, but
        // `self.events.iter()` holds an immutable borrow of `self.events` (a field of `self`).
        // Lifting the iteration into a snapshot releases that borrow before the drains run. `Token`
        // is `Copy` and the readiness flags are bools, so this is bytewise cheap — the events buffer
        // holds ≤64 entries (`Events::with_capacity(64)` at construction), so the allocation is
        // bounded and small.
        let ready: Vec<(Token, bool, bool)> = self
            .events
            .iter()
            .map(|event| (event.token(), event.is_readable(), event.is_writable()))
            .collect();
        for (token, readable, writable) in ready {
            match token {
                // Drained after the loop, ready or not.
                TOKEN_WATCHER => {}
                TOKEN_CONFIG_WATCHER => self.drain_config_watcher(&mut out)?,
                TOKEN_SIGNAL => self.drain_signals(&mut out),
                TOKEN_WAKER => {
                    self.drain_prober_responses(&mut out);
                    self.drain_effect_completions(&mut out);
                }
                TOKEN_LISTENER => out.listener_ready = true,
                _ if token.0 >= super::ipc::hub::TOKEN_CONN_BASE => {
                    // Per-conn readiness — collect tokens here, defer the actual byte shoveling to
                    // the Hub's post-drain pass (read_conn_into_lines / drain_writable).
                    if readable {
                        out.ready_reads.push(token);
                    }
                    if writable {
                        out.ready_writes.push(token);
                    }
                }
                _ => {
                    // Unknown token — defensive. Shouldn't fire under any production registration;
                    // a future registration that forgot to add a dispatch arm would surface here as
                    // a silent no-op. The structural fix is "add the arm"; logging here would
                    // noise-spam on a real bug.
                }
            }
        }
        // The watcher last, ready or not. A command's notes are queued by the time its process can
        // be reaped, and the tick steps fs events before probe answers and completions, so every
        // note queued before a completion or an answer was taken above is stepped before it. Read
        // any earlier, a write queued in between would be stepped after the completion it preceded.
        let read = self.drain_watcher(&mut out)?;
        self.pace_watcher(read)?;
        Ok(out)
    }

    /// Drain the watcher into [`DrainedTick::watcher_events`]. Returns how many records it read.
    ///
    /// # Errors
    ///
    /// The watcher's own error, its kind kept and the drain named in its message. The caller
    /// ([`Self::poll_and_drain`]) propagates upward; the Reactor's caller treats any error as
    /// terminal.
    fn drain_watcher(&mut self, out: &mut DrainedTick) -> io::Result<usize> {
        self.watcher
            .drain_ready(&mut out.watcher_events)
            .map_err(|error| io::Error::new(error.kind(), format!("watcher drain failed: {error}")))
    }

    /// Move the watcher's wake on after a drain that read `read` records ([`WatcherWake`]): its
    /// descriptor leaves the poll at a record within a pace of the last, and comes back once a drain
    /// at the bound reads none.
    ///
    /// # Errors
    ///
    /// The descriptor's deregistration's or registration's error, its kind kept and the call named
    /// in its message; the wake is then as it was.
    fn pace_watcher(&mut self, read: usize) -> io::Result<()> {
        let now = Instant::now();
        self.watcher_wake = match (self.watcher_wake, read) {
            (WatcherWake::Edge { until: Some(until) }, 1..) if now < until => {
                deregister(self.poll.registry(), &self.watcher).map_err(|error| {
                    io::Error::new(error.kind(), format!("watcher deregistration failed: {error}"))
                })?;
                WatcherWake::Paced { until: now + W::PACE }
            }
            (WatcherWake::Edge { .. }, 1..) => WatcherWake::Edge { until: Some(now + W::PACE) },
            (WatcherWake::Paced { .. }, 1..) => WatcherWake::Paced { until: now + W::PACE },
            (WatcherWake::Paced { until }, 0) if now >= until => {
                register(self.poll.registry(), &self.watcher, TOKEN_WATCHER).map_err(|error| {
                    io::Error::new(error.kind(), format!("watcher registration failed: {error}"))
                })?;
                WatcherWake::Edge { until: Some(until) }
            }
            (wake, _) => wake,
        };
        Ok(())
    }

    /// When the watcher is due a drain its descriptor will not wake the poll for: `now` where it
    /// owes one ([`FsWatcher::owes`]: an event of its own making, or records a call of its read off
    /// its queue), the pace's bound while its descriptor is out of the poll.
    /// [`Self::poll_and_drain`]'s caller bounds its poll by it.
    pub(super) fn watcher_due(&self, now: Instant) -> Option<Instant> {
        match self.watcher_wake {
            _ if self.watcher.owes() => Some(now),
            WatcherWake::Paced { until } => Some(until),
            WatcherWake::Edge { .. } => None,
        }
    }

    /// Drain the config watcher ([`ConfigWatcher::drain_ready`]). Sets `out.config_event_pulse =
    /// true` if any substantive event was observed; a `false` from `drain_ready` is a spurious wake
    /// or a non-basename-matched parent event the watcher already filtered out.
    ///
    /// # Errors
    ///
    /// The config watcher's own error, its kind kept and the drain named in its message.
    fn drain_config_watcher(&mut self, out: &mut DrainedTick) -> io::Result<()> {
        if let Some(config_watcher) = self.config_watcher.as_mut()
            && config_watcher.drain_ready().map_err(|error| {
                io::Error::new(error.kind(), format!("config watcher drain failed: {error}"))
            })?
        {
            out.config_event_pulse = true;
        }
        Ok(())
    }

    /// Drain queued signals from the signal-hook pipe. Each signal is pushed into `out.signals` in
    /// arrival order; the tick walks them and dispatches via `EngineDriver::dispatch_signal`.
    fn drain_signals(&mut self, out: &mut DrainedTick) {
        for signal in self.signals.pending() {
            out.signals.push(signal);
        }
    }

    /// Drain the prober response channel. Loops `try_recv` until `Empty`; `Disconnected` is ignored
    /// here (the channel's sender is the prober pool's sink, which goes only with the pool, shut
    /// down once the driver is gone).
    ///
    /// Takes `&self` because [`crossbeam::channel::Receiver::try_recv`] only needs a shared borrow
    /// — the receiver's internal state is thread-safe. The `&mut DrainedTick` is the only mutable
    /// surface.
    fn drain_prober_responses(&self, out: &mut DrainedTick) {
        while let Ok(response) = self.prober_response_rx.try_recv() {
            out.probe_responses.push(response);
        }
    }

    /// Drain the effect completion channel.
    ///
    /// Mirror-shape of [`Self::drain_prober_responses`] on the Ok / Empty arms — both loop `try_recv`
    /// until the channel reports no more queued items. Diverges on the **Disconnected** arm: a
    /// disconnect on this channel is the actuator-gone signal (see [`DrainedTick::actuator_gone`]
    /// for the load-bearing rationale), so the drain sets the flag and breaks.
    ///
    /// Queued completions drain BEFORE the flag is set — the loop continues until `try_recv` reports
    /// either `Empty` (steady-state pause) or `Disconnected` (the actuator's sink has dropped). A
    /// post-disconnect tick that observes any leftover Ok arms first is the correct behavior: the
    /// actuator's late completions are still valid engine input, and the tick steps them before it
    /// stops.
    ///
    /// Takes `&self` because [`crossbeam::channel::Receiver::try_recv`] only needs a shared borrow
    /// — the receiver's internal state is thread-safe. The `&mut DrainedTick` is the only mutable
    /// surface.
    fn drain_effect_completions(&self, out: &mut DrainedTick) {
        use crossbeam::channel::TryRecvError;
        loop {
            match self.effect_complete_rx.try_recv() {
                Ok(completion) => out.effect_completions.push(completion),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    out.actuator_gone = true;
                    break;
                }
            }
        }
    }

    /// The owned watcher, to read what it holds.
    pub(super) const fn watcher(&self) -> &W {
        &self.watcher
    }

    /// The owned watcher, for the driver to lend the engine's step on the thread that steps
    /// ([`specter_engine::Engine::step`]). Its drain stays [`Self::poll_and_drain`]'s.
    pub(super) const fn watcher_mut(&mut self) -> &mut W {
        &mut self.watcher
    }
}

impl<W: FsWatcher> Drop for Reactor<W> {
    /// Explicit `deregister` for every static Source ahead of the field-order drop that closes their
    /// fds. mio's contract calls for "deregister before drop"; relying on the source's own `Drop`
    /// to release the registration is a contract violation, even though in practice the field-order
    /// drop reaches each fd before the selector closes.
    ///
    /// Errors are best-effort. `NotFound` is benign on an already-closed fd (a future cleanup path
    /// may close the fd before this Drop runs). A non-`NotFound` error here is a programmer-error
    /// worth knowing about but not worth panicking — Drop must not unwind. The log channel may
    /// already be gone at this teardown phase, which is fine: the next process boot re-creates every
    /// Source against a fresh selector regardless.
    fn drop(&mut self) {
        let registry = self.poll.registry();
        if let WatcherWake::Edge { .. } = self.watcher_wake {
            let _ = deregister(registry, &self.watcher);
        }
        if let Some(config_watcher) = &self.config_watcher {
            let _ = deregister(registry, config_watcher);
        }
        let _ = deregister(registry, &self.signals);
        // Field-order drop (signals → config_watcher → watcher → events → watcher_wake → waker →
        // poll → receivers) runs after this method returns. The `waker` field's drop releases the
        // Reactor's [`Arc<mio::Waker>`] reference while the Poll is still alive — matching mio's
        // "Source dies before Selector" convention (see the module rustdoc's "Lifetime anchoring"
        // section for the load-bearing cross-platform rationale).
    }
}

impl<W: FsWatcher> std::fmt::Debug for Reactor<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reactor")
            .field("config_watcher", &self.config_watcher.is_some())
            .finish_non_exhaustive()
    }
}

/// Register `source`'s descriptor with `registry` for reads, under `token`. mio takes the raw
/// descriptor's number through [`SourceFd`]; the source keeps owning it, and the borrow lasts the
/// call.
fn register(registry: &Registry, source: &impl AsFd, token: Token) -> io::Result<()> {
    registry.register(&mut SourceFd(&source.as_fd().as_raw_fd()), token, Interest::READABLE)
}

/// Deregister `source`'s descriptor from `registry`: [`register`]'s inverse.
fn deregister(registry: &Registry, source: &impl AsFd) -> io::Result<()> {
    registry.deregister(&mut SourceFd(&source.as_fd().as_raw_fd()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::register_signal_handlers;
    use crossbeam::channel::unbounded;
    use specter_core::{
        ClassSet, CorrelationId, EffectCompletion, EffectKey, EffectOutcome, FsEvent, LookOutcome,
        ProbeCorrelation, ProbeOutcome, ProbeResponse, ProfileId, ResourceId, SubId, WatchOutcome,
    };
    use specter_sensor::testkit::{MockFsWatcher, PacedMockFsWatcher};
    use specter_sensor::{WatchCount, Watcher};
    use std::os::fd::BorrowedFd;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// `poll_and_drain(Some(ZERO))` returns immediately with no events queued. Pins the non-blocking
    /// poll path. No wake fires and no Hub is constructed, so neither [`Reactor::wake_handle`] nor
    /// [`Reactor::registry_clone`] is called.
    #[test]
    fn poll_and_drain_zero_timeout_returns_empty() {
        let watcher = MockFsWatcher::new();
        let signals = register_signal_handlers().expect("signal pipe init");
        let (_prober_tx, prober_rx) = unbounded();
        let (_effect_tx, effect_rx) = unbounded();

        let mut reactor =
            Reactor::new(watcher, None, signals, prober_rx, effect_rx).expect("reactor init");
        let drained =
            reactor.poll_and_drain(Some(Duration::ZERO)).expect("non-blocking poll succeeds");
        assert!(drained.watcher_events.is_empty());
        assert!(drained.probe_responses.is_empty());
        assert!(drained.effect_completions.is_empty());
        assert_eq!(drained.signals, [] as [i32; 0]);
        assert!(!drained.config_event_pulse);
        assert!(!drained.listener_ready);
        assert!(!drained.actuator_gone);
        assert_eq!(drained.ready_reads, [] as [Token; 0]);
        assert_eq!(drained.ready_writes, [] as [Token; 0]);
    }

    /// Dropping the effect-completion channel's last sender clone surfaces as
    /// `DrainedTick.actuator_gone == true` on the next `poll_and_drain`. Models the production
    /// actuator-thread closure exit: the thread's `WakingSink` drops, closing its channel, and the
    /// driver-side `try_recv` returns `Disconnected`.
    #[test]
    fn drain_effect_completions_sets_actuator_gone_on_disconnect() {
        let watcher = MockFsWatcher::new();
        let signals = register_signal_handlers().expect("signal pipe init");
        let (_prober_tx, prober_rx) = unbounded();
        let (effect_tx, effect_rx) = unbounded();

        let mut reactor =
            Reactor::new(watcher, None, signals, prober_rx, effect_rx).expect("reactor init");
        let waker = reactor.wake_handle();

        // Drop the only effect-completion sender. The Reactor-side receiver has no other senders
        // connected — the next try_recv returns Disconnected.
        drop(effect_tx);
        waker.wake().expect("wake");

        let drained = reactor
            .poll_and_drain(Some(Duration::from_millis(500)))
            .expect("poll succeeds after wake");
        assert!(
            drained.actuator_gone,
            "Disconnected on effect_complete_rx surfaces as actuator_gone",
        );
        assert!(
            drained.effect_completions.is_empty(),
            "no in-flight completions queued before the disconnect",
        );
    }

    /// Queued completions drain via the Ok arm BEFORE the Disconnected arm sets `actuator_gone`. A
    /// clean-but-terminal shape: the actuator emits a final completion then exits, surfacing both
    /// the message AND the disconnect on the same drain pass.
    #[test]
    fn drain_effect_completions_drains_queued_before_signalling_disconnect() {
        let watcher = MockFsWatcher::new();
        let signals = register_signal_handlers().expect("signal pipe init");
        let (_prober_tx, prober_rx) = unbounded();
        let (effect_tx, effect_rx) = unbounded();

        let mut reactor =
            Reactor::new(watcher, None, signals, prober_rx, effect_rx).expect("reactor init");
        let waker = reactor.wake_handle();

        effect_tx
            .send(EffectCompletion {
                key: EffectKey::Subtree { sub: SubId::default(), profile: ProfileId::default() },
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            })
            .expect("queue completion");
        drop(effect_tx);
        waker.wake().expect("wake");

        let drained = reactor
            .poll_and_drain(Some(Duration::from_millis(500)))
            .expect("poll succeeds after wake");
        assert_eq!(
            drained.effect_completions.len(),
            1,
            "queued completion drained before Disconnected lands",
        );
        assert!(
            drained.actuator_gone,
            "post-drain try_recv observes Disconnected on the same tick",
        );
    }

    /// `waker.wake()` on an external clone causes the next `poll_and_drain` call to return
    /// immediately even with a generous timeout. Pins the wake fire-edge → mio dispatch path.
    #[test]
    fn waker_wake_unblocks_poll_and_drain() {
        let watcher = MockFsWatcher::new();
        let signals = register_signal_handlers().expect("signal pipe init");
        let (prober_tx, prober_rx) = unbounded();
        let (_effect_tx, effect_rx) = unbounded();

        let mut reactor =
            Reactor::new(watcher, None, signals, prober_rx, effect_rx).expect("reactor init");
        let waker = reactor.wake_handle();

        // Push an answer onto the prober channel — without a wake, the poll wouldn't see it (it polls
        // fd-readiness, not channel-non-emptiness). The wake fires the TOKEN_WAKER edge, the drain
        // helper try_recv's the message.
        prober_tx
            .send(ProbeResponse {
                owner: ProfileId::default(),
                correlation: ProbeCorrelation::default(),
                outcome: ProbeOutcome::Vanished,
            })
            .expect("send into wake'd channel");
        waker.wake().expect("wake");

        let start = Instant::now();
        let drained =
            reactor.poll_and_drain(Some(Duration::from_secs(5))).expect("poll succeeds after wake");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "wake should unblock immediately, took {elapsed:?}",
        );
        assert_eq!(drained.probe_responses.len(), 1);
    }

    /// A watcher that notes, at each read, whether the reactor had already emptied its two channels:
    /// probe answers and completions.
    struct ReadAfterChannels {
        inner: MockFsWatcher,
        probe_answers: Receiver<ProbeResponse>,
        completions: Receiver<EffectCompletion>,
        reads: Vec<(bool, bool)>,
    }

    impl Watcher for ReadAfterChannels {
        fn watch(
            &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
        ) -> WatchOutcome {
            self.inner.watch(resource, path, events)
        }

        fn unwatch(&mut self, resource: ResourceId) {
            self.inner.unwatch(resource);
        }

        fn look(&mut self, path: &Path) -> LookOutcome {
            self.inner.look(path)
        }
    }

    impl FsWatcher for ReadAfterChannels {
        const PACE: Duration = MockFsWatcher::PACE;

        fn owes(&self) -> bool {
            self.inner.owes()
        }

        fn count(&self) -> WatchCount {
            self.inner.count()
        }

        fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
            self.reads.push((self.probe_answers.is_empty(), self.completions.is_empty()));
            self.inner.drain_ready(out)
        }
    }

    impl AsFd for ReadAfterChannels {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.inner.as_fd()
        }
    }

    /// A note queued before a probe answer and a completion are taken is drained in the same pass,
    /// though the poll never reported the watcher: read once, after both channels were emptied.
    #[test]
    fn poll_and_drain_reads_the_watcher_after_the_channels_ready_or_not() {
        let (prober_tx, prober_rx) = unbounded();
        let (effect_tx, effect_rx) = unbounded();
        let mut inner = MockFsWatcher::new();
        // Queued with no readiness byte, so the poll cannot report the watcher.
        inner.queued_events.push((ResourceId::default(), FsEvent::Changed(ClassSet::CONTENT)));
        let watcher = ReadAfterChannels {
            inner,
            probe_answers: prober_rx.clone(),
            completions: effect_rx.clone(),
            reads: Vec::new(),
        };
        let signals = register_signal_handlers().expect("signal pipe init");
        let mut reactor =
            Reactor::new(watcher, None, signals, prober_rx, effect_rx).expect("reactor init");

        prober_tx
            .send(ProbeResponse {
                owner: ProfileId::default(),
                correlation: ProbeCorrelation::default(),
                outcome: ProbeOutcome::Vanished,
            })
            .expect("send a probe answer");
        effect_tx
            .send(EffectCompletion {
                key: EffectKey::Subtree { sub: SubId::default(), profile: ProfileId::default() },
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            })
            .expect("send a completion");
        reactor.wake_handle().wake().expect("wake");

        let drained =
            reactor.poll_and_drain(Some(Duration::from_secs(5))).expect("poll succeeds after wake");
        assert!(
            matches!(
                drained.watcher_events.as_slice(),
                [WatcherEvent::Fs { resource, event: FsEvent::Changed(ClassSet::CONTENT) }]
                    if *resource == ResourceId::default()
            ),
            "{:?}",
            drained.watcher_events
        );
        assert_eq!(drained.probe_responses.len(), 1);
        assert_eq!(drained.effect_completions.len(), 1);
        assert_eq!(reactor.watcher_mut().reads, [(true, true)]);
    }

    /// A note the config's watch holds before the reactor registers its descriptor is read by the
    /// first poll, which waits for nothing, and read once: a descriptor registered ready is queued
    /// ready (`lib/linux` `fs/eventpoll.c` `ep_insert`, `lib/freebsd` `sys/kern/kern_event.c`
    /// `kqueue_register`, `lib/xnu` `bsd/kern/kern_event.c` `kevent_register`).
    #[test]
    fn the_first_poll_reads_a_note_the_config_watch_held_before_its_registration() {
        let temp_dir = tempfile::TempDir::new().expect("tempdir");
        let config = temp_dir.path().join("specter.toml");
        std::fs::write(&config, "").expect("write the config");
        let config_watcher =
            specter_sensor::default_config_watcher(&config).expect("the config's watch");
        std::fs::write(&config, "[log]\n").expect("edit the config");
        let signals = register_signal_handlers().expect("signal pipe init");
        let (_prober_tx, prober_rx) = unbounded();
        let (_effect_tx, effect_rx) = unbounded();
        let mut reactor =
            Reactor::new(MockFsWatcher::new(), Some(config_watcher), signals, prober_rx, effect_rx)
                .expect("reactor init");

        let first = reactor.poll_and_drain(Some(Duration::ZERO)).expect("the first poll");
        assert!(first.config_event_pulse, "the first poll reads the edit");
        let second = reactor.poll_and_drain(Some(Duration::ZERO)).expect("the second poll");
        assert!(!second.config_event_pulse, "the edit is read once");
    }

    /// A reactor over a [`PacedMockFsWatcher`], its descriptor on its edge.
    fn paced() -> Reactor<PacedMockFsWatcher> {
        let signals = register_signal_handlers().expect("signal pipe init");
        let (_prober_tx, prober_rx) = unbounded();
        let (_effect_tx, effect_rx) = unbounded();
        Reactor::new(PacedMockFsWatcher::default(), None, signals, prober_rx, effect_rx)
            .expect("reactor init")
    }

    /// Queue a record on `reactor`'s watcher.
    fn record(reactor: &mut Reactor<PacedMockFsWatcher>) {
        reactor.watcher_mut().0.inject(ResourceId::default(), FsEvent::Changed(ClassSet::CONTENT));
    }

    /// Poll `reactor` for `timeout` at most: the events its watcher's drain made, and how long the
    /// poll took.
    fn timed_poll(
        reactor: &mut Reactor<PacedMockFsWatcher>, timeout: Duration,
    ) -> (usize, Duration) {
        let start = Instant::now();
        let read = reactor.poll_and_drain(Some(timeout)).expect("poll").watcher_events.len();
        (read, start.elapsed())
    }

    /// A lone record ends the poll at once and leaves the watcher on its edge, and so does one a
    /// pace after it: records further apart than a pace are read as they come.
    #[test]
    fn records_a_pace_apart_leave_the_watcher_on_its_edge() {
        let mut reactor = paced();
        for _ in 0..2 {
            record(&mut reactor);
            let (read, took) = timed_poll(&mut reactor, Duration::from_secs(5));
            assert!(read == 1 && took < Duration::from_millis(500), "{read} after {took:?}");
            assert_eq!(reactor.watcher_due(Instant::now()), None, "the record took no bound");
            std::thread::sleep(PacedMockFsWatcher::PACE);
        }
    }

    /// A record within a pace of the last takes the watcher's descriptor out of the poll: a record
    /// queued then ends no poll, and the poll's return reads it and moves the bound on. A drain that
    /// reads none keeps the descriptor out until the bound has passed, and then puts it back.
    #[test]
    fn records_within_a_pace_take_the_watcher_out_of_the_poll_until_its_bound_reads_none() {
        let pace = PacedMockFsWatcher::PACE;
        let mut reactor = paced();
        for _ in 0..2 {
            record(&mut reactor);
            let (read, took) = timed_poll(&mut reactor, Duration::from_secs(5));
            assert!(read == 1 && took < Duration::from_millis(500), "{read} after {took:?}");
        }
        let until =
            reactor.watcher_due(Instant::now()).expect("the second record took the watcher out");

        record(&mut reactor);
        let (read, took) = timed_poll(&mut reactor, pace / 4);
        assert!(took >= pace / 5, "the record ended the poll after {took:?}");
        assert_eq!(read, 1, "the poll's return read the record");
        let moved = reactor.watcher_due(Instant::now()).expect("the watcher is still out");
        assert!(moved > until, "the bound moved on");

        assert_eq!(timed_poll(&mut reactor, Duration::ZERO).0, 0);
        assert_eq!(
            reactor.watcher_due(Instant::now()),
            Some(moved),
            "a drain before the bound kept it out"
        );

        assert_eq!(timed_poll(&mut reactor, moved.saturating_duration_since(Instant::now())).0, 0);
        assert_eq!(
            reactor.watcher_due(Instant::now()),
            None,
            "the bound's drain, reading none, put it back"
        );
        record(&mut reactor);
        let (read, took) = timed_poll(&mut reactor, Duration::from_secs(5));
        assert!(read == 1 && took < Duration::from_millis(500), "{read} after {took:?}");
    }
}
