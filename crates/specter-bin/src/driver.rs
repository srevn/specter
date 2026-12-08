//! Engine driver — the bin's main-thread loop, split across focused submodules with the spine here.
//!
//! [`EngineDriver`] owns the [`Engine`], the [`Loader`], a [`state::DriverState`] (process-level
//! facts: start instants + reload counters + socket path), an operator-runtime disable override set,
//! the actuator-coordination channels, the prober [`Arc`] clone, and the two mio-reactor halves:
//! [`reactor::Reactor`] (kernel-driven non-IPC sources) and [`ipc::Hub`] (the operator-IPC listener +
//! per-conn map). This module holds the struct and its lifecycle ([`EngineDriver::new`],
//! [`EngineDriver::run_initial_attach`], [`EngineDriver::run`]) plus the cancel-first shutdown drain
//! (`begin_shutdown`). The load-bearing work lives next to it:
//!
//! - [`tick`] — one pass of the drain order (accept → sensor → timers → reload → config-settle →
//!   effects → ipc → block). The hot loop; new inbound-path work lands there.
//! - [`reload`] — the SIGHUP + auto-reload settle pipeline.
//! - [`forward`] — steps an input and ships its `StepOutput` downstream, the watch ops' answers
//!   stepped first; maps a `Diagnostic` to tracing, and fans diagnostics out to live IPC subscribers
//!   via [`ipc::Hub::dispatch_to_subscribers`].
//! - [`state`] — driver-owned process facts (startup instants, reload counters, socket path) consumed
//!   by the IPC `status` surface.
//! - [`reactor`] — owner of the mio reactor surface for kernel-driven non-IPC sources (watcher,
//!   config-watcher, signal pipe, waker, channel receivers).
//! - [`ipc`] — the daemon-side IPC concern: kernel-fd owner ([`ipc::Hub`]), per-conn state
//!   ([`ipc::conns`]), verb dispatch ([`ipc::dispatch`]), and engine-state projection
//!   ([`ipc::project`]) — all registered against the same Poll selector as the Reactor via a
//!   [`mio::Registry::try_clone()`] handle.
//!
//! `run_initial_attach` walks `loader.current_config` in source order, attaching each Sub and
//! forwarding the resulting output immediately so the watcher / prober see work as it lands. `run`
//! wraps [`EngineDriver::tick`] until shutdown. All file I/O is on this thread — no Mutex.

pub(crate) mod forward;
mod ipc;
mod reactor;
mod reload;
mod state;
mod tick;
mod wake;

use crate::actuator::ActuatorIO;
use crate::app::CliLogOverrides;
use crate::loader::Loader;
use crate::log::LogHandle;
use compact_str::CompactString;
use specter_config::SubSpec;
use specter_core::Input;
use specter_engine::Engine;
use specter_sensor::{DefaultWatcher, FsWatcher, Prober};
use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

pub(crate) use ipc::Hub;
pub(crate) use reactor::Reactor;
pub(crate) use state::{DriverState, ReloadTrigger};
pub(crate) use wake::{WakeHandle, WakingSink};

/// Reason the driver loop exited. Returned from [`EngineDriver::run`].
///
/// Its one variant is `Shutdown`: every path that could exit the loop without a shutdown signal
/// (sensor channel disconnect) also routes through `TickOutcome::Shutdown` per
/// [`EngineDriver::tick`].
#[derive(Debug, Eq, PartialEq)]
pub enum ExitReason {
    /// SIGINT / SIGTERM dispatched (operator-driven, normal path), OR a downstream channel
    /// disconnected (actuator thread crash), which shuts down the same way.
    Shutdown,
}

/// Outcome of a single [`EngineDriver::tick`] call. The loop wrapper matches on this; explicit enum
/// is friendlier than a bool.
#[derive(Debug, Eq, PartialEq)]
pub enum TickOutcome {
    /// Inputs drained; loop again.
    Continue,
    /// Operator signal or sensor disconnect. The tick has already run the cancel-first probe drain
    /// ([`EngineDriver::begin_shutdown`]), so the engine holds no armed probe: tearing the driver
    /// down (the bin's `drop(driver)`) will not trip the linear `ProbeSlot` Drop guard.
    Shutdown,
}

/// Engine driver — see module rustdoc.
///
/// **Generic over `W: FsWatcher`** so tests can substitute the sensor crate's `MockFsWatcher` (whose
/// socketpair-backed `AsFd` surface lets reactor-integration tests run against a real `mio::Poll`).
/// Production uses the platform [`DefaultWatcher`]; the type-parameter default keeps `app.rs` and
/// call sites free of `<DefaultWatcher>` boilerplate (inference fills the type from the `Reactor<W>`
/// passed to [`Self::new`]).
///
/// **Field order is the drop order.** [`Engine`] FIRST so the probe tripwire (`specter_core::probe`)
/// runs against a fully-armed engine until [`Self::begin_shutdown`] has drained it. [`ipc::Hub`]
/// drops BEFORE [`reactor::Reactor`] so its explicit `Drop` impl can deregister the listener + every
/// live conn stream against the still-live Poll selector; [`reactor::Reactor`] drops LAST so the
/// mio reactor fds (watcher, signal pipe, waker) outlive every channel-sender clone the driver holds
/// — a stray send-to-disconnected from a midway drop can't fire on a partially-torn-down reactor.
///
/// **Shutdown is co-owned with the actuator.** [`Self::run`] exits only when (a) `effect_complete_rx`
/// observes [`crossbeam::channel::TryRecvError::Disconnected`] (the actuator thread exited — clean
/// or crashed — and its `Box<dyn EffectCompleteSender>` adapter dropped the inner
/// [`wake::WakingSink`], which closes its `Sender<Input>` clone via the [`wake::WakingSink::drop`]
/// close-then-wake protocol), or (b) the operator escalates a second SIGINT/SIGTERM within
/// [`crate::signals::HARD_EXIT_WINDOW`] and [`resolve_signal`] reaches the `HardExit` arm. The first
/// SIGINT/SIGTERM pulses `shutdown_actuator_tx` and arms `first_termination` (the IPC-mutating-verb
/// gate); the driver keeps ticking — mutating IPC verbs refuse with
/// [`crate::ipc::protocol::WireErrorCode::ShuttingDown`]; effect completions and probe responses
/// arriving during the actuator's SIGTERM → grace → SIGKILL → reap-drain pipeline continue to flow
/// through [`EngineDriver::forward`]. [`crate::signals::SignalPipe`] lives inside
/// [`reactor::Reactor`] lives inside this driver — all three stay alive until the actuator-gone
/// signal lands — so the second-tap hard-exit handshake stays installed across the entire
/// actuator-grace window, leaving no handshake orphaned mid-grace.
pub struct EngineDriver<W: FsWatcher = DefaultWatcher> {
    engine: Engine,
    loader: Loader,
    config_path: PathBuf,
    /// CLI overrides applied to `[log]` at startup. Re-applied on every reload so CLI precedence
    /// stays consistent across the process lifetime (`CLI > config > default`).
    cli_log_overrides: CliLogOverrides,
    log_handle: LogHandle,
    /// Process-level facts (startup instants + reload counters + socket path). Constructed at boot
    /// via [`DriverState::new`] and mutated only through [`DriverState::record_reload`] — the edge
    /// method guarantees the counter fields move together. Consumed by the IPC `status` surface.
    driver_state: DriverState,
    prober: Arc<dyn Prober>,
    /// Auto-reload settle deadline — armed by the config-event drain, expires after `CONFIG_SETTLE`
    /// of quiet, at which point the driver runs the lstat-vs-`loader.config_metadata` filter and
    /// (on drift) calls [`Self::reload`]. Reset to `None` on expiry and re-armed per pulse (settle
    /// resets, so sustained bursts defer the reload until the edits actually settle).
    ///
    /// Two consumers:
    /// - The [`Self::tick`] block-timeout math feeds the deadline into `mio::Poll::poll`'s timeout
    ///   so the driver wakes precisely when the window expires.
    /// - [`Self::apply_config_settle_expiry`] gates the lstat call on `now >= deadline` so the engine
    ///   thread never lstats before the settle window has elapsed.
    config_settle_until: Option<Instant>,
    /// Operator-IPC runtime disable overrides — names of Subs the operator disabled via `specter
    /// disable` and has not yet re-enabled. Empty at boot — the set is process-local and not
    /// persisted across restarts. Read by the IPC `status` projection (`len()`) and the IPC
    /// `list`/`show` projections (set membership); mutated by the IPC `disable` / `enable` handlers
    /// (which also filter the next reload's diff so a runtime-disabled Sub is not re-attached).
    disabled_runtime: BTreeSet<CompactString>,
    /// Driver-side actuator-coordination channels — effects pipe + the three shutdown handshake legs.
    /// Wired in by [`Self::new`] from `App::run`'s [`ActuatorIO::pair`] allocation;
    /// [`Self::dispatch_signal_with`] pulses `shutdown_actuator_tx` / `hard_shutdown_actuator_tx`
    /// and waits on `hard_shutdown_done_rx`. [`Self::forward`] dispatches every emitted
    /// [`Effect`](specter_core::Effect) through `effects_tx`.
    actuator_io: ActuatorIO,
    /// Timestamp of the first SIGINT / SIGTERM the driver observed. `None` until the first signal
    /// lands; the next SIGINT / SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`] escalates to
    /// the hard-exit path. Outside the window, the field re-arms with the new timestamp.
    ///
    /// **Dual role: shutdown-in-flight gate.** `first_termination.is_some()` is the IPC-mutating-verb
    /// gate read by [`Self::on_ipc_line`] — `Reload` / `Disable` / `Enable` / `Absorb` requests
    /// arriving after the first termination signal refuse with
    /// [`crate::ipc::protocol::WireErrorCode::ShuttingDown`]. Read-only verbs and `Subscribe`
    /// (bin-local mutation) stay accessible so operators can `specter tail` the wind-down. One source
    /// of truth — adding a parallel `shutdown_in_flight: bool` would shadow this field's semantics;
    /// the time-window math and the gate share the same `Some(_)` discriminant by construction.
    first_termination: Option<Instant>,
    /// The operator-IPC kernel surface — bound listener + per-conn map + per-conn Token allocator +
    /// a [`mio::Registry::try_clone()`] handle pointing at the [`reactor::Reactor`]'s Poll selector.
    /// Owned by the driver for the lifetime of the daemon; constructed once in `App::run` from the
    /// registry clone the Reactor handed back.
    ///
    /// Field-order BEFORE `reactor` so the explicit `Drop` impl on [`ipc::Hub`] can deregister the
    /// listener + every live conn stream against the still-live Poll selector; once the Hub is gone,
    /// its Registry clone drops, leaving the Reactor's own Poll holding the last Arc-reference to
    /// the underlying selector. See [`ipc::hub`]'s module rustdoc for the Hub-internal field drop
    /// order.
    ipc: Hub,
    /// The mio reactor surface for kernel-driven non-IPC sources — kqueue/inotify watcher,
    /// config-watcher, signal pipe, and the `Arc<Waker>` shared with the prober + actuator
    /// wake-bearing senders. Owned by the driver for the lifetime of the daemon; constructed once
    /// in `App::run` and threaded through [`Self::new`].
    ///
    /// Field-order LAST so the static-source fds (watcher, signal pipe, waker) outlive every
    /// channel-sender clone the driver holds — a stray send-to-disconnected from a midway drop can't
    /// fire on a partially-torn-down Reactor. See [`reactor::Reactor`]'s module rustdoc for the
    /// Reactor-internal field drop order.
    reactor: Reactor<W>,
}

impl<W: FsWatcher> std::fmt::Debug for EngineDriver<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineDriver")
            .field("loader", &self.loader)
            .field("config_path", &self.config_path)
            .field("cli_log_overrides", &self.cli_log_overrides)
            .field("log_handle", &self.log_handle)
            .field("driver_state", &self.driver_state)
            .field("disabled_runtime", &self.disabled_runtime)
            .field("ipc", &self.ipc)
            .field("reactor", &self.reactor)
            .finish_non_exhaustive()
    }
}

impl<W: FsWatcher> EngineDriver<W> {
    /// Borrow the config file path this driver was constructed against. The path lives for the
    /// driver's lifetime — `App::run` consumes `args.config` into the constructor below, so the
    /// boot-time startup-TOCTOU lstat reads it back through this accessor.
    pub(crate) fn config_path(&self) -> &std::path::Path {
        &self.config_path
    }

    /// Build the driver from preconstructed pieces.
    ///
    /// The [`Reactor`] is constructed in `App::run` first because it anchors the canonical
    /// [`mio::Waker`] (via its `waker` field, reached through [`Reactor::wake_handle`]) that the
    /// prober + actuator wrappers clone before the driver gets built. The [`Hub`]'s
    /// [`mio::Registry::try_clone()`] handle is minted by a follow-up [`Reactor::registry_clone`]
    /// call — the boot order is therefore Reactor → `registry_clone` → Hub → `wake_handle` clones →
    /// wrappers → `EngineDriver`. Passing both halves in here keeps the construction order honest.
    ///
    /// **Argument order matches drop order.** `ipc` precedes `reactor` in the parameter list as a
    /// syntactic mirror of the field order (which IS the drop order); a future contributor wiring a
    /// new driver would write the constructor call in the same syntactic shape as the struct.
    #[must_use]
    pub(crate) fn new(
        engine: Engine, loader: Loader, config_path: PathBuf, socket_path: PathBuf,
        cli_log_overrides: CliLogOverrides, log_handle: LogHandle, prober: Arc<dyn Prober>,
        actuator_io: ActuatorIO, ipc: Hub, reactor: Reactor<W>,
    ) -> Self {
        Self {
            engine,
            loader,
            config_path,
            cli_log_overrides,
            log_handle,
            driver_state: DriverState::new(socket_path),
            prober,
            config_settle_until: None,
            disabled_runtime: BTreeSet::new(),
            actuator_io,
            first_termination: None,
            ipc,
            reactor,
        }
    }

    /// Attach every active Sub from `loader.current_config` in source order — static watches and
    /// discovery templates ride the same list. Disabled entries are filtered out via
    /// [`Config::active_watches`](specter_config::Config::active_watches) — they remain in the raw
    /// `Vec` for introspection but never reach the engine, mirroring the "disabled = absent"
    /// discipline the diff layer applies to hot-reload.
    ///
    /// Each [`StepOutput`](specter_core::StepOutput) is forwarded as we go so the watcher / prober
    /// receive ops as the engine emits them — a single startup-sized `ConfigDiff` would batch the
    /// entire attach into one output and stall the watcher behind the post-call `forward`. Hot-reload
    /// (in `reload.rs`) deliberately uses the inverse pattern — a single batched `Input::ConfigDiff`
    /// — because reload diffs are typically small. Revisit if those diffs grow large enough to stall
    /// the watcher behind a single `forward`.
    ///
    /// No bin-side reconciliation: the engine owns `name → id` resolution through its registry's
    /// `by_name` index. The `SubAttached` diagnostics are pure operator narration, logged via
    /// `forward`.
    ///
    /// Returns [`ControlFlow::Break`] if any `forward` observed a downstream channel disconnect
    /// (actuator-thread death surfaces as `effects_tx` returning `Err(Disconnected)`). On `Break`
    /// we run [`Self::begin_shutdown`] before returning — an attached Sub leaves the Profile in a
    /// Seed-Verifying state with an armed `ProbeSlot`, and a caller that just drops the driver would
    /// trip `ProbeSlot::drop`'s linear-edge tripwire. Containing the probe drain inside
    /// `run_initial_attach` keeps the lifecycle discipline encapsulated; the caller (`app.rs`) stays
    /// a thin branch on the `ControlFlow` return.
    pub(crate) fn run_initial_attach(&mut self) -> ControlFlow<()> {
        let now = Instant::now();
        // Built up front: `self.step` needs `&mut self`, so the `&self` borrow on
        // `loader.current_config` cannot be held across the loop.
        let requests: Vec<_> =
            self.loader.current_config().active_watches().map(SubSpec::to_attach_request).collect();
        for request in requests {
            if self.step(Input::AttachSub(request), now).is_break() {
                let _ = self.begin_shutdown();
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// Loop wrapping [`Self::tick`] until shutdown.
    ///
    /// MUST NOT be wrapped in `catch_unwind`: `ProbeSlot`'s in-unwind silence (`specter_core::probe`)
    /// depends on a mid-`step` panic being fatal — catching it here would let the daemon carry on
    /// with a probe-bearing state torn down mid-flight.
    pub fn run(&mut self) -> ExitReason {
        loop {
            match self.tick() {
                TickOutcome::Continue => {}
                TickOutcome::Shutdown => return ExitReason::Shutdown,
            }
        }
    }

    /// Inline dispatch for a single signal value drained off the Reactor's `TOKEN_SIGNAL` arm.
    ///
    /// Production wrapper: delegates to [`Self::dispatch_signal_with`] with the real
    /// `std::process::exit` as the escalation closure. Tests call the `_with_exit_fn` variant
    /// directly with a recording closure so the test process survives the assertion.
    ///
    /// Returns [`ControlFlow::Continue`] for SIGHUP (the reload either applies or fails — both are
    /// non-terminal) AND for the first SIGINT/SIGTERM (shutdown initiated; the driver stays alive
    /// through the actuator's grace and exits via [`reactor::DrainedTick::actuator_gone`] when the
    /// actuator-thread closure drops its sender). Returns [`ControlFlow::Break`] only for the
    /// second-within-window (hard-exit escalation) — only reachable from tests because production's
    /// `exit_fn` does not return.
    ///
    /// Called from [`tick`]'s signal-drain pass: the Reactor's `TOKEN_SIGNAL` arm hands every queued
    /// signum to this method in arrival order. No cross-thread coordination, no global-handler racing
    /// — the dispatch runs on the same thread that owns the engine.
    pub(crate) fn dispatch_signal(&mut self, signal: i32, now: Instant) -> ControlFlow<()> {
        self.dispatch_signal_with(signal, now, |code| std::process::exit(code))
    }

    /// Test-friendly variant of [`Self::dispatch_signal`] that takes an injectable `exit_fn` closure
    /// in place of [`std::process::exit`]. Production calls this with `|code|
    /// std::process::exit(code)`; tests pass a closure that records the requested exit code so the
    /// test runner survives the hard-exit branch.
    ///
    /// The pure signal-classification work runs in [`resolve_signal`] against `&mut
    /// self.first_termination` and `&self.actuator_io`; this method then resolves the action's outer
    /// effect (the SIGHUP arm calls [`Self::reload`]; the first SIGINT/SIGTERM arm continues — the
    /// driver stays alive through the actuator's grace and exits via the actuator-gone signal on
    /// `effect_complete_rx`; the second-within-window arm escalates to `exit_fn` and returns `Break`
    /// for test sanity). Splitting the work this way lets the inner function take field references
    /// that don't conflict with the `&mut self` the reload arm needs — the borrow checker is
    /// satisfied because the two borrows are disjoint in time.
    ///
    /// **`SignalAction::Shutdown` returns `Continue`.** The first termination signal pulses
    /// `shutdown_actuator_tx` and arms `first_termination` (the IPC-mutating-verb gate; see
    /// [`crate::ipc::protocol::WireErrorCode::ShuttingDown`]) but does NOT exit the loop. The driver
    /// keeps ticking through the actuator's SIGTERM → grace → SIGKILL → reap-drain phases; the
    /// actuator's eventual exit drops its `WakingSink`'s `Sender<Input>` clone, which surfaces on
    /// the driver's next `try_recv` as Disconnected → `DrainedTick.actuator_gone = true` → tick body
    /// routes through [`Self::begin_shutdown`]. `SignalPipe` lives inside the Reactor (inside this
    /// driver), so the second-tap hard-exit handshake stays installed across the entire
    /// actuator-grace window — no handshake is orphaned mid-grace.
    pub(crate) fn dispatch_signal_with<F: FnOnce(i32)>(
        &mut self, signal: i32, now: Instant, exit_fn: F,
    ) -> ControlFlow<()> {
        let action =
            resolve_signal(signal, now, &mut self.first_termination, &self.actuator_io, exit_fn);
        match action {
            SignalAction::None | SignalAction::Shutdown => ControlFlow::Continue(()),
            SignalAction::Reload => {
                // A refused file is said by the log alone: a signal has no one to answer. The only
                // way out of `Continue` here is the apply's `forward` meeting a shutdown — its
                // `Break` returns through this method so the outer tick resolves to `Shutdown`.
                self.reload(state::ReloadTrigger::Sighup, now).unwrap_or(ControlFlow::Continue(()))
            }
            SignalAction::HardExit => ControlFlow::Break(()),
        }
    }

    /// Cancel-first shutdown teardown, run once when [`Self::tick`] resolves to shutdown (operator
    /// signal or sensor disconnect).
    ///
    /// The linear `ProbeSlot` Drop tripwire panics if the `Engine` is dropped (the bin's
    /// `drop(driver)`) with a probe still armed, and a graceful shutdown routinely coincides with
    /// one in flight (settle / verify / rebase / descent). Disarm every owner's slot and forward
    /// the resulting `Cancel`s to the prober — the same disarm-then-`Cancel` discipline the engine
    /// applies to its internal abandon sites, now at the process boundary. After this returns the
    /// engine holds no armed probe, so dropping it is silent and [`TickOutcome::Shutdown`] means
    /// "drained, safe to tear down".
    #[must_use]
    fn begin_shutdown(&mut self) -> TickOutcome {
        let out = self.engine.cancel_all_probes();
        // INVARIANT: cancel_all_probes emits exclusively `ProbeOp::Cancel` ops (see
        // `engine::probe::cancel_owner_probe` — the disarm-then-`Cancel` choke this drain iterates
        // over). `watch_ops` and `effects` are therefore structurally empty: `forward` answers no
        // watch op, so the instant it is handed is never read, and sends nothing to the actuator,
        // so its `ControlFlow` is structurally `Continue`. The cancels dispatch through `forward`'s
        // probe arm directly to the prober (no channel, no shutdown race), so the discard is
        // intentional. A future refactor adding non-probe ops to `cancel_all_probes` must thread
        // `Break` here.
        debug_assert!(
            out.watch_ops.is_empty() && out.effects().is_empty(),
            "cancel_all_probes must emit only ProbeOp::Cancel",
        );
        let _ = self.forward(out, Instant::now());
        TickOutcome::Shutdown
    }
}

/// Outcome of [`resolve_signal`]: what side effect the caller owes the engine driver after the inner
/// function's classification + actuator-coord pulse has run.
///
/// The pure inner function returns this discriminator; the wrapping method
/// ([`EngineDriver::dispatch_signal_with`]) then runs the lifecycle effect tied to each arm. This
/// split keeps the inner function pure (only touches `first_termination` + `actuator_io`) so unit
/// tests can exercise every branch without constructing a full [`EngineDriver`].
#[derive(Debug, Eq, PartialEq)]
enum SignalAction {
    /// Unknown signal. The dispatch caller returns [`ControlFlow::Continue`].
    None,
    /// SIGHUP. The dispatch caller runs `reload` with [`state::ReloadTrigger::Sighup`].
    Reload,
    /// First SIGINT/SIGTERM observed (or first after the [`crate::signals::HARD_EXIT_WINDOW`]
    /// expired). The inner function has already armed `first_termination`, logged the observation,
    /// and pulsed `shutdown_actuator_tx`. The dispatch caller returns [`ControlFlow::Continue`] —
    /// the driver stays alive through the actuator's grace and exits via the actuator-gone signal
    /// on `effect_complete_rx` (see [`reactor::DrainedTick::actuator_gone`]).
    Shutdown,
    /// Second SIGINT/SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`]. The inner function
    /// pre-empted the actuator's grace, waited on the confirm pulse, and called
    /// `exit_fn(HARD_EXIT_CODE)`. Production's `exit_fn` does not return; this variant is only
    /// reachable from tests passing a recording closure. The dispatch caller returns
    /// [`ControlFlow::Break`] so the test's outer loop can observe the hard-exit intent and resolve
    /// to [`TickOutcome::Shutdown`].
    HardExit,
}

/// Pure dispatch core for [`EngineDriver::dispatch_signal_with`].
///
/// Separated from the method so the borrow checker can hold `&mut first_termination` + `&io`
/// simultaneously without conflicting with the `&mut self` that the SIGHUP arm's outer effect
/// ([`EngineDriver::reload`]) needs — the inner function returns its action discriminator, then drops
/// every borrow before the caller takes the `&mut self` it needs for the reload step.
fn resolve_signal<F: FnOnce(i32)>(
    signal: i32, now: Instant, first_termination: &mut Option<Instant>, io: &ActuatorIO, exit_fn: F,
) -> SignalAction {
    use crate::signals::{HARD_EXIT_CODE, HARD_EXIT_WINDOW, HARD_SHUTDOWN_CONFIRM_TIMEOUT};
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    match signal {
        SIGHUP => {
            tracing::info!("SIGHUP — config reload");
            SignalAction::Reload
        }
        SIGINT | SIGTERM => {
            if let Some(previous) = *first_termination
                && now.duration_since(previous) < HARD_EXIT_WINDOW
            {
                // `eprintln!`, not the log: `process::exit` runs no destructor, so the log file's
                // writer dies with the process, and what it has queued with it.
                eprintln!(
                    "specter: second termination within {}s — exiting hard",
                    HARD_EXIT_WINDOW.as_secs(),
                );
                // Pre-empt the actuator's SIGTERM grace so it SIGKILLs running children before we
                // abort the process — otherwise stubborn children survive as PID-1 orphans.
                let _ = io.hard_shutdown_actuator_tx.try_send(());
                // Wait for the actuator's "phase 3 SIGKILL fanout complete" pulse. Three terminal
                // paths, all OK:
                //   - `Ok(())` — confirmation received; the kernel has been told to kill every
                //     running child.
                //   - `Err(Disconnected)` — actuator thread already exited (sender dropped); kernel
                //     reap pending, parent safe to die.
                //   - `Err(Timeout)` — a wedged actuator: the daemon exits, and a command the fanout
                //     missed runs on, reparented.
                let _ = io.hard_shutdown_done_rx.recv_timeout(HARD_SHUTDOWN_CONFIRM_TIMEOUT);
                exit_fn(HARD_EXIT_CODE);
                SignalAction::HardExit
            } else {
                *first_termination = Some(now);
                tracing::info!(signal = signal, "termination signal — shutdown initiated");
                let _ = io.shutdown_actuator_tx.try_send(());
                SignalAction::Shutdown
            }
        }
        _ => SignalAction::None,
    }
}

#[cfg(test)]
mod tests {
    //! Engine-driver unit tests — single-tick drive of [`EngineDriver`] over the [`TestRig`]
    //! mio-integrated harness.
    //!
    //! The rig constructs a real [`mio::Poll`] via [`Reactor::new`] and mints the Hub's [`Registry`]
    //! clone through [`Reactor::registry_clone`]; it runs against the sensor crate's
    //! [`MockFsWatcher`] (whose socketpair-backed `AsFd` surface lets reactor-integration tests run
    //! against a real reactor without any platform watcher backend). Tests inject `FsEvent`s through
    //! `reactor.watcher_mut().inject(...)`, drive signals through [`EngineDriver::dispatch_signal`]
    //! directly (real signals would race nextest's process-wide handlers), and exercise IPC through
    //! a real bound socket on a tempdir path.

    use super::WakeHandle;
    use super::ipc::conns::{ACCEPT_CAP, ConnRole, MissedWindow};
    use super::ipc::hub::{EnqueueOutcome, MAX_IPC_CONNS, TOKEN_CONN_BASE};
    use super::state::ReloadTrigger;
    use super::{EngineDriver, Hub, Reactor, TickOutcome};
    use crate::actuator::ActuatorIO;
    use crate::app::CliLogOverrides;
    use crate::ipc::protocol::{ResponsePayload, WireErrorCode, WireId, WireRequest};
    use crate::ipc::wire::{WireDiagnostic, WireLine, WireTime};
    use crate::loader::Loader;
    use crate::testkit::mint;
    use compact_str::CompactString;
    use crossbeam::channel::Sender;
    use specter_actuator::RunWiring;
    use specter_config::{Config, FileMetadata, LogConfig};
    use specter_core::testkit::{
        covered_at, dir_snapshot, dir_snapshot_nested, effect, key, leaf, proven, segment_observed,
    };
    use specter_core::{
        ClassSet, Departure, Diagnostic, Effect, EntryKind, EntryStat, FsEvent, FsIdentity, Input,
        OverflowScope, ProbeRequest, ProfileId, ResourceId, Stamp, StateLabel, StepOutput, Sub,
        SubAttachAnchor, SubId, SubRef, SubtreeScan, WatchFailure, WatchOp, WatchOutcome,
    };
    use specter_engine::Engine;
    use specter_engine::testkit::{
        DEFAULT_EVENTS, MAX_SETTLE, SETTLE, Verify, answer_probe, attach, attach_returning,
        attach_seeded, drain_due, pre_place_dir, probe_requests, profile_of, seed_to_idle, verify,
    };
    use specter_sensor::FsWatcher;
    use specter_sensor::testkit::{MockFsWatcher, MockProber, PacedMockFsWatcher};
    use std::io::{Read, Write};
    use std::ops::ControlFlow;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    // ============================================================
    // Fixtures + rig
    // ============================================================

    /// Sentinel meta used in fixtures whose config file may not exist on disk. Inode 0 is reserved
    /// by every supported kernel and `mode = 0` cannot occur in a real lstat (the kernel always sets
    /// file-type bits); this value never compares equal to a real [`FileMetadata::from_path`]
    /// capture, so tests that *do* exercise the meta-rotation path can assert "rotated to a real
    /// value" by comparing against a fresh [`FileMetadata::from_path`] (which differs from this
    /// sentinel in every field).
    fn dummy_metadata() -> FileMetadata {
        FileMetadata {
            inode: 0,
            device: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            size: 0,
            mode: 0,
            uid: 0,
            gid: 0,
        }
    }

    /// Bundle of handles a test holds to drive [`EngineDriver`] without the [`crate::app`]
    /// orchestration layer.
    ///
    /// Field order is the drop order — the driver (owning the Hub and Reactor) drops before
    /// `_temp_dir`, so the listener fd closes before the tempdir reaps the socket file.
    struct TestRig<W: FsWatcher = MockFsWatcher> {
        driver: EngineDriver<W>,
        /// Held so the actuator-thread side of the bundle survives — `ActuatorIO::pair` returns the
        /// consumer halves here; without holding them, the driver's `effects_tx` senders would
        /// observe Disconnected on the first `try_send`.
        actuator_side: RunWiring,
        /// Shared `Arc<MockProber>` clone the driver received as the `Arc<dyn Prober>`. Tests use
        /// this clone to drain `take_submitted` / `take_cancelled` recordings.
        prober: Arc<MockProber>,
        /// Producer-side handle for the prober response channel. Tests `send` here followed by
        /// `waker.wake()` to simulate the production [`crate::app::WakingProberResponseSender`]'s
        /// send-then-wake protocol.
        prober_response_tx: Sender<Input>,
        /// Producer-side handle for the effect completion channel. Same send-then-wake protocol as
        /// `prober_response_tx`.
        ///
        /// Wrapped in [`Option`] so [`TestRig::drop_effect_complete_tx`] can take the sender out —
        /// simulating the production `WakingSink::Drop` close-then-wake edge that closes the channel
        /// when the actuator thread exits. Production code reaches via
        /// [`TestRig::effect_complete_tx`]; the take helper drops the only sender so the reactor's
        /// `effect_complete_rx` observes Disconnected on the next `try_recv`.
        effect_complete_tx: Option<Sender<Input>>,
        /// Shared [`WakeHandle`] clone minted via [`Reactor::wake_handle`]. The Reactor's `waker`
        /// field is the canonical anchor; the rig holds this clone, the prober + effect sinks (when
        /// wired by individual tests) hold further clones. Tests fire `waker.wake()` after writing
        /// to `prober_response_tx` / `effect_complete_tx` to mirror the production wake-after-send
        /// semantics.
        waker: WakeHandle,
        /// Bound socket path. Tests may [`UnixStream::connect`] here to drive IPC clients. Lives
        /// through the rig's lifetime so the socket file survives until `_temp_dir` drops.
        socket_path: PathBuf,
        /// Tempdir guard — last field so the driver (and its Hub's listener fd) drops before the
        /// tempdir reaps the socket file.
        _temp_dir: tempfile::TempDir,
    }

    /// [`rig_with`] a fresh `MockFsWatcher`, with its socketpair-backed readiness substrate.
    fn rig_for(config: Config, config_path: PathBuf) -> TestRig {
        rig_with(MockFsWatcher::new(), config, config_path)
    }

    /// Build a [`TestRig`] over `watcher` for the supplied config + `config_path`. Every other
    /// kernel-side resource is freshly allocated per call: a bound `UnixListener`, a fresh
    /// `mio::Poll` (via [`Reactor::new`]), the Hub's `Registry` clone (via
    /// [`Reactor::registry_clone`]), a [`WakeHandle`] clone (via [`Reactor::wake_handle`]), a fresh
    /// `Signals` iterator, and two unbounded crossbeam channels for the wake'd Input streams.
    fn rig_with<W: FsWatcher>(watcher: W, config: Config, config_path: PathBuf) -> TestRig<W> {
        let temp_dir = tempfile::TempDir::new().expect("tempdir");
        let socket_path = temp_dir.path().join("specter-test.sock");
        let listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind tmp ipc socket");
        let signals = crate::signals::register_signal_handlers().expect("signal pipe init");
        let (prober_response_tx, prober_response_rx) = crossbeam::channel::unbounded::<Input>();
        let (effect_complete_tx, effect_complete_rx) = crossbeam::channel::unbounded::<Input>();
        let reactor = Reactor::new(watcher, None, signals, prober_response_rx, effect_complete_rx)
            .expect("reactor init");
        // Mint the Registry clone + WakeHandle BEFORE the reactor moves into the driver constructor
        // — once moved, the borrows are no longer reachable.
        let registry_for_ipc = reactor.registry_clone().expect("registry clone");
        let waker = reactor.wake_handle();
        let ipc = Hub::new(listener, registry_for_ipc).expect("ipc server init");
        let prober: Arc<MockProber> = Arc::new(MockProber::new());
        let (actuator_io, actuator_side) = ActuatorIO::pair();

        let log_config = config.log.clone();
        // Stderr's log whatever the config names: a file's would open the path and start a writer
        // each reload reopens through. Its subscriber is dropped, installed nowhere: no rig races
        // another for the global subscriber, and a reload's level is stored where nothing loads it.
        let (_, log_handle, _) =
            crate::log::build(&LogConfig::default()).expect("stderr's log builds");
        let loader = Loader::new(config, log_config, dummy_metadata());

        let driver = EngineDriver::new(
            Engine::new(),
            loader,
            config_path,
            socket_path.clone(),
            CliLogOverrides::default(),
            log_handle,
            prober.clone(),
            actuator_io,
            ipc,
            reactor,
        );

        TestRig {
            driver,
            actuator_side,
            prober,
            prober_response_tx,
            effect_complete_tx: Some(effect_complete_tx),
            waker,
            socket_path,
            _temp_dir: temp_dir,
        }
    }

    impl<W: FsWatcher> TestRig<W> {
        /// Borrow the effect-complete sender for test injection. Panics if the sender has already
        /// been taken via [`Self::drop_effect_complete_tx`].
        fn effect_complete_tx(&self) -> &Sender<Input> {
            self.effect_complete_tx.as_ref().expect("effect_complete_tx already taken")
        }

        /// Simulate the actuator-thread closure exiting: drop the rig's `effect_complete_tx` clone,
        /// the same edge the production [`super::WakingSink::Drop`] lands. The Reactor's
        /// `effect_complete_rx` observes [`crossbeam::channel::TryRecvError::Disconnected`] on the
        /// next `try_recv`, surfacing as [`super::reactor::DrainedTick::actuator_gone`] `== true`.
        ///
        /// Call [`super::WakeHandle::wake`] (via `rig.waker.wake()`) after this to mirror the
        /// Drop-fired wake edge that production's `WakingSink::Drop` pulses post-close. Panics if
        /// already taken.
        fn drop_effect_complete_tx(&mut self) {
            self.effect_complete_tx.take().expect("effect_complete_tx already taken");
        }
    }

    /// Single-watch config used by attach / reload / IPC tests.
    fn config_with_one_watch(path: &std::path::Path) -> Config {
        let toml = format!(
            r#"
[log]
level = "warn"

[[watch]]
name      = "build"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
"#,
            path.display(),
        );
        Config::from_str(&toml).expect("test config parses")
    }

    /// Dynamic single-watch config. Brace expansion makes `is_dynamic` auto-detect; the lowering
    /// anchors at the literal prefix verbatim (dynamic paths are parse-only, never canonicalised),
    /// so the tempdir is just a unique absolute prefix.
    fn config_with_one_discovery(path: &std::path::Path) -> Config {
        let toml = format!(
            r#"
[log]
level = "warn"

[[watch]]
name      = "logs"
path      = "{}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
"#,
            path.display(),
        );
        Config::from_str(&toml).expect("test config parses")
    }

    /// Connect a [`UnixStream`] client to the rig's bound socket. The stream is left in blocking
    /// mode by default (callers can flip it non-blocking if they want to interleave reads with
    /// `tick`s) and carries a short read timeout so a non-arriving response surfaces as a
    /// `WouldBlock`-style error rather than hanging the test.
    fn ipc_connect(rig: &TestRig) -> UnixStream {
        let client = UnixStream::connect(&rig.socket_path).expect("connect to rig socket");
        client.set_read_timeout(Some(Duration::from_millis(50))).expect("set read timeout");
        client
    }

    /// Pre-arm a zero-duration block timeout on the next `tick` by flagging `config_settle_until =
    /// Some(now)`. The settle-expiry helper consumes the slot once the tick passes its expiry check,
    /// so each call covers exactly one tick — the timeout collapses to `Duration::ZERO`,
    /// `mio::Poll::poll` returns immediately, and the drain pass runs without waiting on a real
    /// deadline.
    fn arm_zero_timeout(rig: &mut TestRig) {
        rig.driver.config_settle_until = Some(Instant::now());
    }

    /// Drive the rig's tick to the deadline, polling for a complete LF-delimited JSON response on
    /// `client`. Returns the parsed [`ResponsePayload`] or `None` on timeout. Each loop iteration
    /// arms a zero-duration block timeout (so `tick` returns promptly) and reads whatever bytes the
    /// kernel has buffered.
    fn run_until_response(rig: &mut TestRig, client: &mut UnixStream) -> Option<ResponsePayload> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf: Vec<u8> = Vec::new();
        while Instant::now() < deadline {
            arm_zero_timeout(rig);
            let _ = rig.driver.tick();
            let mut chunk = [0u8; 1024];
            match client.read(&mut chunk) {
                Ok(0) => return None,
                Ok(count) => {
                    buf.extend_from_slice(&chunk[..count]);
                    if let Some(newline) = buf.iter().position(|&b| b == b'\n') {
                        let line = &buf[..newline];
                        return Some(
                            serde_json::from_slice(line).expect("response payload parses as JSON"),
                        );
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Write a [`WireRequest`] LF-delimited to a client stream.
    fn write_request(client: &mut UnixStream, request: &WireRequest) {
        let mut bytes = serde_json::to_vec(request).expect("serialize wire request");
        bytes.push(b'\n');
        client.write_all(&bytes).expect("write request");
    }

    /// Round-trip a single request → response over `client`, driving the rig's tick loop until the
    /// response surfaces. Panics on timeout (every covered verb completes within milliseconds).
    fn ipc_round_trip(
        rig: &mut TestRig, client: &mut UnixStream, request: &WireRequest,
    ) -> ResponsePayload {
        write_request(client, request);
        run_until_response(rig, client).expect("IPC response within test deadline")
    }

    // ============================================================
    // Empty-tick + shutdown semantics
    // ============================================================

    /// First SIGTERM dispatched directly via [`EngineDriver::dispatch_signal`] returns
    /// [`ControlFlow::Continue`] (NOT `Break`) and arms [`EngineDriver::first_termination`]. The
    /// first termination signal keeps the loop running — the actuator's grace pipeline runs to
    /// completion, and the loop only closes via the actuator-gone signal
    /// ([`super::reactor::DrainedTick::actuator_gone`]), surfaced when the actuator-thread's
    /// `WakingSink::Drop` closes the effect-completion channel and `try_recv` observes Disconnected.
    /// The pure dispatch-classification path is also pinned by `resolve_signal` below; this test
    /// covers the method-level wrapper from the rig's surface.
    #[test]
    fn dispatch_signal_first_sigterm_continues_loop_and_arms_first_termination() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let outcome = rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, Instant::now());
        assert_eq!(outcome, ControlFlow::Continue(()));
        assert!(
            rig.driver.first_termination.is_some(),
            "first SIGTERM arms first_termination (the IPC-mutating-verb gate)",
        );
        // Probe drain has no work (no Sub attached). begin_shutdown is safe to call regardless —
        // pins that the cancel-first drain is idempotent when no probes are armed and silences the
        // linear ProbeSlot Drop tripwire on rig teardown.
        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // Shutdown lifecycle — driver-owns-grace
    // ============================================================

    /// The first SIGINT keeps the loop running. After [`EngineDriver::dispatch_signal`] arms
    /// `first_termination` and pulses `shutdown_actuator_tx`, a subsequent [`EngineDriver::tick`]
    /// returns [`TickOutcome::Continue`] (NOT `Shutdown`) — the driver stays alive through the
    /// actuator's grace pipeline. The shutdown only closes the loop via the actuator-gone signal
    /// ([`super::reactor::DrainedTick::actuator_gone`]), exercised by
    /// [`effect_complete_disconnect_with_wake_surfaces_tick_outcome_shutdown`].
    #[test]
    fn first_sigint_does_not_close_tick_loop() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let outcome = rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert_eq!(outcome, ControlFlow::Continue(()));
        assert!(rig.driver.first_termination.is_some(), "first SIGINT arms first_termination");

        arm_zero_timeout(&mut rig);
        let tick_outcome = rig.driver.tick();
        assert_eq!(
            tick_outcome,
            TickOutcome::Continue,
            "post-SIGINT tick continues — the actuator-gone signal has not landed",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// After the driver observes a SIGINT, mutating IPC verbs (`Reload`, `Disable`, `Enable`) refuse
    /// with [`WireErrorCode::ShuttingDown`]. Read-only verbs and `Subscribe` continue working —
    /// verifies the gate is precisely scoped to mutating verbs.
    ///
    /// The gate lives at the top of `on_ipc_line` on `first_termination.is_some()`; the test arms
    /// `first_termination` via `dispatch_signal` then issues a `Reload` request and asserts the
    /// structured `ShuttingDown` reply.
    #[test]
    fn ipc_reload_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Reload);
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::ShuttingDown);
                assert!(
                    error.contains("shutting down"),
                    "error carries the shutdown detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::ShuttingDown), got {other:?}"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    /// `Disable` and `Enable` mid-shutdown both refuse with [`WireErrorCode::ShuttingDown`]. Pinned
    /// together with `Reload` because the gate matches on the same `WireRequest` variant tuple; a
    /// regression splitting that tuple would surface here.
    ///
    /// Setup attaches a real `build` watch so `Disable` has a concrete target (the gate runs before
    /// any name resolution, but pinning against an attached Sub keeps the test honest against future
    /// refactors that might invert the order).
    #[test]
    fn ipc_disable_and_enable_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("build").is_some());

        let _ = rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let disable_reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Disable { name: CompactString::const_new("build") },
        );
        match disable_reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::ShuttingDown);
                assert!(
                    error.contains("shutting down"),
                    "Disable refusal carries the shutdown detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::ShuttingDown) for Disable, got {other:?}"),
        }
        // The Sub stayed attached — the gate refused the verb before the engine surface mutated.
        assert!(
            rig.driver.engine.subs().find_by_name("build").is_some(),
            "Disable refused without touching engine state",
        );
        assert!(
            rig.driver.disabled_runtime.is_empty(),
            "Disable refused without recording an override",
        );

        let enable_reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Enable { name: CompactString::const_new("build") },
        );
        match enable_reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::ShuttingDown);
                assert!(
                    error.contains("shutting down"),
                    "Enable refusal carries the shutdown detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::ShuttingDown) for Enable, got {other:?}"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    /// The actuator-gone signal: dropping the effect-completion channel's last sender (the production
    /// `WakingSink::Drop` close edge) and firing the wake (the production Drop-fired wake edge)
    /// surfaces as [`super::reactor::DrainedTick::actuator_gone`] `== true` on the next tick, which
    /// routes through [`EngineDriver::begin_shutdown`] and returns [`TickOutcome::Shutdown`]. This
    /// is the load-bearing close edge that makes [`EngineDriver::run`] exit when the actuator thread
    /// terminates — the structural foundation of the driver-owns-shutdown-lifecycle refactor.
    #[test]
    fn effect_complete_disconnect_with_wake_surfaces_tick_outcome_shutdown() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.drop_effect_complete_tx();
        rig.waker.wake().expect("fire wake edge");

        arm_zero_timeout(&mut rig);
        let outcome = rig.driver.tick();
        assert_eq!(
            outcome,
            TickOutcome::Shutdown,
            "actuator-gone via channel-disconnect resolves to Shutdown",
        );
        // No `begin_shutdown` call: `TickOutcome::Shutdown` already ran the cancel-first probe drain
        // inside the tick body.
    }

    // ============================================================
    // Bounded accept loop — cap-hit re-arm under EPOLLET
    // ============================================================

    #[test]
    fn drain_accept_bound_and_rearm_drains_burst_across_ticks() {
        // 24 clients = 3x MAX_IPC_CONNS — exceeds the per-tick bound (16 iterations) so the cap-hit
        // re-arm path runs. First tick hits the bound after 16 accepts (8 inserts + 8 Busy refusals
        // against the now-full conn map); reregister re-fires TOKEN_LISTENER for the next tick, which
        // drains the remaining 8 (all Busy).
        const N_CLIENTS: usize = 24;

        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let mut clients: Vec<_> = (0..N_CLIENTS).map(|_| ipc_connect(&rig)).collect();

        // Drive a bounded number of ticks; the cap-hit re-arm guarantees forward progress within
        // O(N_CLIENTS / MAX_IPC_CONNS) ticks. Generous deadline because mio's poll latency varies
        // in CI.
        let mut spins = 0;
        while spins < 16 {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            spins += 1;
        }

        // The conns the hub holds, of the tokens the burst's accepts could mint.
        let held = |rig: &TestRig| {
            (0..N_CLIENTS)
                .filter(|&i| rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE + i)).is_some())
                .count()
        };
        assert_eq!(held(&rig), MAX_IPC_CONNS, "the cap's worth taken, and none past it");
        // A listener queues its clients first in, first out (xnu `bsd/kern/uipc_socket2.c` and
        // FreeBSD `sys/kern/uipc_socket.c` `soisconnected`, Linux `net/unix/af_unix.c`
        // `unix_stream_connect`), so each client past the cap's worth is told it is refused: the
        // last eight once the bound's re-arm brings the listener back, since no client connects after
        // the first tick to report it.
        for client in &mut clients[MAX_IPC_CONNS..] {
            let reply = run_until_response(&mut rig, client);
            assert!(
                matches!(reply, Some(ResponsePayload::Err { code: WireErrorCode::Busy, .. })),
                "a client past the cap is refused busy: {reply:?}",
            );
        }

        // Drop all clients; surviving conns terminate via EOF detection.
        drop(clients);
        for _ in 0..16 {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            if held(&rig) == 0 {
                break;
            }
        }
        assert_eq!(held(&rig), 0, "all conns drained after client disconnect");

        let _ = rig.driver.begin_shutdown();
    }

    /// Set the soft open-file limit to `soft`, the hard one kept. A test process is its own: nextest
    /// runs each test in a process of its own, and the limit is the process's.
    fn set_open_file_limit(soft: u64) {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
        setrlimit(Resource::RLIMIT_NOFILE, soft, hard).expect("setrlimit");
    }

    /// A client that connects when no descriptor is free is refused with a busy line, and the daemon
    /// lives to answer the next.
    #[test]
    fn a_client_with_no_descriptor_free_is_refused_busy_and_the_next_answered() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let mut refused = ipc_connect(&rig);
        set_open_file_limit(256);
        let held: Vec<std::fs::File> =
            std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect();
        arm_zero_timeout(&mut rig);
        assert_eq!(rig.driver.tick(), TickOutcome::Continue, "the daemon lives");
        assert!(
            matches!(
                run_until_response(&mut rig, &mut refused),
                Some(ResponsePayload::Err { code: WireErrorCode::Busy, .. })
            ),
            "the client is told it was refused",
        );
        assert!(
            rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).is_none(),
            "the refused client holds no conn",
        );

        drop(held);
        let mut next = ipc_connect(&rig);
        let reply = ipc_round_trip(&mut rig, &mut next, &WireRequest::Status);
        assert!(
            matches!(reply, ResponsePayload::Status(_)),
            "the next client is answered: {reply:?}"
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// An accept that goes on failing holds the listener back a pause at a time, where reading it
    /// at once would spin the driver; once the error clears, the client still queued is taken and
    /// answered. Not on macOS, where an accept that finds no descriptor drops its connection, so
    /// none is left queued.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_accept_error_that_stands_is_waited_out_a_pause_at_a_time() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let mut queued = ipc_connect(&rig);
        let (soft, _) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
            .expect("getrlimit");
        // Below what the rig holds, so no open succeeds, the spare's given up or not.
        set_open_file_limit(8);
        let start = Instant::now();
        let mut ticks = 0;
        while start.elapsed() < Duration::from_millis(600) {
            // A bound of its own, so a tick returns though nothing else is due.
            rig.driver.config_settle_until = Some(Instant::now() + Duration::from_millis(300));
            assert_eq!(rig.driver.tick(), TickOutcome::Continue, "the daemon lives");
            ticks += 1;
        }
        assert!(ticks <= 12, "{ticks} ticks in 600 ms: the driver spins on the listener");

        set_open_file_limit(soft);
        let reply = ipc_round_trip(&mut rig, &mut queued, &WireRequest::Status);
        assert!(
            matches!(reply, ResponsePayload::Status(_)),
            "the queued client is answered: {reply:?}"
        );

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // arm_writable_interests per-conn failure isolation
    // ============================================================

    #[test]
    fn arm_writable_interests_signature_returns_unit_not_io_result() {
        // Structural contract: the type system enforces that per-conn rearm failures CANNOT propagate
        // as daemon shutdown. A regression that restored `-> io::Result<()>` would fail to type-check
        // at the assignment below.
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let _: () = rig.driver.ipc.arm_writable_interests();

        let _ = rig.driver.begin_shutdown();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn arm_writable_interests_per_conn_failure_terminates_only_failing_conn() {
        // Linux-only: there the kernel fails the rearm in any build, `EPOLL_CTL_MOD` answering ENOENT
        // for a descriptor no longer registered (`fs/eventpoll.c do_epoll_ctl_file`). kqueue's
        // `EV_ADD` registers it again, so on macOS only mio's debug-build association check would
        // fail it. The cross-platform contract is the signature pinned by
        // `arm_writable_interests_signature_returns_unit_not_io_result`.
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let _client_a = ipc_connect(&rig);
        let _client_b = ipc_connect(&rig);
        arm_zero_timeout(&mut rig);
        let _ = rig.driver.tick();

        let token_a = mio::Token(TOKEN_CONN_BASE);
        let token_b = mio::Token(TOKEN_CONN_BASE + 1);

        // Push bytes so both conns are eligible for the rearm pass.
        rig.driver.ipc.conn_mut(token_a).expect("A accepted").write_queue.push_back(b'x');
        rig.driver.ipc.conn_mut(token_b).expect("B accepted").write_queue.push_back(b'x');

        // Force a registry inconsistency on conn A: deregister its stream out-of-band, through a
        // registry on the reactor's selector, leaving the conn entry in the map. The next
        // `reregister` fails, exercising the defer-terminate path.
        let registry = rig.driver.reactor.registry_clone().expect("registry clone");
        let stream_a = &mut rig.driver.ipc.conn_mut(token_a).expect("A accepted").stream;
        registry.deregister(stream_a).expect("deregister A");

        rig.driver.ipc.arm_writable_interests();

        assert!(rig.driver.ipc.conn_ref(token_a).is_none(), "conn A terminated on rearm failure");
        assert!(rig.driver.ipc.conn_ref(token_b).is_some(), "conn B unaffected by A's failure");

        let _ = rig.driver.begin_shutdown();
    }

    /// `Subscribe` stays accessible after the driver observes shutdown — its mutation is bin-local
    /// (flipping `conn.role`) and does not touch engine state. Operators can `specter tail` a
    /// wind-down to observe the actuator's grace + reap-drain diagnostics.
    #[test]
    fn ipc_subscribe_allowed_mid_shutdown() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();

        let _ = rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Subscribe { name: None });
        match reply {
            ResponsePayload::SubscribeAck { sub: None } => {}
            other => panic!("expected SubscribeAck(None) mid-shutdown, got {other:?}"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // run_initial_attach: static / dynamic / mixed / disabled
    // ============================================================

    #[test]
    fn run_initial_attach_attaches_static_sub_and_submits_its_descent_walk() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();

        let sub =
            rig.driver.engine.subs().find_by_name("build").expect("static Sub 'build' attached");
        assert!(rig.driver.engine.subs().get(sub).is_some());

        // No read has shown the path yet, so the attach descends from `/`: the prober is handed the
        // descent's walk.
        let submitted = rig.prober.take_submitted();
        assert_eq!(submitted.len(), 1, "the descent's walk");

        // begin_shutdown drains the armed descent probe so the rig drops silently; production loops
        // to a Shutdown tick which would do the same.
        let _ = rig.driver.begin_shutdown();
    }

    /// Static-only config attaches one Sub per `[[watch]]` into the engine's `by_name` index.
    #[test]
    fn run_initial_attach_attaches_static_only_config() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();

        let sub =
            rig.driver.engine.subs().find_by_name("build").expect("static Sub 'build' attached");
        assert!(rig.driver.engine.subs().get(sub).is_some());

        let _ = rig.driver.begin_shutdown();
    }

    /// A config with a dynamic `[[watch]]` lowers to a template in the one registry.
    #[test]
    fn run_initial_attach_registers_discovery_sub_for_dynamic_watch() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_discovery(temp_dir.path());
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();

        let id = rig.driver.engine.subs().find_by_name("logs").expect("template 'logs' registered");
        let sub = rig.driver.engine.subs().get(id).expect("live Sub");
        assert!(sub.is_template(), "dynamic watch lowers to a template");

        let _ = rig.driver.begin_shutdown();
    }

    /// Mixed static + dynamic config: the initial-attach loop walks the one spec list and registers
    /// both kinds as Subs in one run.
    #[test]
    fn run_initial_attach_handles_mixed_static_and_dynamic() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_text = format!(
            r#"
[log]
level = "warn"

[[watch]]
name      = "build"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"

[[watch]]
name      = "logs"
path      = "{0}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str(&config_text).expect("mixed config parses");
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();

        assert!(rig.driver.engine.subs().find_by_name("build").is_some());
        assert!(rig.driver.engine.subs().find_by_name("logs").is_some());

        let _ = rig.driver.begin_shutdown();
    }

    /// Disabled entries of either kind are skipped at initial attach — the engine's registry never
    /// sees the disabled rows.
    #[test]
    fn run_initial_attach_skips_disabled_entries() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_text = format!(
            r#"
[log]
level = "warn"

[[watch]]
name      = "build"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"

[[watch]]
name      = "build_off"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
enabled   = false

[[watch]]
name      = "logs"
path      = "{0}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"

[[watch]]
name      = "logs_off"
path      = "{0}/disabled/*"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
enabled   = false
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str(&config_text).expect("disabled mix parses");
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();

        let subs = rig.driver.engine.subs();
        assert!(subs.find_by_name("build").is_some());
        assert!(subs.find_by_name("build_off").is_none());
        assert!(subs.find_by_name("logs").is_some());
        assert!(subs.find_by_name("logs_off").is_none());
        assert_eq!(subs.len(), 2);

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // Reload pipeline: SIGHUP → reload
    // ============================================================

    /// Reload against an invalid path keeps the running config — the parse early-return preserves
    /// `loader.current_config`.
    #[test]
    fn reload_with_invalid_path_logs_and_keeps_config() {
        // `/dev/null/no/such` returns ENOTDIR on lstat; the parse never sees the bytes; the
        // early-return preserves running state.
        let config_path = PathBuf::from("/dev/null/no/such/file.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config.clone(), config_path);

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.loader.current_config(), &config);
    }

    /// Empty-diff reload preserves Sub identity: re-saving the same TOML bytes runs the reload
    /// pipeline but the engine's `by_name` resolves to the same `SubId` across the rotation.
    #[test]
    fn reload_with_no_changes_rotates_config_silently() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_text = format!(
            r#"
[[watch]]
name      = "build"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &config_text).unwrap();
        let initial = Config::from_str(&config_text).expect("test config");

        let mut rig = rig_for(initial.clone(), config_path);
        let _ = rig.driver.run_initial_attach();
        let sub_before =
            rig.driver.engine.subs().find_by_name("build").expect("static Sub 'build' attached");

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        let sub_after = rig.driver.engine.subs().find_by_name("build").expect("still attached");
        assert_eq!(sub_before, sub_after);
        assert_eq!(rig.driver.loader.current_config(), &initial);

        let _ = rig.driver.begin_shutdown();
    }

    /// Reload that adds a Sub attaches it through the diff-driven `Input::ConfigDiff` step.
    #[test]
    fn reload_added_watch_attaches_in_engine() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new_text = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
settle    = "100ms"
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_none());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_some());

        let _ = rig.driver.begin_shutdown();
    }

    #[test]
    fn reload_removed_watch_detaches_in_engine() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new_text = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_some());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_none());

        let _ = rig.driver.begin_shutdown();
    }

    /// Reload that adds a dynamic [[watch]] attaches its template.
    #[test]
    fn reload_added_dynamic_watch_attaches_its_template() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = String::new();
        let new_text = format!(
            r#"
[[watch]]
name      = "logs"
path      = "{}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().is_empty());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        let id = rig
            .driver
            .engine
            .subs()
            .find_by_name("logs")
            .expect("template 'logs' attached on reload");
        let sub = rig.driver.engine.subs().get(id).expect("live Sub");
        assert!(sub.is_template());

        let _ = rig.driver.begin_shutdown();
    }

    /// Reload that removes a dynamic [[watch]] detaches its template.
    #[test]
    fn reload_removed_dynamic_watch_detaches_its_template() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = format!(
            r#"
[[watch]]
name      = "logs"
path      = "{}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new_text = String::new();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("logs").is_some());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert!(rig.driver.engine.subs().find_by_name("logs").is_none());

        let _ = rig.driver.begin_shutdown();
    }

    /// Reload editing a dynamic [[watch]]'s command classifies `modified_parameters`, and the real
    /// pipeline rebinds in place: the template and every Sub it minted keep their ids, and each runs
    /// — or stamps — the new program.
    #[test]
    fn reload_modified_dynamic_watch_rebinds_in_place() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(temp_dir.path()).unwrap();
        let block = |exec: &str| {
            format!(
                r#"
[[watch]]
name      = "logs"
path      = "{}/{{a,b}}/access.log"
actions   = [{{ exec = ["{exec}"] }}]
"#,
                root.display(),
            )
        };
        let (initial_text, new_text) = (block("true"), block("echo"));
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        // The pattern's prefix stands in the Tree, so the template attaches at once and its cold
        // Seed walks both matches.
        let segments: Vec<&str> = root.iter().skip(1).filter_map(|s| s.to_str()).collect();
        pre_place_dir(&mut rig.driver.engine, &segments);
        let _ = rig.driver.run_initial_attach();
        let template = rig.driver.engine.subs().find_by_name("logs").expect("template attached");
        let discovery = profile_of(&rig.driver.engine, template);
        let match_dir =
            |inode| covered_at(inode, &[("access.log", leaf(EntryKind::File, inode + 1))]);
        let walk = dir_snapshot_nested(&[("a", match_dir(1)), ("b", match_dir(3))]);
        let _ = seed_to_idle(&mut rig.driver.engine, discovery, &walk, Instant::now());
        let minted: Vec<SubId> = rig.driver.engine.subs().minted(template).collect();
        assert_eq!(minted.len(), 2, "premise: the walk mints both matches");

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        let subs = rig.driver.engine.subs();
        assert_eq!(subs.find_by_name("logs"), Some(template), "the template keeps its id");
        assert_eq!(
            subs.minted(template).collect::<Vec<_>>(),
            minted,
            "and so does every Sub it minted",
        );
        let new_text_config = Config::from_str(&new_text).expect("new parses");
        let new_program = &new_text_config.watches[0].program;
        let runs_new = |sub| {
            subs.get(sub)
                .and_then(Sub::spawn_spec)
                .is_some_and(|spec| spec.program() == new_program)
        };
        assert!(minted.iter().all(|&sub| runs_new(sub)), "each runs the new program");
        let stamped = subs.get(template).and_then(Sub::mint_spec).expect("a template");
        assert_eq!(stamped.parameters().spawn.program(), new_program, "and the template stamps it");

        let _ = rig.driver.begin_shutdown();
    }

    /// Static→dynamic migration via path edit. The target differs across the pair, so the diff
    /// classifies `modified_identity`; the engine swaps the static Sub for a template under the same
    /// name.
    #[test]
    fn reload_static_to_dynamic_migration_swaps_sub_kind() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{}/*"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        let static_sub =
            rig.driver.engine.subs().find_by_name("foo").expect("static Sub 'foo' attached");
        assert!(!rig.driver.engine.subs().get(static_sub).expect("live Sub").is_template());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        let dynamic_sub = rig
            .driver
            .engine
            .subs()
            .find_by_name("foo")
            .expect("template 'foo' attached post-migration");
        assert_ne!(dynamic_sub, static_sub, "wholesale replace, not a rebind");
        assert!(rig.driver.engine.subs().get(dynamic_sub).expect("live Sub").is_template());

        let _ = rig.driver.begin_shutdown();
    }

    /// Dynamic→static migration via path edit — the reverse swap under the same name.
    #[test]
    fn reload_dynamic_to_static_migration_swaps_sub_kind() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let initial_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{}/*"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, &initial_text).unwrap();
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        let dynamic_sub =
            rig.driver.engine.subs().find_by_name("foo").expect("template 'foo' attached");
        assert!(rig.driver.engine.subs().get(dynamic_sub).expect("live Sub").is_template());

        std::fs::write(&config_path, &new_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        let static_sub = rig
            .driver
            .engine
            .subs()
            .find_by_name("foo")
            .expect("static Sub 'foo' attached post-migration");
        assert_ne!(static_sub, dynamic_sub, "wholesale replace, not a rebind");
        assert!(!rig.driver.engine.subs().get(static_sub).expect("live Sub").is_template());

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // Reload: meta rotation discipline
    // ============================================================

    /// Apply-branch reload rotates `loader.config_metadata` to the post-edit lstat AND attaches the
    /// added Sub.
    #[test]
    fn reload_rotates_config_metadata_on_apply_branch() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let text_v1 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let text_v2 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
settle    = "100ms"
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let initial = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();
        assert_eq!(rig.driver.loader.config_metadata(), dummy_metadata());

        std::fs::write(&config_path, &text_v2).unwrap();
        let expected_metadata = FileMetadata::from_path(&config_path).expect("lstat ok");

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.loader.config_metadata(), expected_metadata);
        assert!(rig.driver.engine.subs().find_by_name("b").is_some());

        let _ = rig.driver.begin_shutdown();
    }

    /// Empty-diff reload must still rotate `loader.config_metadata` — otherwise the auto-reload
    /// settle filter would loop against an already-applied edit.
    #[test]
    fn reload_rotates_config_metadata_on_empty_diff_branch() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config_text = format!(
            r#"
[[watch]]
name      = "build"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &config_text).unwrap();
        let initial = Config::from_str(&config_text).expect("v1 parses");

        let mut rig = rig_for(initial.clone(), config_path.clone());
        let _ = rig.driver.run_initial_attach();
        let sub_before = rig.driver.engine.subs().find_by_name("build").expect("attached");

        std::fs::write(&config_path, &config_text).unwrap();
        let expected_metadata = FileMetadata::from_path(&config_path).expect("lstat ok");
        assert_ne!(expected_metadata, dummy_metadata());

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.loader.config_metadata(), expected_metadata);
        assert_eq!(rig.driver.loader.current_config(), &initial);
        let sub_after = rig.driver.engine.subs().find_by_name("build").expect("still attached");
        assert_eq!(sub_before, sub_after);

        let _ = rig.driver.begin_shutdown();
    }

    /// Parse-fail with a successful post-fail lstat rotates `loader.config_metadata` (closes the
    /// chmod-EACCES recovery loop).
    #[test]
    fn reload_parse_failure_rotates_metadata_when_post_fail_lstat_succeeds() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let text_v1 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let metadata_v1 = FileMetadata::from_path(&config_path).expect("v1 lstat ok");
        let config_v1 = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(config_v1.clone(), config_path.clone());
        rig.driver.loader.rotate_metadata_only(metadata_v1);

        // Sleep so mtime advances at least one nanosecond past `metadata_v1` on coarse-resolution
        // filesystems.
        std::thread::sleep(Duration::from_millis(10));
        std::fs::write(&config_path, "not valid toml [[[").unwrap();
        let lstat_v2 = FileMetadata::from_path(&config_path).expect("v2 lstat ok");
        assert_ne!(metadata_v1, lstat_v2);

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.loader.config_metadata(), lstat_v2);
        assert_eq!(rig.driver.loader.current_config(), &config_v1);
    }

    /// Destination mismatch on reload preserves the running log shape in `loader.current_log` — the
    /// log does not move, so the rotation must reflect what is applied.
    #[test]
    fn reload_with_destination_mismatch_preserves_running_log() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let log_path = temp_dir.path().join("specter.log");

        let file_text = format!(
            r#"
[log]
destination = "file"
path        = "{}"
level       = "info"
"#,
            log_path.display(),
        );
        let stderr_text = r#"
[log]
destination = "stderr"
level       = "info"
"#;

        std::fs::write(&config_path, &file_text).unwrap();
        let initial = Config::from_str(&file_text).expect("initial parses");
        let initial_log = initial.log.clone();

        let mut rig = rig_for(initial, config_path.clone());
        rig.driver
            .loader
            .rotate_metadata_only(FileMetadata::from_path(&config_path).expect("v1 lstat ok"));

        assert_eq!(
            rig.driver.loader.current_log().destination,
            specter_config::LogDestination::File
        );

        std::thread::sleep(Duration::from_millis(10));
        std::fs::write(&config_path, stderr_text).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(
            rig.driver.loader.current_log().destination,
            specter_config::LogDestination::File
        );
        assert_eq!(rig.driver.loader.current_log().path, initial_log.path);
    }

    // ============================================================
    // Auto-reload settle pipeline
    // ============================================================

    /// Helper short-circuits when no pulse has armed the deadline.
    #[test]
    fn apply_config_settle_expiry_no_op_when_unarmed() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config.clone(), config_path);

        let snapshot_metadata = rig.driver.loader.config_metadata();
        let _ = rig.driver.apply_config_settle_expiry(Instant::now());
        assert_eq!(rig.driver.config_settle_until, None);
        assert_eq!(rig.driver.loader.config_metadata(), snapshot_metadata);
        assert_eq!(rig.driver.loader.current_config(), &config);
    }

    /// Helper short-circuits when `now < deadline`. Deadline stays armed.
    #[test]
    fn apply_config_settle_expiry_no_op_within_window() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let now = Instant::now();
        let deadline = now + Duration::from_millis(50);
        rig.driver.config_settle_until = Some(deadline);

        let _ = rig.driver.apply_config_settle_expiry(now);

        assert_eq!(rig.driver.config_settle_until, Some(deadline));
    }

    /// `now == deadline` is the boundary case. The deadline is consumed and the lstat filter then
    /// runs.
    #[test]
    fn apply_config_settle_expiry_fires_at_exact_deadline() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, "").unwrap();
        let config = Config::from_str("").expect("empty config parses");
        let real_metadata = FileMetadata::from_path(&config_path).expect("lstat ok");

        let mut rig = rig_for(config, config_path);
        rig.driver.loader.rotate_metadata_only(real_metadata);

        let deadline = Instant::now();
        rig.driver.config_settle_until = Some(deadline);

        let _ = rig.driver.apply_config_settle_expiry(deadline);

        assert_eq!(rig.driver.config_settle_until, None);
        assert_eq!(rig.driver.loader.config_metadata(), real_metadata);
    }

    /// Settle expiry whose lstat agrees with `loader.config_metadata` silently drops the pulse —
    /// the kqueue-parent-spillover case.
    #[test]
    fn apply_config_settle_expiry_skips_reload_on_unchanged_metadata() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config_text = format!(
            r#"
[[watch]]
name      = "build"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &config_text).unwrap();
        let real_metadata = FileMetadata::from_path(&config_path).expect("lstat ok");
        let initial = Config::from_str(&config_text).expect("v1 parses");

        let mut rig = rig_for(initial.clone(), config_path);
        rig.driver.loader.rotate_metadata_only(real_metadata);
        let _ = rig.driver.run_initial_attach();
        let sub_snapshot = rig.driver.engine.subs().find_by_name("build").expect("attached");

        let deadline = Instant::now();
        rig.driver.config_settle_until = Some(deadline);
        let _ = rig.driver.apply_config_settle_expiry(deadline + Duration::from_millis(1));

        assert_eq!(rig.driver.config_settle_until, None);
        assert_eq!(rig.driver.loader.config_metadata(), real_metadata);
        assert_eq!(rig.driver.loader.current_config(), &initial);
        let sub_after = rig.driver.engine.subs().find_by_name("build").expect("still attached");
        assert_eq!(sub_snapshot, sub_after);

        let _ = rig.driver.begin_shutdown();
    }

    /// Settle expiry whose lstat detects drift triggers `reload`, rotating config and meta.
    #[test]
    fn apply_config_settle_expiry_triggers_reload_on_metadata_drift() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let text_v1 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let metadata_v1 = FileMetadata::from_path(&config_path).expect("v1 lstat ok");
        let config_v1 = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(config_v1, config_path.clone());
        rig.driver.loader.rotate_metadata_only(metadata_v1);
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_none());

        let text_v2 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::thread::sleep(Duration::from_millis(10));
        std::fs::write(&config_path, &text_v2).unwrap();
        let lstat_v2 = FileMetadata::from_path(&config_path).expect("v2 lstat ok");
        assert_ne!(metadata_v1, lstat_v2);

        let deadline = Instant::now();
        rig.driver.config_settle_until = Some(deadline);
        let _ = rig.driver.apply_config_settle_expiry(deadline + Duration::from_millis(1));

        assert_eq!(rig.driver.config_settle_until, None);
        assert_eq!(rig.driver.loader.config_metadata(), lstat_v2);
        assert!(rig.driver.engine.subs().find_by_name("a").is_some());
        assert!(rig.driver.engine.subs().find_by_name("b").is_some());
        assert_eq!(rig.driver.loader.current_config().watches.len(), 2);

        let _ = rig.driver.begin_shutdown();
    }

    /// Lstat error routes through the "treat-as-changed" branch: `reload` runs but fails to read;
    /// loader state preserved. Settle slot consumed regardless.
    #[test]
    fn apply_config_settle_expiry_treats_missing_path_as_changed() {
        let config_path = PathBuf::from("/dev/null/no/such/file.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config.clone(), config_path);
        let pre_metadata = rig.driver.loader.config_metadata();

        let deadline = Instant::now();
        rig.driver.config_settle_until = Some(deadline);
        let _ = rig.driver.apply_config_settle_expiry(deadline + Duration::from_millis(1));

        assert_eq!(rig.driver.config_settle_until, None);
        assert_eq!(rig.driver.loader.config_metadata(), pre_metadata);
        assert_eq!(rig.driver.loader.current_config(), &config);
    }

    // ============================================================
    // DriverState reload counters
    // ============================================================

    /// SIGHUP-driven reload bumps with `trigger = Sighup`.
    #[test]
    fn reload_via_sighup_bumps_counters_with_sighup_trigger() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let text_v1 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let text_v2 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let initial = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(initial, config_path.clone());
        let _ = rig.driver.run_initial_attach();

        assert_eq!(rig.driver.driver_state.reload_count, 0);
        assert!(rig.driver.driver_state.last_reload.is_none());

        std::fs::write(&config_path, &text_v2).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.driver_state.reload_count, 1);
        let last_reload =
            rig.driver.driver_state.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Sighup);

        let _ = rig.driver.begin_shutdown();
    }

    /// Auto-reload settle expiry threads `AutoReload` into `reload`.
    #[test]
    fn reload_via_auto_reload_bumps_counters_with_auto_reload_trigger() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let text_v1 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let metadata_v1 = FileMetadata::from_path(&config_path).expect("v1 lstat ok");
        let config_v1 = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(config_v1, config_path.clone());
        rig.driver.loader.rotate_metadata_only(metadata_v1);
        let _ = rig.driver.run_initial_attach();

        assert_eq!(rig.driver.driver_state.reload_count, 0);
        assert!(rig.driver.driver_state.last_reload.is_none());

        let text_v2 = format!(
            r#"
[[watch]]
name      = "a"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "b"
path      = "{0}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        std::thread::sleep(Duration::from_millis(10));
        std::fs::write(&config_path, &text_v2).unwrap();

        let deadline = Instant::now();
        rig.driver.config_settle_until = Some(deadline);
        let _ = rig.driver.apply_config_settle_expiry(deadline + Duration::from_millis(1));

        assert_eq!(rig.driver.driver_state.reload_count, 1);
        let last_reload =
            rig.driver.driver_state.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::AutoReload);

        let _ = rig.driver.begin_shutdown();
    }

    /// Parse-fail reload does NOT bump the counters — the early return short-circuits before
    /// `record_reload`.
    #[test]
    fn reload_does_not_bump_counters_on_parse_fail() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, "not valid toml [[[").unwrap();
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.driver_state.reload_count, 0);
        assert!(rig.driver.driver_state.last_reload.is_none());
    }

    // ============================================================
    // Boot-order lifecycle — initial-attach BEFORE startup-TOCTOU reload
    // ============================================================

    /// [`EngineDriver::run_initial_attach`] runs against the loader's initial config *before* any
    /// [`EngineDriver::reload`] (`Startup`) call. Initial-attach observes an empty engine and
    /// attaches each Sub directly. A subsequent `reload(Startup)` then sees an engine in sync with
    /// the loader — the diff's `added` bucket attaches new entries cleanly, never colliding in
    /// [`specter_core::SubRegistry::insert`]'s `by_name` index.
    ///
    /// Reversing the order would attach the diff's `added` Subs against an empty engine, rotate the
    /// loader to the post-TOCTOU config, and then `run_initial_attach` would walk the rotated loader
    /// and double-attach those entries — tripping the registry's `debug_assert!` on the duplicate
    /// `by_name` insert.
    ///
    /// The test exercises both watch kinds in one pass: the initial config holds one static Sub;
    /// the on-disk drift adds another static Sub AND a dynamic `[[watch]]` (a template). The
    /// `last_reload_via = Startup` assertion is the secondary behavioural pin on the `Startup`
    /// attribution.
    #[test]
    fn startup_drift_after_initial_attach_does_not_double_attach() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let anchor = temp_dir.path().display();

        // Loader's initial config (pre-TOCTOU read).
        let boot_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
"#,
        );
        let boot_config = Config::from_str(&boot_text).expect("boot config parses");

        // On-disk config — TOCTOU drift adds a static Sub `bar` AND a dynamic `[[watch]]` `logs`
        // (lowered to a template). Both kinds exercise the registry `debug_assert!` site under a
        // buggy boot order.
        let drift_text = format!(
            r#"
[[watch]]
name      = "foo"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "bar"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "logs"
path      = "{anchor}/{{a,b}}/access.log"
actions   = [{{ exec = ["true"] }}]
"#,
        );
        std::fs::write(&config_path, &drift_text).unwrap();

        let mut rig = rig_for(boot_config, config_path);

        // Step 1 — initial-attach against the loader's boot config. Engine ends with just `foo`
        // attached.
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("foo").is_some());
        assert!(rig.driver.engine.subs().find_by_name("bar").is_none());
        assert_eq!(rig.driver.engine.subs().len(), 1);

        // Step 2 — startup-TOCTOU reload sees the drifted file, computes `diff(boot, drift)` =
        // `{added: [bar, logs]}`, and applies. With the engine in sync with the loader's pre-rotation
        // boot state, the `added` bucket dispatches cleanly.
        let _ = rig.driver.reload(ReloadTrigger::Startup, Instant::now());

        assert!(rig.driver.engine.subs().find_by_name("foo").is_some());
        assert!(rig.driver.engine.subs().find_by_name("bar").is_some());
        let logs_sub = rig
            .driver
            .engine
            .subs()
            .find_by_name("logs")
            .expect("template 'logs' attached exactly once");
        assert!(rig.driver.engine.subs().get(logs_sub).expect("live Sub").is_template());
        assert_eq!(
            rig.driver.engine.subs().len(),
            3,
            "foo + bar + logs each attached exactly once"
        );

        // The trigger surfaces as `Startup` on the next `status` query — operators distinguish
        // boot-time drift apply from a later SIGHUP / IPC reload.
        let last_reload =
            rig.driver.driver_state.last_reload.expect("Startup reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Startup);

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // forward: the effects channel
    // ============================================================

    /// What a bind stats of a file the fixtures read as `inode`: no bytes, stamped at the epoch.
    fn read_file(inode: u64) -> EntryStat {
        EntryStat::File {
            fs_id: FsIdentity::synthetic(inode, 0),
            stamp: Stamp::synthetic(0, UNIX_EPOCH),
        }
    }

    /// A watch at a pre-placed `/w`, seeded, then fired by an event: its Profile, the fire's output
    /// not yet forwarded, and the fire's instant. The event's look shows `a` replaced, an entry seen
    /// for the first time, so its window reopens and the closing read a `settle` on fires; the look's
    /// commit binds `a`'s watch, which finds `a` as the look did.
    fn fired(rig: &mut TestRig) -> (ProfileId, StepOutput, Instant) {
        rig.driver.reactor.watcher_mut().serve("/w/a", read_file(2));
        let engine = &mut rig.driver.engine;
        let anchor = pre_place_dir(engine, &["w"]);
        let (_, profile, seeded) = attach_seeded(
            engine,
            "w",
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot(&[("a", EntryKind::File, 1)]),
            Instant::now(),
        );
        let _ = engine.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            seeded,
        );
        let replaced = dir_snapshot(&[("a", EntryKind::File, 2)]);
        let _ = drain_due(engine, seeded);
        let look = answer_probe(engine, profile, proven(Arc::clone(&replaced)), seeded);
        assert!(look.effects().is_empty(), "a first-seen entry reopens the window");
        assert_eq!(rig.driver.forward(look, seeded), ControlFlow::Continue(()));
        let engine = &mut rig.driver.engine;
        let _ = drain_due(engine, seeded + SETTLE * 2);
        let Verify { out, at } = verify(engine, profile, &replaced, seeded + SETTLE * 2);
        assert_eq!(out.effects().len(), 1, "the watch fires");
        (profile, out, at)
    }

    /// Every Effect on the wire, taken off it.
    fn take_effects(rig: &TestRig) -> Vec<Effect> {
        rig.actuator_side.effects_rx.try_iter().collect()
    }

    fn label(rig: &TestRig, profile: ProfileId) -> StateLabel {
        rig.driver.engine.profiles().get(profile).expect("the watch's Profile").state().label()
    }

    /// Every Effect of a step reaches the wire, in the step's order, however many: a per-file fire
    /// over a checkout of three thousand files hands the actuator three thousand Effects.
    #[test]
    fn every_effect_of_a_step_reaches_the_wire() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        // A bounded channel would block the forward below rather than fail it.
        assert_eq!(rig.driver.actuator_io.effects_tx.capacity(), None, "the channel has no bound");
        let effect = effect();
        let mut out = StepOutput::default();
        for correlation in 0..3000 {
            out.push_effect(Effect { correlation: correlation.into(), ..effect.clone() });
        }
        out.sort_for_emission();

        assert_eq!(rig.driver.forward(out, Instant::now()), ControlFlow::Continue(()));

        let sent: Vec<u64> =
            take_effects(&rig).iter().map(|effect| effect.correlation.as_u64()).collect();
        assert_eq!(sent, (0..3000).collect::<Vec<_>>());
    }

    // ============================================================
    // Drop-order discipline + initial-attach probe drain
    // ============================================================

    /// Drop-order test: probe armed via initial-attach, `begin_shutdown` drains it, then dropping
    /// the rig is silent. A rig drop with an armed probe would trip `ProbeSlot::drop`'s linear-edge
    /// tripwire (panic in every build) — the test asserts the cancel-first drain holds even when
    /// the Profile started its life with a Seed-Verifying burst.
    #[test]
    fn drop_after_begin_shutdown_is_silent_with_armed_probe() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);

        let _ = rig.driver.run_initial_attach();
        // The Seed burst left a probe armed on the attached Profile.
        let sub = rig.driver.engine.subs().find_by_name("build").expect("attached");
        let profile = rig
            .driver
            .engine
            .subs()
            .get(sub)
            .map(specter_core::Sub::profile)
            .expect("Sub has a Profile");
        assert!(
            rig.driver.engine.pending_probe_for(profile).is_some(),
            "Seed-Verifying probe armed at attach time",
        );

        let _ = rig.driver.begin_shutdown();
        assert!(
            rig.driver.engine.pending_probe_for(profile).is_none(),
            "begin_shutdown drained the probe"
        );

        // Drop is silent — no `ProbeSlot::drop` tripwire panic. Test passing IS the assertion.
        drop(rig);
    }

    // ============================================================
    // forward: a watch op's answer is stepped at once
    // ============================================================

    /// The step in which a watch's descent finds its anchor asks for the anchor's watch beside the
    /// Seed's walk. The sensor refuses the watch, and the walk never reaches the prober: the refusal
    /// is stepped in that forward, parks the watch and cancels the walk in its place.
    #[test]
    fn a_refused_anchors_walk_is_never_submitted() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let now = Instant::now();
        let engine = &mut rig.driver.engine;
        let _ = pre_place_dir(engine, &["w"]);
        let (_, profile, attach) = attach_returning(
            engine,
            "a",
            SubAttachAnchor::Path(PathBuf::from("/w/a")),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        assert_eq!(rig.driver.forward(attach, now), ControlFlow::Continue(()));
        let _ = rig.prober.take_submitted();

        let found = answer_probe(
            &mut rig.driver.engine,
            profile,
            segment_observed(Some(EntryKind::Dir)),
            now,
        );
        let anchor =
            rig.driver.engine.profiles().get(profile).expect("the watch's Profile").resource();
        assert!(
            matches!(
                found.watch_ops.as_slice(),
                [WatchOp::Watch { resource, .. }] if *resource == anchor
            ),
            "the anchor's watch is the step's one op: {:?}",
            found.watch_ops,
        );
        assert!(probe_requests(&found).next().is_some(), "the Seed's walk is emitted beside it");
        rig.driver.reactor.watcher_mut().fail_next_watch(WatchFailure::Pressure { errno: 24 });

        assert_eq!(rig.driver.forward(found, now), ControlFlow::Continue(()));
        assert!(rig.prober.take_submitted().is_empty(), "the Seed's walk is never submitted");
        assert_eq!(
            rig.prober.take_cancelled(),
            [profile],
            "its cancel reaches the prober in its place"
        );
        assert_eq!(label(&rig, profile), StateLabel::Parked);
        let _ = rig.driver.begin_shutdown();
    }

    /// A descent asks for its prefix's watch beside its walk there. The sensor finds nothing at the
    /// prefix: the answer is stepped in that forward and rewinds the descent before the walk leaves,
    /// so the walk the prober is handed is the parent's.
    #[test]
    fn a_descent_whose_prefix_holds_nothing_walks_from_its_parent() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let now = Instant::now();
        let engine = &mut rig.driver.engine;
        let _ = pre_place_dir(engine, &["w"]);
        let (_, profile, attach) = attach_returning(
            engine,
            "a",
            SubAttachAnchor::Path(PathBuf::from("/w/a")),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        rig.driver.reactor.watcher_mut().answer_next_watch(WatchOutcome::Vanished);

        assert_eq!(rig.driver.forward(attach, now), ControlFlow::Continue(()));

        let walks = rig.prober.take_submitted();
        assert!(
            matches!(
                walks.as_slice(),
                [ProbeRequest::Descent { target_path, segment, .. }]
                    if target_path.as_ref() == Path::new("/") && segment == "w"
            ),
            "one walk, at the parent: {walks:?}",
        );
        assert_eq!(label(&rig, profile), StateLabel::Pending);
        let _ = rig.driver.begin_shutdown();
    }

    /// An outer watch's first read widens what an inner watch's anchor and one of its files are
    /// watched for, in one batch; the sensor refuses the anchor's. Its answer parks the inner watch,
    /// which lets its claim on the file go: that narrowing lands after the batch's widening of the
    /// same file, so the file is left watched for what the outer watch asks alone.
    #[test]
    fn an_answers_release_lands_after_the_op_of_its_batch_it_narrows() {
        let outer_mask = ClassSet::STRUCTURE | ClassSet::METADATA;
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let now = Instant::now();
        let engine = &mut rig.driver.engine;
        let w = pre_place_dir(engine, &["p", "w"]);
        let p = engine.tree().parent(w).expect("w's parent");
        let (_, inner, _) = attach_seeded(
            engine,
            "inner",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot(&[("f", EntryKind::File, 7)]),
            now,
        );
        let f = engine.tree().find(Some(w), "f").expect("the inner watch's read holds f");
        let (_, outer) = attach(
            engine,
            "outer",
            SubAttachAnchor::Resource(p),
            SubtreeScan::builder().build(),
            outer_mask,
            MAX_SETTLE,
            now,
        );
        let read = dir_snapshot_nested(&[("w", covered_at(2, &[("f", leaf(EntryKind::File, 7))]))]);
        let first_read = answer_probe(engine, outer, specter_core::testkit::proven(read), now);
        let asked: Vec<ResourceId> = first_read.watch_ops.iter().map(WatchOp::resource).collect();
        assert_eq!(asked, [w, f], "the batch widens the inner anchor, then its file");
        let watcher = rig.driver.reactor.watcher_mut();
        watcher.fail_next_watch(WatchFailure::Pressure { errno: 24 });
        watcher.serve("/p/w/f", read_file(7));

        assert_eq!(rig.driver.forward(first_read, now), ControlFlow::Continue(()));
        assert_eq!(label(&rig, inner), StateLabel::Parked);
        let watcher = rig.driver.reactor.watcher_mut();
        assert!(!watcher.installed.contains_key(w), "the refused anchor holds no watch");
        assert_eq!(
            watcher.installed.get(f).map(|entry| entry.events),
            Some(outer_mask),
            "the file is watched for what the outer watch asks alone",
        );
        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // disabled_runtime: diff filter + post-apply prune
    // ============================================================

    #[test]
    fn watch_diff_filters_disabled_runtime_from_all_four_buckets() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let anchor = temp_dir.path().display();

        let old_text = format!(
            r#"
[[watch]]
name      = "to_be_removed"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
max_settle = "500ms"

[[watch]]
name      = "to_be_modified_identity"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
max_settle = "500ms"

[[watch]]
name      = "to_be_modified_params"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
max_settle = "500ms"
"#,
        );
        let old = Config::from_str(&old_text).expect("old config parses");

        let new_text = format!(
            r#"
[[watch]]
name      = "to_be_modified_identity"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
max_settle = "1s"

[[watch]]
name      = "to_be_modified_params"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "100ms"
max_settle = "500ms"

[[watch]]
name      = "to_be_added"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
settle    = "50ms"
max_settle = "500ms"
"#,
        );
        let new = Config::from_str(&new_text).expect("new config parses");

        let mut rig = rig_for(old, config_path);

        let unfiltered = specter_config::diff(rig.driver.loader.current_config(), &new);
        assert_eq!(unfiltered.added.len(), 1);
        assert_eq!(unfiltered.removed.len(), 1);
        assert_eq!(unfiltered.modified_identity.len(), 1);
        assert_eq!(unfiltered.modified_parameters.len(), 1);

        for name in
            ["to_be_added", "to_be_removed", "to_be_modified_identity", "to_be_modified_params"]
        {
            rig.driver.disabled_runtime.insert(CompactString::const_new(name));
        }

        let filtered = rig.driver.watch_diff(&new);
        assert!(filtered.added.is_empty());
        assert_eq!(filtered.removed, [] as [CompactString; 0]);
        assert!(filtered.modified_identity.is_empty());
        assert!(filtered.modified_parameters.is_empty());
    }

    #[test]
    fn watch_diff_with_empty_disabled_runtime_passes_diff_through() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let initial = Config::from_str("").expect("empty config parses");
        let new_text = format!(
            r#"
[[watch]]
name      = "added"
path      = "{}"
actions   = [{{ exec = ["true"] }}]
"#,
            temp_dir.path().display(),
        );
        let new = Config::from_str(&new_text).expect("new config parses");

        let rig = rig_for(initial, config_path);
        let diff = rig.driver.watch_diff(&new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "added");
    }

    #[test]
    fn prune_disabled_runtime_retains_toml_entries_drops_removed_names() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let anchor = temp_dir.path().display();
        let initial_text = format!(
            r#"
[[watch]]
name      = "kept_active"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "kept_toml_disabled"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
enabled   = false
"#,
        );
        let initial = Config::from_str(&initial_text).expect("initial parses");

        let mut rig = rig_for(initial, config_path);

        for name in ["kept_active", "kept_toml_disabled", "gone_from_toml"] {
            rig.driver.disabled_runtime.insert(CompactString::const_new(name));
        }

        rig.driver.prune_disabled_runtime();

        assert!(rig.driver.disabled_runtime.contains(&CompactString::const_new("kept_active")));
        assert!(
            rig.driver.disabled_runtime.contains(&CompactString::const_new("kept_toml_disabled"))
        );
        assert!(!rig.driver.disabled_runtime.contains(&CompactString::const_new("gone_from_toml")));
        assert_eq!(rig.driver.disabled_runtime.len(), 2);
    }

    /// `reload` runs the prune AFTER `rotate_apply`.
    #[test]
    fn reload_runs_prune_against_post_rotation_config() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let anchor = temp_dir.path().display();
        let text_v1 = format!(
            r#"
[[watch]]
name      = "doomed"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
"#,
        );
        std::fs::write(&config_path, &text_v1).unwrap();
        let initial = Config::from_str(&text_v1).expect("v1 parses");

        let mut rig = rig_for(initial, config_path.clone());
        rig.driver.disabled_runtime.insert(CompactString::const_new("doomed"));

        std::fs::write(&config_path, "").unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert!(rig.driver.disabled_runtime.is_empty());
    }

    // ============================================================
    // IPC verb dispatch — over real UnixStream clients
    // ============================================================

    /// `Status` round-trips: write a Status request, drive ticks until the response surfaces, parse
    /// it back into `ResponsePayload::Status`, and assert the projection observed the driver's actual
    /// socket path.
    #[test]
    fn ipc_status_replies_with_projection() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let expected_socket = rig.socket_path.clone();
        let watched: Arc<Path> = Arc::from(temp_dir.path());
        let resource = key(1);
        let placed =
            rig.driver.reactor.watcher_mut().watch(resource, &watched, ClassSet::STRUCTURE);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "fixture: the watcher holds one watch");
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Status);
        match reply {
            ResponsePayload::Status(status) => {
                assert_eq!(status.socket_path, crate::ipc::wire::WirePath::from(&expected_socket));
                assert_eq!(status.sub_total, 0);
                assert_eq!(
                    (status.kernel_watch_held, status.kernel_watch_share),
                    (1, None),
                    "what the reactor's watcher holds",
                );
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    /// Subscribe { name: None } enqueues an unfiltered-tail ack and flips the conn role to `Sub`.
    #[test]
    fn ipc_subscribe_unfiltered_acks_and_registers_subscriber() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Subscribe { name: None });
        match reply {
            ResponsePayload::SubscribeAck { sub: None } => {}
            other => panic!("expected SubscribeAck(None), got {other:?}"),
        }
        // One ConnRole::Sub conn is one subscriber.
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(matches!(conn.role, ConnRole::Sub { filter: None, missed: MissedWindow::Closed }));
    }

    /// Subscribe { name: Some("nope") } against an empty engine returns `Err { code:
    /// WireErrorCode::UnknownSub }` and DOES NOT flip the conn role.
    #[test]
    fn ipc_subscribe_unknown_name_errors_without_registering() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: Some(CompactString::const_new("nope")) },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownSub);
                assert!(
                    error.contains("no watch named nope"),
                    "error carries the resolution detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::UnknownSub), got {other:?}"),
        }
        // The conn stays alive as a Requests conn: no role flip happened.
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(matches!(conn.role, ConnRole::Requests));
    }

    /// Subscribe { name: Some("build") } against a config with a `build` watch attached resolves
    /// the name to a `SubId` and acks carrying the resolved `WireId`.
    #[test]
    fn ipc_subscribe_known_name_resolves_and_acks() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();

        let expected_sub = rig.driver.engine.subs().find_by_name("build").expect("build attached");

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: Some(CompactString::const_new("build")) },
        );
        match reply {
            ResponsePayload::SubscribeAck { sub: Some(wire_id) } => {
                assert_eq!(wire_id, WireId::from(expected_sub));
            }
            other => panic!("expected SubscribeAck(Some), got {other:?}"),
        }
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(
            matches!(conn.role, ConnRole::Sub { filter: Some(sub), .. } if sub == expected_sub)
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// A second `Subscribe` on a conn that already flipped to [`ConnRole::Sub`] is a precondition
    /// violation. The handler gate refuses with [`WireErrorCode::AlreadySubscribed`] before reaching
    /// `transition_to_sub`, so the first subscription's `filter` and `missed` window survive
    /// unchanged.
    ///
    /// Pins the fix structurally: the wire surface carries an `Err` for the second Subscribe, and
    /// the conn's role inspection shows the first subscription's state intact.
    #[test]
    fn subscribe_twice_returns_err_already_subscribed() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();

        let mut client = ipc_connect(&rig);

        // First Subscribe: `name = None` → unfiltered tail. The handler acks with `sub = None` and
        // flips the conn role to `Sub { filter: None, missed: MissedWindow::Closed }`.
        let reply1 = ipc_round_trip(&mut rig, &mut client, &WireRequest::Subscribe { name: None });
        assert!(
            matches!(reply1, ResponsePayload::SubscribeAck { sub: None }),
            "first Subscribe acks with sub=None; got {reply1:?}",
        );

        // First accepted conn lands on `TOKEN_CONN_BASE`.
        let token = mio::Token(TOKEN_CONN_BASE);
        {
            let conn =
                rig.driver.ipc.conn_ref(token).expect("conn lives across the first round-trip");
            assert!(
                matches!(conn.role, ConnRole::Sub { filter: None, missed: MissedWindow::Closed }),
                "post-first-Subscribe role is fresh Sub state",
            );
        }

        // Second Subscribe on the SAME conn: `name = Some("build")`. The gate refuses with
        // WireErrorCode::AlreadySubscribed before reaching `transition_to_sub`.
        let reply2 = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: Some(CompactString::const_new("build")) },
        );
        match reply2 {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::AlreadySubscribed);
                assert!(
                    error.contains("already in subscribe mode"),
                    "error carries the precondition detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::AlreadySubscribed); got {other:?}"),
        }

        // The first subscription's role is untouched — `filter == None` (not `Some(sub_build)`),
        // missed window still `Closed` (none opened).
        let conn = rig.driver.ipc.conn_ref(token).expect("conn still in map after refusal");
        assert!(
            matches!(conn.role, ConnRole::Sub { filter: None, missed: MissedWindow::Closed }),
            "the first subscription's state survives; got {:?}",
            conn.role,
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// Regression sibling of [`subscribe_twice_returns_err_already_subscribed`]: when a missed window
    /// has accumulated on the first subscription, a refused second Subscribe must NOT reset the open
    /// `missed` window. The handler gate fires before any state mutation, so the back-pressure
    /// accounting carries through unchanged.
    #[test]
    fn subscribe_after_err_does_not_overwrite_prior_subscription() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();

        let mut client = ipc_connect(&rig);
        let _ = ipc_round_trip(&mut rig, &mut client, &WireRequest::Subscribe { name: None });
        let token = mio::Token(TOKEN_CONN_BASE);

        // Synthesize a pre-existing missed window on the conn. Direct mutation lets the test pin
        // gate behavior without driving the full fan-out throttle path.
        let stamped_at =
            WireTime::from(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        {
            let conn =
                rig.driver.ipc.conn_mut(token).expect("conn lives after Subscribe ack flushed");
            match &mut conn.role {
                ConnRole::Sub { missed, .. } => {
                    *missed = MissedWindow::Open { count: 7, since: stamped_at.clone() };
                }
                ConnRole::Requests => panic!("expected Sub after first Subscribe"),
            }
        }

        // Second Subscribe — refused.
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: Some(CompactString::const_new("build")) },
        );
        assert!(
            matches!(
                reply,
                ResponsePayload::Err { code, .. } if code == WireErrorCode::AlreadySubscribed
            ),
            "second Subscribe is refused; got {reply:?}",
        );

        // The missed bookkeeping survives the refusal: gate fires before `transition_to_sub` runs,
        // so the window is not reset.
        let conn = rig.driver.ipc.conn_ref(token).expect("conn still in map after refusal");
        match &conn.role {
            ConnRole::Sub { missed, .. } => {
                assert_eq!(
                    *missed,
                    MissedWindow::Open { count: 7, since: stamped_at },
                    "missed window preserved across refused Subscribe",
                );
            }
            ConnRole::Requests => panic!("conn unexpectedly fell back to Requests"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    /// An oversize response refused against a previously-empty queue queues the structured
    /// [`WireErrorCode::ResponseTooBig`] Err line into the per-conn reserve, arms
    /// `close_after_flush`, and then flushes-then-terminates on the next WRITABLE drain — the
    /// cap-class signal lands on the wire ahead of the close.
    ///
    /// The convergence: with the Err line in the queue, `try_terminate_if_idle`'s queue-empty
    /// precondition does not hold even when the prior queue was empty, so the empty-queue refusal
    /// case takes the same flush-then-terminate path as the non-empty-queue case
    /// ([`oversize_response_arms_close_then_flushes_then_terminates`]).
    ///
    /// Synthesises the oversize payload via a `ResponsePayload::Err` whose `error: String` is padded
    /// past the cap; the serialized JSON envelope adds ~50 bytes of
    /// `{"kind":"err","code":"…","error":"…"}` framing, so the padded payload comfortably exceeds
    /// the cap with no need for a custom carrier or a `cfg(test)` constant override. The pre-padding
    /// code value [`WireErrorCode::Busy`] is incidental — the test pins the cap-refusal mechanism,
    /// not the inner Err vocabulary; the structured signal the Refused arm emits is a separate
    /// `WireErrorCode::ResponseTooBig` line, asserted at the wire below.
    #[test]
    fn oversize_response_emits_response_too_big_then_flushes_then_terminates() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let mut client = ipc_connect(&rig);
        // The client is in blocking mode by default (50ms read timeout). Tests below want to read
        // the structured Err line from the wire, so leave blocking but tighten the deadline through
        // the run_until_response polling loop.
        arm_zero_timeout(&mut rig);
        let _ = rig.driver.tick();
        let token = mio::Token(TOKEN_CONN_BASE);
        assert!(rig.driver.ipc.conn_ref(token).is_some(), "client accepted on the first tick");

        let padding = "x".repeat(ACCEPT_CAP + 1);
        let huge = ResponsePayload::Err { code: WireErrorCode::Busy, error: padding };
        let outcome = rig.driver.ipc.enqueue_response(token, &huge);
        assert_eq!(
            outcome,
            EnqueueOutcome::Refused,
            "oversize response is refused by the capacity gate",
        );

        // Convergence: conn lives, queue holds the structured ResponseTooBig Err line,
        // close_after_flush is armed.
        {
            let conn = rig.driver.ipc.conn_ref(token).expect(
                "conn lives — the Err line populates the reserve so the queue is not empty when \
                 try_terminate_if_idle runs",
            );
            assert!(conn.close_after_flush, "close armed by the Refused arm");
            assert!(
                !conn.write_queue.is_empty(),
                "ResponseTooBig Err line queued into the reserve"
            );
        }

        // Read the Err line off the wire — drives ticks until the bytes surface on the client end.
        // The response is the structured Err the Refused arm built; assert on `code` so a rename of
        // the wire token would fail loudly here.
        let reply = run_until_response(&mut rig, &mut client)
            .expect("ResponseTooBig Err line within test deadline");
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(
                    code,
                    WireErrorCode::ResponseTooBig,
                    "structured cap-class signal precedes the close",
                );
                assert!(
                    error.contains("exceeds per-conn cap"),
                    "error string carries the byte counts: got {error}",
                );
            }
            other => panic!("expected Err(ResponseTooBig), got {other:?}"),
        }

        // Drive ticks: the flush completes, close_after_flush observed, conn terminates.
        for _ in 0..5 {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            if rig.driver.ipc.conn_ref(token).is_none() {
                break;
            }
        }
        assert!(
            rig.driver.ipc.conn_ref(token).is_none(),
            "flushed-then-terminated within a handful of ticks",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// An oversize response refused against a queue that already holds bytes (a normal response from
    /// a prior verb) takes the flush-then-terminate path: the queue holds the prior bytes plus the
    /// structured [`WireErrorCode::ResponseTooBig`] Err line the Refused arm appended,
    /// `close_after_flush` is armed, and the next WRITABLE drain flushes both lines before observing
    /// the close.
    ///
    /// Together with [`oversize_response_emits_response_too_big_then_flushes_then_terminates`] the
    /// two tests cover both starting-queue shapes (queue-empty-at-arm and queue-non-empty-at-arm);
    /// both shapes converge on the same flush-then-terminate teardown.
    #[test]
    fn oversize_response_arms_close_then_flushes_then_terminates() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let _client = ipc_connect(&rig);
        arm_zero_timeout(&mut rig);
        let _ = rig.driver.tick();
        let token = mio::Token(TOKEN_CONN_BASE);

        // Queue a normal-sized response first so the write_queue is non-empty when the oversize one
        // is refused.
        let small = ResponsePayload::Ok;
        assert_eq!(rig.driver.ipc.enqueue_response(token, &small), EnqueueOutcome::Accepted);

        let padding = "x".repeat(ACCEPT_CAP + 1);
        let huge = ResponsePayload::Err { code: WireErrorCode::Busy, error: padding };
        assert_eq!(rig.driver.ipc.enqueue_response(token, &huge), EnqueueOutcome::Refused);

        // Inline-terminate did NOT fire — queue still holds the small response. close_after_flush
        // is armed for the next drain.
        {
            let conn = rig.driver.ipc.conn_ref(token).expect("conn lives, queue non-empty");
            assert!(conn.close_after_flush, "armed");
            assert!(!conn.write_queue.is_empty(), "small response queued");
        }

        // Drive ticks: arm_writable_interests adds WRITABLE; drain_writable flushes the small
        // response; queue empties; close_after_flush observed; terminate fires.
        for _ in 0..5 {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            if rig.driver.ipc.conn_ref(token).is_none() {
                break;
            }
        }
        assert!(
            rig.driver.ipc.conn_ref(token).is_none(),
            "flushed-then-terminated within a handful of ticks",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// End-to-end witness: the Missed marker carries the first dropped line's time, not the flush's.
    /// Operators reading a `_missed` line on the wire see when the drops began (the start-of-window
    /// time), which is the load-bearing detail for incident forensics — the marker reaches the wire
    /// well after the drops happened, so a flush-time stamp would point at the wrong part of the
    /// timeline.
    ///
    /// Drives the full fan-out path via [`super::Hub::dispatch_to_subscribers`]: a saturated queue
    /// throttles the line (missed window opens with `count = 1`, `since = at_drop`), the queue clears
    /// (simulating drain), a second dispatch lands at `at_flush` AND flushes the marker. The marker's
    /// wire `at` is `at_drop`.
    #[test]
    fn missed_marker_carries_the_first_dropped_lines_time() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let sub = rig.driver.engine.subs().find_by_name("build").expect("build attached");

        let mut client = ipc_connect(&rig);
        let _ = ipc_round_trip(&mut rig, &mut client, &WireRequest::Subscribe { name: None });
        let token = mio::Token(TOKEN_CONN_BASE);

        // Sanity: the conn is in Sub mode after the ack flushed.
        {
            let conn = rig.driver.ipc.conn_ref(token).expect("conn lives post-Subscribe");
            assert!(matches!(conn.role, ConnRole::Sub { .. }));
        }

        // Pre-fill the queue near high-water so the next dispatch overflows the capacity gate.
        {
            let conn = rig.driver.ipc.conn_mut(token).expect("conn lives");
            let fill = ACCEPT_CAP - 10;
            conn.write_queue.extend(std::iter::repeat_n(b'x', fill));
        }

        // Dispatch a line said at at_drop — drops (combined would overflow).
        let at_drop = WireTime::from(SystemTime::UNIX_EPOCH + Duration::from_secs(100));
        let diagnostic = Diagnostic::SubAttached {
            sub: SubRef { id: sub, name: CompactString::const_new("build"), minted_by: None },
            profile: ProfileId::default(),
        };
        let line = |at: &WireTime| WireLine::new(at.clone(), WireDiagnostic::from(&diagnostic));
        rig.driver.ipc.dispatch_to_subscribers(&line(&at_drop), None);
        {
            let conn = rig.driver.ipc.conn_ref(token).expect("conn lives");
            match &conn.role {
                ConnRole::Sub { missed, .. } => {
                    assert_eq!(*missed, MissedWindow::Open { count: 1, since: at_drop.clone() });
                }
                ConnRole::Requests => panic!("expected Sub role"),
            }
        }

        // Simulate the wire draining — clear the queue so the next dispatch fits the marker +
        // diagnostic.
        {
            let conn = rig.driver.ipc.conn_mut(token).expect("conn lives");
            conn.write_queue.clear();
        }

        // Dispatch a fresh line at at_flush — fits, AND the marker flushes ahead of it carrying
        // at_drop as its `at`.
        let at_flush = WireTime::from(SystemTime::UNIX_EPOCH + Duration::from_secs(500));
        rig.driver.ipc.dispatch_to_subscribers(&line(&at_flush), None);
        let conn = rig.driver.ipc.conn_ref(token).expect("conn lives");
        match &conn.role {
            ConnRole::Sub { missed, .. } => {
                assert_eq!(
                    *missed,
                    MissedWindow::Closed,
                    "window resets to Closed on the flush edge"
                );
            }
            ConnRole::Requests => panic!("expected Sub role"),
        }

        let queued: Vec<u8> = conn.write_queue.iter().copied().collect();
        let lines: Vec<&[u8]> = queued.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2, "marker + diagnostic");

        let marker: serde_json::Value =
            serde_json::from_slice(lines[0]).expect("marker is valid JSON");
        assert_eq!(marker["diag"], "_missed");
        assert_eq!(marker["count"], 1);
        let expected_at_drop = at_drop.to_string();
        let expected_at_flush = at_flush.to_string();
        assert_eq!(
            marker["at"].as_str().expect("at is a string"),
            expected_at_drop,
            "marker carries first-drop time",
        );
        assert_ne!(
            marker["at"].as_str().unwrap(),
            expected_at_flush,
            "marker MUST NOT carry flush-time",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// IPC `Reload` routes through the driver-side reload pipeline and records `last_reload_via =
    /// Ipc`.
    ///
    /// Seeds `loader.config_metadata` with the on-disk lstat so the per-tick
    /// `apply_config_settle_expiry` (driven by the test rig's zero-timeout arming) is a silent drop.
    /// Without this seed the settle-expiry's lstat filter would observe drift against the rig's
    /// `dummy_metadata()` placeholder and fire an extra reload via `AutoReload`, inflating
    /// `reload_count`.
    #[test]
    fn ipc_reload_via_pipeline_records_ipc_trigger() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, "").expect("write empty config");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path.clone());
        rig.driver
            .loader
            .rotate_metadata_only(FileMetadata::from_path(&config_path).expect("lstat ok"));
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Reload);
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        assert_eq!(rig.driver.driver_state.reload_count, 1);
        let last_reload =
            rig.driver.driver_state.last_reload.expect("IPC reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Ipc);
    }

    /// IPC `Reload` of a config the loader refuses answers why, as the loader says it, and leaves
    /// the running config in place and uncounted.
    #[test]
    fn ipc_reload_of_a_refused_config_answers_why_and_keeps_the_running_one() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
[[watch]]
name       = "build"
path       = "{}"
settle     = "500ms"
max_settle = "1s"
actions    = [{{ exec = ["true"] }}]
"#,
                temp_dir.path().display(),
            ),
        )
        .expect("write a config under the max_settle floor");
        let refusal =
            Config::from_path_with_metadata(&config_path).expect_err("the floor refuses it");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config.clone(), config_path.clone());
        rig.driver
            .loader
            .rotate_metadata_only(FileMetadata::from_path(&config_path).expect("lstat ok"));
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Reload);
        match reply {
            ResponsePayload::Err { code: WireErrorCode::ReloadRefused, error } => {
                assert_eq!(error, refusal.to_string());
            }
            other => panic!("expected Err(ReloadRefused), got {other:?}"),
        }

        assert_eq!(rig.driver.loader.current_config(), &config);
        assert_eq!(rig.driver.driver_state.reload_count, 0);
    }

    /// Disable happy path over IPC: removes the Sub from the engine and records the runtime override.
    #[test]
    fn ipc_disable_static_sub_detaches_and_records_override() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        assert!(rig.driver.engine.subs().find_by_name("build").is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Disable { name: CompactString::const_new("build") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        assert!(rig.driver.engine.subs().find_by_name("build").is_none());
        assert!(rig.driver.disabled_runtime.contains(&CompactString::const_new("build")));

        let _ = rig.driver.begin_shutdown();
    }

    #[test]
    fn ipc_disable_unknown_name_returns_err() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Disable { name: CompactString::const_new("ghost") },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownSub);
                assert!(error.contains("no watch named ghost"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.disabled_runtime.is_empty());
    }

    #[test]
    fn ipc_disable_unknown_dynamic_shape_name_returns_unknown_sub() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Disable { name: CompactString::const_new("template@/tmp/x") },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownSub);
                assert!(error.contains("no watch named template@/tmp/x"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.disabled_runtime.is_empty());
    }

    /// Disable against a minted Sub refuses with [`WireErrorCode::MintedSubNoOp`], naming the dynamic
    /// watch it is a match of.
    #[test]
    fn ipc_disable_minted_sub_returns_minted_sub_no_op() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let [minted] = mint(&mut rig.driver.engine, ["a"]);
        let name = rig.driver.engine.subs().get(minted).expect("live").name.clone();

        let mut client = ipc_connect(&rig);
        let reply =
            ipc_round_trip(&mut rig, &mut client, &WireRequest::Disable { name: name.clone() });
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::MintedSubNoOp);
                assert!(
                    error.contains("a match of the dynamic watch disc"),
                    "the refusal names the watch: {error:?}",
                );
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.disabled_runtime.is_empty());
        assert_eq!(rig.driver.engine.subs().find_by_name(&name), Some(minted));

        let _ = rig.driver.begin_shutdown();
    }

    /// A discovery **template** is an operator-declared Sub and carries the full disable/enable
    /// surface — only the minted set is the refusal class. Disable detaches it (cascading any minted
    /// Subs engine-side) and records the override; enable clears the override and re-attaches a
    /// template through the same lowering the initial attach used.
    #[test]
    fn ipc_disable_and_enable_discovery_template_round_trip() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_discovery(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let id = rig.driver.engine.subs().find_by_name("logs").expect("template attached");
        let sub = rig.driver.engine.subs().get(id).expect("live sub");
        assert!(sub.is_template(), "fixture lowered to a template");
        assert_eq!(sub.minted_by(), None, "a template is operator-declared");

        let mut client_a = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_a,
            &WireRequest::Disable { name: CompactString::const_new("logs") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.engine.subs().find_by_name("logs").is_none());
        assert!(rig.driver.disabled_runtime.contains(&CompactString::const_new("logs")));

        let mut client_b = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_b,
            &WireRequest::Enable { name: CompactString::const_new("logs") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.disabled_runtime.is_empty());
        let id = rig.driver.engine.subs().find_by_name("logs").expect("template re-attached");
        assert!(
            rig.driver.engine.subs().get(id).expect("live sub").is_template(),
            "re-attach went through the discovery lowering",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// A second `disable` of a watch is refused as already disabled, though the first detached it
    /// and the engine no longer holds its name.
    #[test]
    fn ipc_disable_already_disabled_returns_err() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let disable = WireRequest::Disable { name: CompactString::const_new("build") };

        let mut first = ipc_connect(&rig);
        let reply = ipc_round_trip(&mut rig, &mut first, &disable);
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        let mut second = ipc_connect(&rig);
        match ipc_round_trip(&mut rig, &mut second, &disable) {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::NotDisabled),
            other => panic!("expected Err(NotDisabled), got {other:?}"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    /// Enable happy path: clears the override AND re-attaches via `Input::AttachSub`.
    #[test]
    fn ipc_enable_clears_override_and_reattaches() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();

        // Drive a real disable round-trip first so the override is recorded by the production path,
        // mirroring the lifecycle a disable→enable client sees.
        let mut client_a = ipc_connect(&rig);
        let _ = ipc_round_trip(
            &mut rig,
            &mut client_a,
            &WireRequest::Disable { name: CompactString::const_new("build") },
        );
        assert!(rig.driver.engine.subs().find_by_name("build").is_none());
        assert_eq!(rig.driver.disabled_runtime.len(), 1);

        let mut client_b = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_b,
            &WireRequest::Enable { name: CompactString::const_new("build") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.engine.subs().find_by_name("build").is_some());
        assert!(rig.driver.disabled_runtime.is_empty());

        let _ = rig.driver.begin_shutdown();
    }

    #[test]
    fn ipc_enable_not_disabled_returns_err() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Enable { name: CompactString::const_new("nothing") },
        );
        match reply {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::NotDisabled),
            other => panic!("expected Err, got {other:?}"),
        }
    }

    /// Enable against a runtime-disabled name whose TOML entry no longer exists clears the override
    /// AND returns [`WireErrorCode::TomlDisabled`].
    #[test]
    fn ipc_enable_toml_disabled_clears_override_returns_err() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        rig.driver.disabled_runtime.insert(CompactString::const_new("orphan"));

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Enable { name: CompactString::const_new("orphan") },
        );
        match reply {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::TomlDisabled),
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.disabled_runtime.is_empty());
    }

    /// `absorb` against a name absent from the engine registry refuses with
    /// [`WireErrorCode::UnknownSub`] — the same name-resolution gate `disable` carries, minus the
    /// `disabled_runtime` interaction.
    #[test]
    fn ipc_absorb_unknown_name_returns_unknown_sub() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Absorb { name: CompactString::const_new("ghost"), duration_ms: None },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownSub);
                assert!(error.contains("no watch named ghost"), "got {error:?}");
            }
            other => panic!("expected Err(UnknownSub), got {other:?}"),
        }
    }

    /// `absorb` against a minted Sub refuses with [`WireErrorCode::MintedSubNoOp`] — minted Subs
    /// vanish and re-mint with the match set, the same reason `disable` refuses them.
    #[test]
    fn ipc_absorb_minted_sub_returns_minted_sub_no_op() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let [minted] = mint(&mut rig.driver.engine, ["a"]);
        let name = rig.driver.engine.subs().get(minted).expect("live").name.clone();

        let mut client = ipc_connect(&rig);
        let reply =
            ipc_round_trip(&mut rig, &mut client, &WireRequest::Absorb { name, duration_ms: None });
        match reply {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::MintedSubNoOp),
            other => panic!("expected Err(MintedSubNoOp), got {other:?}"),
        }

        let _ = rig.driver.begin_shutdown();
    }

    /// `absorb` against a live static Sub acks `Ok` and arms a window on the Sub's Profile — the
    /// engine step lands an `AbsorbWindow` the `show` projection can later surface.
    #[test]
    fn ipc_absorb_static_sub_acks_ok_and_arms_window() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let sub = rig.driver.engine.subs().find_by_name("build").expect("build attached");
        let profile = rig.driver.engine.subs().get(sub).expect("live sub").profile();
        assert!(
            rig.driver
                .engine
                .profiles()
                .get(profile)
                .expect("live profile")
                .absorb_window()
                .is_none(),
            "no window armed before the absorb verb",
        );

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Absorb {
                name: CompactString::const_new("build"),
                duration_ms: Some(30_000),
            },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(
            rig.driver
                .engine
                .profiles()
                .get(profile)
                .expect("live profile")
                .absorb_window()
                .is_some(),
            "absorb verb armed a window on the Sub's Profile",
        );

        let _ = rig.driver.begin_shutdown();
    }

    /// `absorb` is shutdown-gated: after a SIGINT arms `first_termination`, the verb refuses with
    /// [`WireErrorCode::ShuttingDown`] and leaves engine state untouched — the same mutating-verb
    /// gate `Reload` / `Disable` / `Enable` sit behind.
    #[test]
    fn ipc_absorb_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let sub = rig.driver.engine.subs().find_by_name("build").expect("build attached");
        let profile = rig.driver.engine.subs().get(sub).expect("live sub").profile();

        let _ = rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Absorb { name: CompactString::const_new("build"), duration_ms: None },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::ShuttingDown);
                assert!(error.contains("shutting down"), "got {error:?}");
            }
            other => panic!("expected Err(ShuttingDown), got {other:?}"),
        }
        assert!(
            rig.driver
                .engine
                .profiles()
                .get(profile)
                .expect("live profile")
                .absorb_window()
                .is_none(),
            "absorb refused without arming a window",
        );

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // Subscribe ack-ordering on the wire
    // ============================================================

    /// Subscribe → diagnostic emission → ack-before-diagnostic on the wire. The handler enqueues
    /// ack bytes BEFORE flipping the conn role, so a same-tick diagnostic pushed via `forward` AFTER
    /// the role flip lands AFTER the ack on the wire.
    ///
    /// Sequencing:
    /// 1. Client writes Subscribe.
    /// 2. Drive ticks until the client's `read` returns the ack bytes: the handler enqueues them
    ///    before it flips the role to Sub, so their arrival proves the flip.
    /// 3. Once the ack is on the wire (so the role HAS flipped), `forward` the diagnostic. The
    ///    diagnostic's bytes land after the ack bytes that were just consumed; they enter the conn's
    ///    empty `write_queue`.
    /// 4. Drive ticks to flush the diagnostic.
    /// 5. Assert both lines parsed, ack first, diagnostic second.
    #[test]
    fn subscribe_ack_precedes_diagnostic_on_wire() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_for(config, config_path);
        let _ = rig.driver.run_initial_attach();
        let sub = rig.driver.engine.subs().find_by_name("build").expect("attached");

        let mut client = ipc_connect(&rig);
        client.set_read_timeout(Some(Duration::from_millis(50))).expect("set read timeout");
        write_request(&mut client, &WireRequest::Subscribe { name: None });

        // Drive ticks until the ack lands on the wire. The presence of the ack proves the role
        // flipped to Sub — only then can the diagnostic enqueue against this conn.
        let mut ack_bytes: Vec<u8> = Vec::new();
        let deadline_ack = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline_ack {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            let mut chunk = [0u8; 1024];
            match client.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    ack_bytes.extend_from_slice(&chunk[..count]);
                    if ack_bytes.contains(&b'\n') {
                        break;
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
        assert!(
            ack_bytes.contains(&b'\n'),
            "ack must arrive within deadline; got {:?}",
            String::from_utf8_lossy(&ack_bytes),
        );
        let reply: ResponsePayload =
            serde_json::from_slice(ack_bytes.split(|&b| b == b'\n').next().unwrap())
                .expect("ack line parses as ResponsePayload");
        assert!(
            matches!(reply, ResponsePayload::SubscribeAck { .. }),
            "first wire line is the SubscribeAck; got {reply:?}",
        );

        // Role has flipped to Sub by now (ack proved it). Synthesize a diagnostic and route it
        // through `forward` — production fan-out path sees role=Sub and pushes the diagnostic bytes
        // into write_queue.
        let mut out = StepOutput::default();
        out.diagnostics.push(specter_core::Diagnostic::SubAttached {
            sub: SubRef { id: sub, name: CompactString::const_new("build"), minted_by: None },
            profile: ProfileId::default(),
        });
        let _ = rig.driver.forward(out, Instant::now());

        // Drive ticks to flush the diagnostic.
        let deadline_diagnostic = Instant::now() + Duration::from_secs(2);
        let mut diagnostic_bytes: Vec<u8> = Vec::new();
        while Instant::now() < deadline_diagnostic {
            arm_zero_timeout(&mut rig);
            let _ = rig.driver.tick();
            let mut chunk = [0u8; 1024];
            match client.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    diagnostic_bytes.extend_from_slice(&chunk[..count]);
                    if diagnostic_bytes.contains(&b'\n') {
                        break;
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
        assert!(
            diagnostic_bytes.contains(&b'\n'),
            "diagnostic must arrive within deadline; got {:?}",
            String::from_utf8_lossy(&diagnostic_bytes),
        );
        let diagnostic: serde_json::Value =
            serde_json::from_slice(diagnostic_bytes.split(|&b| b == b'\n').next().unwrap())
                .expect("diagnostic line parses as JSON");
        assert_eq!(
            diagnostic.get("diag").and_then(|v| v.as_str()),
            Some("sub_attached"),
            "second wire line is the diagnostic; got {diagnostic:?}",
        );

        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // Channel wake-after-send: prober + effect senders
    // ============================================================

    /// The prober/effect senders' send-then-wake protocol is provable through the rig's
    /// `prober_response_tx` + `waker.wake()` pair: a send-then-wake fires the `TOKEN_WAKER` edge
    /// and the next `next_inputs` call drains the message.
    #[test]
    fn prober_response_send_then_wake_drains_through_token_waker() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.prober_response_tx
            .send(Input::TimerExpired {
                profile: specter_core::ProfileId::default(),
                kind: specter_core::TimerKind::Settle,
                id: specter_core::TimerId::default(),
            })
            .expect("send into wake'd channel");
        rig.waker.wake().expect("fire wake edge");

        let start = Instant::now();
        arm_zero_timeout(&mut rig);
        let _ = rig.driver.tick();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "wake should unblock immediately, took {elapsed:?}",
        );
        // The message is consumed by `tick`'s drain pass; the rig's prober_response_tx clone keeps
        // the channel alive.
    }

    /// The effect-complete sender protocol mirrors the prober one. Pin the channel routing —
    /// send-then-wake delivers an `Input::EffectComplete` through the Reactor's `TOKEN_WAKER` arm.
    #[test]
    fn effect_complete_send_then_wake_drains_through_token_waker() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.effect_complete_tx()
            .send(Input::EffectComplete(specter_core::EffectCompletion {
                key: specter_core::EffectKey::Subtree {
                    sub: SubId::default(),
                    profile: specter_core::ProfileId::default(),
                },
                correlation: specter_core::CorrelationId::default(),
                outcome: specter_core::EffectOutcome::Ok,
            }))
            .expect("send into wake'd channel");
        rig.waker.wake().expect("fire wake edge");

        arm_zero_timeout(&mut rig);
        let _ = rig.driver.tick();
        // No panic / no hang ⇒ the tick consumed the EffectComplete via the Reactor's TOKEN_WAKER
        // arm.
    }

    // ============================================================
    // Drain order: sensor inputs precede effect completions
    // ============================================================

    /// Sensor inputs drain BEFORE effect completions: pre-arm the fs-event queue + the
    /// effect-complete channel, drive one tick, and observe that the `FsEvent` reached engine.step
    /// first (via the `MockProber` recording — an unknown `FsEvent` produces no probe; an
    /// `EffectComplete` for an unknown sub emits no probe either; the drain order itself is what we
    /// pin via the routing pattern).
    ///
    /// We can't directly observe step ordering from the engine surface (no per-tick `last_input`
    /// accessor), but we CAN observe that neither input crashes the engine and the tick returns
    /// Continue — any drain-order regression that tried to handle `effect_complete` first against
    /// an FsEvent-bearing resource would surface as a state-machine routing bug. The structural
    /// ordering is enforced in `tick.rs`; this test is a regression smoke that the wiring reaches
    /// both inputs.
    #[test]
    fn fs_event_and_effect_complete_both_drain_in_one_tick() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        // Inject an FsEvent via the MockFsWatcher (sets a readable edge on the watcher fd;
        // drain_watcher reads it on the next poll).
        let resource = ResourceId::default();
        rig.driver.reactor.watcher_mut().inject(resource, FsEvent::Changed(ClassSet::CONTENT));
        // Queue an EffectComplete via the wake'd channel.
        rig.effect_complete_tx()
            .send(Input::EffectComplete(specter_core::EffectCompletion {
                key: specter_core::EffectKey::Subtree {
                    sub: SubId::default(),
                    profile: specter_core::ProfileId::default(),
                },
                correlation: specter_core::CorrelationId::default(),
                outcome: specter_core::EffectOutcome::Ok,
            }))
            .expect("queue effect complete");
        rig.waker.wake().expect("wake");

        // Both inputs reach the engine in one tick. The drain order (sensor before effects) is
        // enforced inside `tick`; observation is the absence of a panic / hang and the tick returning
        // Continue.
        arm_zero_timeout(&mut rig);
        let outcome = rig.driver.tick();
        assert_eq!(outcome, TickOutcome::Continue);
    }

    /// An overflow the watcher reads reaches the engine in the tick that drains it: the watch it
    /// puts in doubt reads its tree again.
    #[test]
    fn an_overflow_the_watcher_reads_reseeds_the_watch_it_puts_in_doubt() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let engine = &mut rig.driver.engine;
        let anchor = pre_place_dir(engine, &["w"]);
        // Seeded in the past, so the tick steps the overflow after the Seed's answer.
        let start = Instant::now().checked_sub(SETTLE * 2).expect("the clock reads two settles");
        let (_, profile, _) = attach_seeded(
            engine,
            "w",
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot(&[]),
            start,
        );
        rig.driver.reactor.watcher_mut().inject_overflow(OverflowScope::Global);

        arm_zero_timeout(&mut rig);
        assert_eq!(rig.driver.tick(), TickOutcome::Continue);

        let walks = rig.prober.take_submitted();
        assert!(
            matches!(walks.as_slice(), [ProbeRequest::Subtree { owner, .. }] if *owner == profile),
            "w reads its tree again: {walks:?}",
        );
        let _ = rig.driver.begin_shutdown();
    }

    // ============================================================
    // A drain the watcher is due bounds the poll
    // ============================================================

    /// A watcher whose records come within a pace of one another bounds the driver's poll by its
    /// pace, though nothing else is due: the tick reads it at the bound.
    #[test]
    fn a_busy_watcher_bounds_the_drivers_poll_by_its_pace() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config = Config::from_str("").expect("empty config parses");
        let mut rig =
            rig_with(PacedMockFsWatcher::default(), config, temp_dir.path().join("specter.toml"));
        assert_eq!(rig.driver.block_timeout(Instant::now()), None, "nothing is due");
        for _ in 0..2 {
            let content = FsEvent::Changed(ClassSet::CONTENT);
            rig.driver.reactor.watcher_mut().0.inject(ResourceId::default(), content);
            assert_eq!(rig.driver.tick(), TickOutcome::Continue);
        }
        let timeout = rig.driver.block_timeout(Instant::now());
        assert!(timeout.is_some_and(|t| t <= PacedMockFsWatcher::PACE), "{timeout:?}");
    }

    /// A watch that fired waits on its run alone, which no timer bounds: the deadline its burst held
    /// up to the fire, which no burst holds after it, is no reason to wake.
    #[test]
    fn a_timer_no_burst_holds_bounds_no_poll() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let (_, out, fired_at) = fired(&mut rig);
        assert_eq!(rig.driver.forward(out, fired_at), ControlFlow::Continue(()));
        assert_eq!(rig.driver.block_timeout(fired_at), None, "nothing is due");
    }

    /// A watcher that owes an event of its own making, which no record announces, is due at once:
    /// the driver's poll does not wait, and the tick's drain hands the event over.
    #[test]
    fn a_watcher_that_owes_an_event_bounds_the_drivers_poll_at_once() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
        let now = Instant::now();
        assert_eq!(rig.driver.block_timeout(now), None, "nothing is due");
        let departure = FsEvent::Gone(Departure::Renamed);
        rig.driver.reactor.watcher_mut().owe(ResourceId::default(), departure);
        assert_eq!(rig.driver.block_timeout(now), Some(Duration::ZERO));
        assert_eq!(rig.driver.tick(), TickOutcome::Continue);
        assert_eq!(rig.driver.block_timeout(Instant::now()), None, "the tick handed it over");
    }

    // ============================================================
    // resolve_signal: signum → SignalAction + actuator pulses
    // ============================================================

    mod resolve_signal {
        use super::super::*;
        use crossbeam::channel::{Receiver, Sender};
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
        use specter_actuator::RunWiring;
        use specter_core::Effect;
        use std::sync::Mutex;
        use std::time::Duration;

        /// Fixture: fresh [`ActuatorIO`] paired with the receiver halves the test asserts against.
        /// The actuator-thread side is held by the test rather than a real actuator so each pulse
        /// the inner function fires is locally observable.
        struct ActuatorFixture {
            io: ActuatorIO,
            // Held so the sender side stays connected; tests don't read it (no test sends an effect),
            // but its receiver lifetime anchors the channel.
            _effects_rx: Receiver<Effect>,
            shutdown_actuator_rx: Receiver<()>,
            hard_shutdown_actuator_rx: Receiver<()>,
            // Held so the receiver clone on the ActuatorIO can observe `Ok(())` when the test plants
            // a pulse. The actuator-side sender lives here so the test stays in control of pulse
            // delivery.
            hard_shutdown_done_tx: Sender<()>,
        }

        fn fixture() -> ActuatorFixture {
            let (
                io,
                RunWiring { effects_rx, shutdown_rx, hard_shutdown_rx, hard_shutdown_done_tx },
            ) = ActuatorIO::pair();
            ActuatorFixture {
                io,
                _effects_rx: effects_rx,
                shutdown_actuator_rx: shutdown_rx,
                hard_shutdown_actuator_rx: hard_shutdown_rx,
                hard_shutdown_done_tx,
            }
        }

        /// Recording closure for the injectable `exit_fn` — the test asserts the code recorded here
        /// matches `HARD_EXIT_CODE`. The `Mutex` guards against multi-threaded tests; the inner
        /// function runs synchronously so there is no contention.
        struct ExitRecorder {
            code: Mutex<Option<i32>>,
        }

        impl ExitRecorder {
            fn new() -> Self {
                Self { code: Mutex::new(None) }
            }
            fn record(&self, code: i32) {
                *self.code.lock().expect("ExitRecorder mutex poisoned") = Some(code);
            }
            fn taken(&self) -> Option<i32> {
                *self.code.lock().expect("ExitRecorder mutex poisoned")
            }
        }

        /// SIGHUP returns `Reload` without touching the actuator-coord channels — the inner function
        /// defers the apply effect to the caller; the only side effect inside the inner function is
        /// the `tracing::info!` log.
        #[test]
        fn sighup_returns_reload_without_pulsing_actuator() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            let mut first_termination: Option<Instant> = None;
            let action = resolve_signal(
                SIGHUP,
                Instant::now(),
                &mut first_termination,
                &fixture.io,
                |code| {
                    recorder.record(code);
                },
            );
            assert_eq!(action, SignalAction::Reload);
            assert!(first_termination.is_none(), "SIGHUP must not arm first_termination");
            assert!(fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
            assert_eq!(recorder.taken(), None, "exit_fn not invoked on SIGHUP");
        }

        /// First SIGTERM: arms `first_termination`, pulses `shutdown_actuator_tx`, returns
        /// `Shutdown`. Does NOT pulse `hard_shutdown_actuator_tx` or invoke `exit_fn`.
        #[test]
        fn first_sigterm_arms_first_termination_and_pulses_shutdown() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            let mut first_termination: Option<Instant> = None;
            let now = Instant::now();
            let action =
                resolve_signal(SIGTERM, now, &mut first_termination, &fixture.io, |code| {
                    recorder.record(code);
                });
            assert_eq!(action, SignalAction::Shutdown);
            assert_eq!(first_termination, Some(now));
            assert!(!fixture.shutdown_actuator_rx.is_empty(), "shutdown pulse queued");
            assert!(
                fixture.hard_shutdown_actuator_rx.is_empty(),
                "hard-shutdown must NOT fire on first observation",
            );
            assert_eq!(recorder.taken(), None);
        }

        /// First SIGINT mirrors first SIGTERM — pinned separately because the dispatch branches on
        /// both signums identically; a future refactor that accidentally limited the arm to SIGTERM
        /// would fail this test.
        #[test]
        fn first_sigint_arms_first_termination_and_pulses_shutdown() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            let mut first_termination: Option<Instant> = None;
            let action = resolve_signal(
                SIGINT,
                Instant::now(),
                &mut first_termination,
                &fixture.io,
                |code| {
                    recorder.record(code);
                },
            );
            assert_eq!(action, SignalAction::Shutdown);
            assert!(first_termination.is_some());
            assert!(!fixture.shutdown_actuator_rx.is_empty());
        }

        /// Second SIGINT within the hard-exit window: pulses `hard_shutdown_actuator_tx`, waits for
        /// the planted confirm pulse, and invokes `exit_fn(HARD_EXIT_CODE)`. Returns `HardExit`.
        #[test]
        fn second_sigint_within_window_triggers_hard_exit() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            // Plant the actuator's "phase 3 done" pulse so the inner function's `recv_timeout`
            // returns `Ok(())` immediately rather than waiting the full
            // HARD_SHUTDOWN_CONFIRM_TIMEOUT.
            fixture.hard_shutdown_done_tx.try_send(()).expect("plant confirm pulse");
            let mut first_termination: Option<Instant> = None;

            let t0 = Instant::now();
            let _ = resolve_signal(SIGINT, t0, &mut first_termination, &fixture.io, |code| {
                recorder.record(code);
            });
            assert_eq!(recorder.taken(), None, "first SIGINT does not escalate");

            let t1 = t0 + Duration::from_millis(100);
            let action = resolve_signal(SIGINT, t1, &mut first_termination, &fixture.io, |code| {
                recorder.record(code);
            });
            assert_eq!(action, SignalAction::HardExit);
            assert_eq!(recorder.taken(), Some(crate::signals::HARD_EXIT_CODE));
            assert!(
                !fixture.hard_shutdown_actuator_rx.is_empty(),
                "second SIGINT must fire hard-shutdown pulse",
            );
        }

        /// Second SIGTERM *outside* the hard-exit window does NOT escalate — it re-arms
        /// `first_termination` as if it were the first observation, and pulses `shutdown_actuator_tx`
        /// again.
        #[test]
        fn second_sigterm_outside_window_does_not_escalate() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            let mut first_termination: Option<Instant> = None;

            let t0 = Instant::now();
            let _ = resolve_signal(SIGTERM, t0, &mut first_termination, &fixture.io, |code| {
                recorder.record(code);
            });
            // Drain the first shutdown pulse so the channel has room for the second (bounded(1)).
            let _ = fixture.shutdown_actuator_rx.try_recv();

            // 3s later — outside the 2s HARD_EXIT_WINDOW.
            let t1 = t0 + Duration::from_secs(3);
            let action = resolve_signal(SIGTERM, t1, &mut first_termination, &fixture.io, |code| {
                recorder.record(code);
            });
            assert_eq!(action, SignalAction::Shutdown);
            assert_eq!(first_termination, Some(t1), "first_termination re-armed to t1");
            assert!(!fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
            assert_eq!(recorder.taken(), None);
        }

        /// An unknown signal value returns `None` without side effects — the production signal-hook
        /// handler only registers `HANDLED_SIGNALS`, but the inner function defends against a future
        /// addition that wires through an unexpected signum.
        #[test]
        fn unknown_signum_returns_none() {
            let fixture = fixture();
            let recorder = ExitRecorder::new();
            let mut first_termination: Option<Instant> = None;
            let action = resolve_signal(
                SIGUSR1,
                Instant::now(),
                &mut first_termination,
                &fixture.io,
                |code| {
                    recorder.record(code);
                },
            );
            assert_eq!(action, SignalAction::None);
            assert!(first_termination.is_none());
            assert!(fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
            assert_eq!(recorder.taken(), None);
        }
    }
}
