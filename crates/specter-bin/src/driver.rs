//! Engine driver — the bin's main-thread loop, split across focused submodules with the spine here.
//!
//! [`EngineDriver`] owns the [`Engine`], the [`Loader`], a [`state::DriverState`] (process-level
//! facts: start instants + reload counters + socket path), the actuator-coordination channels, the
//! prober, and the two mio-reactor halves: [`reactor::Reactor`] (kernel-driven non-IPC sources) and
//! [`ipc::Hub`] (the operator-IPC listener + per-conn map). This module holds the struct and its
//! lifecycle ([`EngineDriver::new`], [`EngineDriver::run`]). The load-bearing work lives next to it:
//!
//! - [`tick`] — one pass of the drain order. The hot loop; new inbound-path work lands there.
//! - [`reload`] — the config read again and taken, whatever asked for it, and each watch's path
//!   looked at again where an operator did.
//! - [`forward`] — steps an input, lent the watcher, and ships its `StepOutput` downstream; maps a
//!   `Diagnostic` to tracing, fans diagnostics out to live IPC subscribers via
//!   [`ipc::Hub::dispatch_to_subscribers`], and performs the config file's own watch's run.
//! - [`state`] — driver-owned process facts (startup instants, reload counters, socket path) consumed
//!   by the IPC `status` surface.
//! - [`reactor`] — owner of the mio reactor surface for kernel-driven non-IPC sources (watcher,
//!   signal pipe, waker, channel receivers).
//! - [`ipc`] — the daemon-side IPC concern: kernel-fd owner ([`ipc::Hub`]), per-conn state
//!   ([`ipc::conns`]), verb dispatch ([`ipc::dispatch`]), and engine-state projection
//!   ([`ipc::project`]) — all registered against the same Poll selector as the Reactor via a
//!   [`mio::Registry::try_clone()`] handle.
//!
//! All file I/O is on this thread — no Mutex.

mod forward;
mod ipc;
mod reactor;
mod reload;
mod state;
mod tick;
mod wake;

use crate::actuator::ActuatorIO;
use crate::ipc::protocol::ReloadTrigger;
use crate::loader::Loader;
use crate::log::LogHandle;
use specter_engine::{Engine, Input};
use specter_sensor::{DefaultWatcher, FsWatcher, Prober, WorkerProber};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::Instant;

pub(crate) use ipc::Hub;
pub(crate) use reactor::Reactor;
pub(crate) use state::DriverState;
pub(crate) use wake::{WakeHandle, WakingSink};

/// Engine driver — see module rustdoc.
///
/// **Generic over the sensor's two halves**, its watcher and its prober, so tests can substitute
/// the sensor crate's `MockFsWatcher` (whose socketpair-backed `AsFd` surface lets
/// reactor-integration tests run against a real `mio::Poll`) and `MockProber`. Production uses the
/// platform [`DefaultWatcher`] and [`WorkerProber`]; the type parameters' defaults keep `app.rs`
/// and call sites free of naming them (inference fills the types from what [`Self::new`] is passed).
///
/// **The fields drop in their order.** [`ipc::Hub`] drops BEFORE [`reactor::Reactor`] so its explicit
/// `Drop` impl can deregister the listener + every live conn stream against the still-live Poll
/// selector; [`reactor::Reactor`] drops LAST so the mio reactor fds (watcher, signal pipe, waker)
/// outlive every channel-sender clone the driver holds — a stray send-to-disconnected from a midway
/// drop can't fire on a partially-torn-down reactor.
///
/// **Shutdown is co-owned with the actuator.** [`Self::run`] returns once a tick stops, with whether
/// the stop was asked ([`Stop`]): where `effect_complete_rx` observes
/// [`crossbeam::channel::TryRecvError::Disconnected`] (the actuator thread exited — clean or crashed
/// — and its [`wake::WakingSink`] dropped, closing the channel before it pulsed the wake), or where
/// the reactor fails. A second SIGINT/SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`] exits the
/// process ([`resolve_signal`]). The first SIGINT/SIGTERM pulses `shutdown_actuator_tx` and arms
/// `first_termination`, and the driver keeps ticking: a mutating verb is refused with
/// [`crate::ipc::protocol::WireErrorCode::ShuttingDown`], a reload takes nothing and no walk's answer
/// is stepped, so no run starts, while effect completions arriving during the actuator's SIGTERM →
/// grace → SIGKILL → reap-drain pipeline continue to flow through [`EngineDriver::forward`].
/// [`crate::signals::SignalPipe`] lives inside [`reactor::Reactor`] lives inside this driver — all
/// three stay alive until the actuator-gone signal lands — so the second-tap hard-exit handshake
/// stays installed across the entire actuator-grace window, leaving no handshake orphaned mid-grace.
pub(crate) struct EngineDriver<W: FsWatcher = DefaultWatcher, P: Prober = WorkerProber> {
    engine: Engine,
    loader: Loader,
    log_handle: LogHandle,
    /// Process-level facts (startup instants + reload counters + socket path). Constructed at boot
    /// via [`DriverState::new`] and mutated only through [`DriverState::record_reload`] — the edge
    /// method guarantees the counter fields move together. Consumed by the IPC `status` surface.
    driver_state: DriverState,
    prober: P,
    actuator_io: ActuatorIO,
    /// Timestamp of the first SIGINT / SIGTERM the driver observed. `None` until the first signal
    /// lands; the next SIGINT / SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`] escalates to
    /// the hard-exit path. Outside the window, the field re-arms with the new timestamp.
    ///
    /// **Dual role.** `Some` from the first termination on, never `None` again: it is the one record
    /// that a stop has begun, and no flag beside it repeats it.
    first_termination: Option<Instant>,
    /// The operator-IPC kernel surface — bound listener + per-conn map + per-conn Token allocator +
    /// a [`mio::Registry::try_clone()`] handle pointing at the [`reactor::Reactor`]'s Poll selector.
    /// Owned by the driver for the lifetime of the daemon; constructed once in `app::try_run` from
    /// the registry clone the Reactor handed back.
    ///
    /// Field-order BEFORE `reactor` so the explicit `Drop` impl on [`ipc::Hub`] can deregister the
    /// listener + every live conn stream against the still-live Poll selector; once the Hub is gone,
    /// its Registry clone drops, leaving the Reactor's own Poll holding the last Arc-reference to
    /// the underlying selector. See [`ipc::hub`]'s module rustdoc for the Hub-internal field drop
    /// order.
    ipc: Hub,
    /// The mio reactor surface for kernel-driven non-IPC sources — kqueue/inotify watcher, signal
    /// pipe, and the `Arc<Waker>` shared with the prober + actuator wake-bearing senders. Owned by
    /// the driver for the lifetime of the daemon; constructed once in `app::try_run` and threaded
    /// through [`Self::new`].
    ///
    /// Field-order LAST so the static-source fds (watcher, signal pipe, waker) outlive every
    /// channel-sender clone the driver holds — a stray send-to-disconnected from a midway drop can't
    /// fire on a partially-torn-down Reactor. See [`reactor::Reactor`]'s module rustdoc for the
    /// Reactor-internal field drop order.
    reactor: Reactor<W>,
}

impl<W: FsWatcher, P: Prober> std::fmt::Debug for EngineDriver<W, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineDriver")
            .field("loader", &self.loader)
            .field("log_handle", &self.log_handle)
            .field("driver_state", &self.driver_state)
            .field("ipc", &self.ipc)
            .field("reactor", &self.reactor)
            .finish_non_exhaustive()
    }
}

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Build the driver from preconstructed pieces.
    ///
    /// The [`Reactor`] is constructed first, in `app::try_run`, because it anchors the canonical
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
        engine: Engine, loader: Loader, socket_path: PathBuf, log_handle: LogHandle, prober: P,
        actuator_io: ActuatorIO, ipc: Hub, reactor: Reactor<W>,
    ) -> Self {
        Self {
            engine,
            loader,
            log_handle,
            driver_state: DriverState::new(socket_path),
            prober,
            actuator_io,
            first_termination: None,
            ipc,
            reactor,
        }
    }

    /// Step the engine to the watches the loader wants.
    fn step_watches(&mut self, now: Instant) {
        self.step(Input::Watches(self.loader.wanted()), now);
    }

    /// The driver's life: the engine stepped to the watches the loader wants, then a tick at a time
    /// until one stops, and how.
    pub(crate) fn run(&mut self) -> Stop {
        self.step_watches(Instant::now());
        loop {
            if let ControlFlow::Break(stop) = self.tick() {
                break stop;
            }
        }
    }

    /// One signal the reactor read off its pipe: a SIGHUP reloads the config, a first SIGINT or
    /// SIGTERM starts the actuator's stop, and a second within [`crate::signals::HARD_EXIT_WINDOW`]
    /// exits the process ([`resolve_signal`]).
    fn dispatch_signal(&mut self, signal: i32, now: Instant) {
        match resolve_signal(signal, now, &mut self.first_termination, &self.actuator_io) {
            SignalAction::None | SignalAction::Shutdown => {}
            // A refusal is said by the log alone: a signal has no one to answer.
            SignalAction::Reload => {
                let _ = self.reload(ReloadTrigger::Sighup, now);
            }
            SignalAction::HardExit => std::process::exit(crate::signals::HARD_EXIT_CODE),
        }
    }
}

/// How the driver's loop ended ([`EngineDriver::run`]).
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    /// The actuator ended after a SIGINT or a SIGTERM told it to.
    Asked,
    /// The reactor failed, or the actuator ended with no stop asked: said where it was met.
    Unasked,
}

/// What [`resolve_signal`] made of a signal, once it has done what needs no driver: what the driver
/// does next.
#[derive(Debug, Eq, PartialEq)]
enum SignalAction {
    /// A signal the daemon does not handle: nothing.
    None,
    /// SIGHUP: the driver reloads the config, under [`ReloadTrigger::Sighup`].
    Reload,
    /// A first SIGINT or SIGTERM, or a first since the last left
    /// [`crate::signals::HARD_EXIT_WINDOW`]: `first_termination` armed and the actuator told to stop.
    /// The driver ticks on until the actuator's end ([`reactor::DrainedTick::actuator_gone`]).
    Shutdown,
    /// A second SIGINT or SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`]: the actuator told to
    /// kill its children and its answer waited on. The driver exits the process, with
    /// [`crate::signals::HARD_EXIT_CODE`].
    HardExit,
}

/// What a signal does that needs no driver, answered as what the driver does next: a termination
/// arms `first_termination` and tells the actuator to stop, and a second within
/// [`crate::signals::HARD_EXIT_WINDOW`] tells it to kill its children and waits on its answer. Apart
/// from the driver, so its tests reach every arm with no driver built.
fn resolve_signal(
    signal: i32, now: Instant, first_termination: &mut Option<Instant>, io: &ActuatorIO,
) -> SignalAction {
    use crate::signals::{HARD_EXIT_WINDOW, HARD_SHUTDOWN_CONFIRM_TIMEOUT};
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

    use super::WakingSink;
    use super::ipc::conns::{ACCEPT_CAP, ConnRole, MissedWindow, StreamFilter};
    use super::ipc::hub::{EnqueueOutcome, MAX_IPC_CONNS, TOKEN_CONN_BASE};
    use super::{EngineDriver, Hub, Reactor, Stop};
    use crate::actuator::ActuatorIO;
    use crate::ipc::protocol::{
        ReloadTrigger, ResponsePayload, ShowResponse, WireErrorCode, WireRequest,
    };
    use crate::ipc::wire::{WireLine, WireTime};
    use crate::loader::{CONFIG_WATCH, ConfigWatch, Loader};
    use crate::testkit::{MockLog, attached, config_from_watches, idle, minted};
    use compact_str::CompactString;
    use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
    use specter_actuator::RunWiring;
    use specter_config::{Config, LogArgs, LogConfig};
    use specter_core::testkit::{key, true_program};
    use specter_core::{
        ClassSet, Departure, Diagnostic, DiagnosticTag, Effect, EffectCompletion, EffectOutcome,
        EffectScope, EntryStat, FsEvent, LossyPath, ProbeRead, ProbeRequest, ProbeResponse,
        ResourceId, SettleSpec, SpawnSpec, StateLabel, WatchFailure, WatchId, WatchOutcome,
        WatchParameters, WatchRequest, WatcherEvent,
    };
    use specter_engine::testkit::{DEFAULT_EVENTS, Harness, anchor_request};
    use specter_engine::{Engine, Input, ReactionAccount, StepOutput, TreeSnapshot, WatchAccount};
    use specter_sensor::testkit::{MockFsWatcher, MockProber, PacedMockFsWatcher, UNSERVED_STAT};
    use specter_sensor::{FsWatcher, Watcher};
    use std::io::{Read, Write};
    use std::ops::ControlFlow;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};

    // ============================================================
    // Fixtures + rig
    // ============================================================

    /// Bundle of handles a test holds to drive [`EngineDriver`] without the [`crate::app`]
    /// orchestration layer.
    ///
    /// Field order is the drop order — the driver (owning the Hub and Reactor) drops before
    /// `_temp_dir`, so the listener fd closes before the tempdir reaps the socket file.
    struct TestRig<W: FsWatcher = MockFsWatcher> {
        driver: EngineDriver<W, MockProber>,
        /// Held so the actuator-thread side of the bundle survives — `ActuatorIO::pair` returns the
        /// consumer halves here; without holding them, the driver's `effects_tx` senders would
        /// observe Disconnected on the first `try_send`.
        actuator_side: RunWiring,
        /// The prober's sink, as the pool holds it: a send lands on the channel the reactor drains,
        /// then wakes it.
        prober_sink: WakingSink<ProbeResponse>,
        /// The actuator's sink, as its thread holds it, until [`TestRig::drop_effect_sink`] drops
        /// it as the thread's end does.
        effect_sink: Option<WakingSink<EffectCompletion>>,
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

    /// [`rig_for`] `config`, its watches stepped as [`EngineDriver::run`] steps them first.
    fn rig_started(config: Config, config_path: PathBuf) -> TestRig {
        let mut rig = rig_for(config, config_path);
        rig.driver.step_watches(Instant::now());
        rig
    }

    /// [`rig_for`] the config `text`, written to `config_path` and taken from it as the start takes
    /// it, its engine [`idle`] on a disk holding `paths`.
    ///
    /// The rig's watcher holds none of the watches the engine's harness bound, and serves what each
    /// was bound with: one asked for again is placed on the object it stood on.
    fn rig_over<const N: usize>(paths: [&str; N], text: &str, config_path: PathBuf) -> TestRig {
        std::fs::write(&config_path, text).expect("write the config");
        let config = Loader::read(&config_path).expect("the config is taken");
        let harness = idle(&config, paths);
        let mut watcher = MockFsWatcher::new();
        for (path, stat) in harness.watcher().bound() {
            watcher.serve(path, stat);
        }
        let mut rig = rig_with(watcher, config, config_path);
        rig.driver.engine = harness.into_engine();
        rig
    }

    /// Build a [`TestRig`] over `watcher` for the supplied config + `config_path`, its loader asking
    /// for no watch on the file. Every other kernel-side resource is freshly allocated per call: a
    /// bound `UnixListener`, a fresh `mio::Poll` (via [`Reactor::new`]), the Hub's `Registry` clone
    /// (via [`Reactor::registry_clone`]), a fresh `Signals` iterator, and the two channels the actors
    /// answer on, each behind a [`WakingSink`] over a [`Reactor::wake_handle`] clone.
    fn rig_with<W: FsWatcher>(watcher: W, config: Config, config_path: PathBuf) -> TestRig<W> {
        let temp_dir = tempfile::TempDir::new().expect("tempdir");
        let socket_path = temp_dir.path().join("specter-test.sock");
        let listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind tmp ipc socket");
        let signals = crate::signals::register_signal_handlers().expect("signal pipe init");
        let (prober_response_tx, prober_response_rx) = crossbeam::channel::unbounded();
        let (effect_complete_tx, effect_complete_rx) = crossbeam::channel::unbounded();
        let reactor = Reactor::new(watcher, signals, prober_response_rx, effect_complete_rx)
            .expect("reactor init");
        // Mint the Registry clone + the sinks BEFORE the reactor moves into the driver constructor
        // — once moved, the borrows are no longer reachable.
        let registry_for_ipc = reactor.registry_clone().expect("registry clone");
        let prober_sink = WakingSink::new(prober_response_tx, reactor.wake_handle());
        let effect_sink = WakingSink::new(effect_complete_tx, reactor.wake_handle());
        let ipc = Hub::new(listener, registry_for_ipc).expect("ipc server init");
        let (actuator_io, actuator_side) = ActuatorIO::pair();

        // Stderr's log whatever the config names: a file's would open the path and start a writer
        // each reload reopens through. Its subscriber is dropped, installed nowhere: no rig races
        // another for the global subscriber, and a reload's level filters no line.
        let (_, log_handle, _) = crate::log::build(LogArgs::default(), &LogConfig::default())
            .expect("stderr's log builds");
        let loader = Loader::new(config_path, config, ConfigWatch::Off);

        let driver = EngineDriver::new(
            Engine::new(),
            loader,
            socket_path.clone(),
            log_handle,
            MockProber::new(),
            actuator_io,
            ipc,
            reactor,
        );

        TestRig {
            driver,
            actuator_side,
            prober_sink,
            effect_sink: Some(effect_sink),
            socket_path,
            _temp_dir: temp_dir,
        }
    }

    impl<W: FsWatcher> TestRig<W> {
        /// The actuator's sink. Panics once [`Self::drop_effect_sink`] has dropped it.
        fn effect_sink(&self) -> &WakingSink<EffectCompletion> {
            self.effect_sink.as_ref().expect("the actuator's sink was dropped")
        }

        /// End the actuator as its thread's exit does: drop its sink, which closes the channel and
        /// wakes the reactor. The Reactor's `effect_complete_rx` observes
        /// [`crossbeam::channel::TryRecvError::Disconnected`] on the next `try_recv`, surfacing as
        /// [`super::reactor::DrainedTick::actuator_gone`] `== true`. Panics if already dropped.
        fn drop_effect_sink(&mut self) {
            self.effect_sink.take().expect("the actuator's sink was dropped");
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

    /// Dynamic single-watch config, its literal prefix `path`: the brace expansion makes it one.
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

    /// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
    fn request(name: &str, anchor: &str) -> WatchRequest {
        WatchRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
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

    /// Wake the rig's reactor as an actor's send does, with nothing sent: the next tick's poll ends
    /// at once.
    fn wake_reactor(rig: &TestRig) {
        rig.driver.reactor.wake_handle().wake().expect("the reactor wakes");
    }

    /// Drive the rig's tick to the deadline, polling for a complete LF-delimited JSON response on
    /// `client`. Returns the parsed [`ResponsePayload`] or `None` on timeout. Each loop iteration
    /// wakes the reactor (so `tick` returns promptly) and reads whatever bytes the kernel has
    /// buffered.
    fn run_until_response(rig: &mut TestRig, client: &mut UnixStream) -> Option<ResponsePayload> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf: Vec<u8> = Vec::new();
        while Instant::now() < deadline {
            wake_reactor(rig);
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

    /// A client subscribed to the lines about the watch `name`, every watch's where it is none, under
    /// `tags`, every line's where they are none, its ack read: a line it takes said from here reaches
    /// it.
    fn subscribe(rig: &mut TestRig, name: Option<&str>, tags: Vec<DiagnosticTag>) -> UnixStream {
        let mut client = ipc_connect(rig);
        let name = name.map(CompactString::from);
        let ack = ipc_round_trip(rig, &mut client, &WireRequest::Subscribe { name, tags });
        assert!(matches!(ack, ResponsePayload::SubscribeAck { .. }), "got {ack:?}");
        client
    }

    /// The first `count` lines `stream` carries of the kinds `kinds`, each as its kind and the name
    /// of the watch it is about, in the order said.
    fn watch_lines(
        rig: &mut TestRig, stream: &mut UnixStream, kinds: &[&str], count: usize,
    ) -> Vec<(String, String)> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut bytes = Vec::new();
        let mut said = Vec::new();
        while said.len() < count && Instant::now() < deadline {
            wake_reactor(rig);
            let _ = rig.driver.tick();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(read) => bytes.extend_from_slice(&chunk[..read]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => panic!("the stream reads: {error}"),
            }
            while let Some(end) = bytes.iter().position(|&byte| byte == b'\n') {
                let line: Vec<u8> = bytes.drain(..=end).collect();
                let value: serde_json::Value =
                    serde_json::from_slice(&line).expect("a line is JSON");
                let kind = value["diag"].as_str().expect("a line says its kind");
                if kinds.contains(&kind) {
                    let name = value["watch"].as_str().expect("a watch's line names it");
                    said.push((kind.to_owned(), name.to_owned()));
                }
            }
        }
        said
    }

    // ============================================================
    // Shutdown lifecycle — driver-owns-grace
    // ============================================================

    /// The first SIGINT keeps the loop running. After [`EngineDriver::dispatch_signal`] arms
    /// `first_termination` and pulses `shutdown_actuator_tx`, a subsequent [`EngineDriver::tick`]
    /// goes on — the driver stays alive through the actuator's grace pipeline. The shutdown only
    /// closes the loop via the actuator-gone signal ([`super::reactor::DrainedTick::actuator_gone`]),
    /// exercised by [`the_actuators_end_after_a_termination_stops_the_tick_asked`].
    #[test]
    fn first_sigint_does_not_close_tick_loop() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some(), "first SIGINT arms first_termination");

        wake_reactor(&rig);
        assert_eq!(
            rig.driver.tick(),
            ControlFlow::Continue(()),
            "post-SIGINT tick continues — the actuator-gone signal has not landed",
        );
    }

    /// Once a stop has begun a walk's answer starts no run, which the actuator would drop: none is
    /// handed over, and none is said. What falls due is taken still, here the deadline of the burst
    /// that waits: left, it would have every poll of the grace wait for nothing. With no stop begun
    /// the answer runs.
    #[test]
    fn a_walks_answer_runs_nothing_once_a_stop_has_begun() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        for (stopping, runs) in [(false, 1), (true, 0)] {
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
            let request = request("w", "/w");
            let ms = Duration::from_millis;
            let settle = SettleSpec { settle: ms(1), max_settle: ms(5) };
            let mut harness = Harness::new(["/w/a"]);
            harness.attach(WatchRequest {
                parameters: WatchParameters { settle, ..request.parameters },
                ..request
            });
            harness.read("w");
            harness.disk_mut().write("/w/a", 1);
            harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
            harness.advance_to_read("w");
            let read = harness.request("w");
            let (owner, correlation) = (read.owner, read.correlation);
            let outcome = harness.disk().probe(read);
            rig.driver.engine = harness.into_engine();
            if stopping {
                rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, Instant::now());
            }
            rig.prober_sink
                .send(ProbeResponse { owner, correlation, outcome })
                .expect("send into wake'd channel");
            // The harness's clock starts at the wall's: the deadline falls inside the sleep.
            std::thread::sleep(ms(10));

            let log = MockLog::default();
            let flow = tracing::subscriber::with_default(log.clone(), || rig.driver.tick());

            assert_eq!(flow, ControlFlow::Continue(()), "stopping = {stopping}");
            let said =
                log.take_lines().iter().filter(|(_, l)| l.starts_with("watch_fired")).count();
            assert_eq!((take_effects(&rig).len(), said), (runs, runs), "stopping = {stopping}");
            let timeout = rig.driver.block_timeout(Instant::now());
            assert_eq!(timeout, None, "nothing is left due, stopping = {stopping}");
        }
    }

    /// After the driver observes a SIGINT, the `Reload` verb is refused with
    /// [`WireErrorCode::ShuttingDown`], as every mutating verb is. The reload refuses itself
    /// ([`EngineDriver::reload`]); the rig holds no config file, so a reload let through would answer
    /// `reload_refused`.
    #[test]
    fn ipc_reload_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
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
    }

    /// `Disable` and `Enable` mid-shutdown both refuse with [`WireErrorCode::ShuttingDown`], at the
    /// gate ahead of the dispatch: a real `build` watch is attached, and a `Disable` let through
    /// would detach it.
    #[test]
    fn ipc_disable_and_enable_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        assert!(rig.driver.engine.watch("build").is_some());

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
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
        // The watch stayed attached — the gate refused the verb before the engine surface mutated.
        assert!(
            rig.driver.engine.watch("build").is_some(),
            "Disable refused without touching engine state",
        );
        assert!(
            rig.driver.loader.disabled_runtime().is_empty(),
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
    }

    /// The actuator's end once a termination has begun the stop is the stop asked for: the tick
    /// stops, and says nothing of it.
    #[test]
    fn the_actuators_end_after_a_termination_stops_the_tick_asked() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, Instant::now());

        rig.drop_effect_sink();

        wake_reactor(&rig);
        let log = MockLog::default();
        let flow = tracing::subscriber::with_default(log.clone(), || rig.driver.tick());
        assert_eq!(flow, ControlFlow::Break(Stop::Asked));
        assert!(log.take_lines().is_empty(), "the tick says nothing of a stop asked for");
    }

    /// The actuator-gone signal: dropping the actuator's sink, which closes its channel and then
    /// pulses the wake as the actuator thread's exit does, surfaces as
    /// [`super::reactor::DrainedTick::actuator_gone`] `== true` on the next tick, which stops. With
    /// no termination signalled the stop is unasked, and the log says so.
    #[test]
    fn the_actuators_end_with_no_termination_stops_the_tick_unasked() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.drop_effect_sink();

        wake_reactor(&rig);
        let log = MockLog::default();
        let flow = tracing::subscriber::with_default(log.clone(), || rig.driver.tick());
        assert_eq!(flow, ControlFlow::Break(Stop::Unasked));
        assert_eq!(
            log.take_lines(),
            [(tracing::Level::ERROR, "the actuator ended unasked; shutting down".to_owned())],
        );
    }

    /// A watcher whose drain fails stops the tick, unasked, and the log says the reactor failed.
    #[test]
    fn a_watcher_whose_drain_fails_stops_the_tick() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        rig.driver.reactor.watcher_mut().fail_next_drain(std::io::Error::other("unreadable"));

        wake_reactor(&rig);
        let log = MockLog::default();
        let flow = tracing::subscriber::with_default(log.clone(), || rig.driver.tick());
        assert_eq!(flow, ControlFlow::Break(Stop::Unasked));
        assert_eq!(
            log.take_lines(),
            [(tracing::Level::ERROR, "the reactor failed; shutting down".to_owned())],
        );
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
            wake_reactor(&rig);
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
            wake_reactor(&rig);
            let _ = rig.driver.tick();
            if held(&rig) == 0 {
                break;
            }
        }
        assert_eq!(held(&rig), 0, "all conns drained after client disconnect");
    }

    /// Set the soft open-file limit to `soft`, the hard one kept. A test process is its own: nextest
    /// runs each test in a process of its own, and the limit is the process's.
    fn set_open_file_limit(soft: rlim_t) {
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
        wake_reactor(&rig);
        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()), "the daemon lives");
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
    }

    /// An accept that goes on failing holds the listener back a pause at a time, where reading it
    /// at once would spin the driver; once the error clears, the client still queued is taken and
    /// answered. Not on macOS, where an accept that finds no descriptor drops its connection, so
    /// none is left queued.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_accept_error_that_stands_is_waited_out_a_pause_at_a_time() {
        use std::sync::mpsc::{self, RecvTimeoutError};

        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);

        let mut queued = ipc_connect(&rig);
        // A bound of its own, so a tick returns though nothing else is due: a wake 300 ms on, until
        // the ticks are done.
        let waker = rig.driver.reactor.wake_handle();
        let (done, until_done) = mpsc::channel::<()>();
        let bound = std::thread::spawn(move || {
            while until_done.recv_timeout(Duration::from_millis(300))
                == Err(RecvTimeoutError::Timeout)
            {
                waker.wake().expect("the reactor wakes");
            }
        });
        let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
        // Below what the rig holds, so no open succeeds, the spare's given up or not.
        set_open_file_limit(8);
        let start = Instant::now();
        let mut ticks = 0;
        while start.elapsed() < Duration::from_millis(600) {
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()), "the daemon lives");
            ticks += 1;
        }
        drop(done);
        bound.join().expect("the bound's thread ends");
        assert!(ticks <= 12, "{ticks} ticks in 600 ms: the driver spins on the listener");

        set_open_file_limit(soft);
        let reply = ipc_round_trip(&mut rig, &mut queued, &WireRequest::Status);
        assert!(
            matches!(reply, ResponsePayload::Status(_)),
            "the queued client is answered: {reply:?}"
        );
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
        wake_reactor(&rig);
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
    }

    /// `Subscribe` stays accessible after the driver observes shutdown — its mutation is bin-local
    /// (flipping `conn.role`) and does not touch engine state. Operators can `specter tail` a
    /// wind-down to observe the actuator's grace + reap-drain diagnostics.
    #[test]
    fn ipc_subscribe_allowed_mid_shutdown() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
        match reply {
            ResponsePayload::SubscribeAck { id: None } => {}
            other => panic!("expected SubscribeAck(None) mid-shutdown, got {other:?}"),
        }
    }

    mod reload {
        use super::*;
        use crate::driver::reload::ReloadRefusal;
        use tracing::level_filters::LevelFilter;

        /// A `[[watch]]` named `name` on `path` running `true`, and `knobs`, a line each.
        fn block(name: &str, path: &str, knobs: &[&str]) -> String {
            let knobs = knobs.join("\n");
            format!(
                r#"
[[watch]]
name    = "{name}"
path    = "{path}"
actions = [{{ exec = ["true"] }}]
{knobs}
"#
            )
        }

        /// `text` written over the rig's config file and reloaded, as a SIGHUP reloads it.
        fn reload_to(rig: &mut TestRig, text: &str) {
            std::fs::write(rig.driver.loader.path(), text).expect("write the config");
            rig.driver.reload(ReloadTrigger::Sighup, Instant::now()).expect("the reload is taken");
        }

        /// The watch `name` the rig's engine holds. Panics where it holds none.
        fn watch<'r>(rig: &'r TestRig, name: &str) -> WatchAccount<'r> {
            rig.driver.engine.watch(name).unwrap_or_else(|| panic!("no watch is named {name}"))
        }

        /// The watch's `scope`.
        fn scope(watch: WatchAccount<'_>) -> EffectScope {
            match watch.reaction() {
                ReactionAccount::Spawn { parameters, .. }
                | ReactionAccount::Mint { parameters, .. } => parameters.spawn.scope(),
            }
        }

        /// The watch's `max_settle`.
        fn max_settle(watch: WatchAccount<'_>) -> Duration {
            match watch.reaction() {
                ReactionAccount::Spawn { parameters, .. }
                | ReactionAccount::Mint { parameters, .. } => parameters.settle.max_settle,
            }
        }

        /// The watch's `events`.
        fn events(watch: WatchAccount<'_>) -> ClassSet {
            match watch.reaction() {
                ReactionAccount::Spawn { events, .. } | ReactionAccount::Mint { events, .. } => {
                    events
                }
            }
        }

        /// An edit of what a watch runs applies in place, the watch keeping its number: its `settle`,
        /// and its `scope` where `events` are written, the mask the scope would move.
        #[test]
        fn an_edit_of_settle_or_scope_with_events_written_rebinds_the_watch() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let written = r#"events = ["structure", "content"]"#;
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[written]), config_path);
            let held = watch(&rig, "w").id();

            reload_to(&mut rig, &block("w", "/w", &[written, r#"settle = "2s""#]));
            let w = watch(&rig, "w");
            assert_eq!(
                (w.id(), w.settle_spec().settle),
                (held, Duration::from_secs(2)),
                "a settle edit"
            );

            let per_file = [written, r#"settle = "2s""#, r#"scope = "per-stable-file""#];
            reload_to(&mut rig, &block("w", "/w", &per_file));
            let w = watch(&rig, "w");
            assert_eq!(
                (w.id(), scope(w)),
                (held, EffectScope::PerStableFile),
                "a scope edit, events written"
            );
        }

        /// An edit of where a watch watches, of the scan its tree is read under or of the mask it
        /// hears it by, replaces it: each of `path`, a scan setting and `events` gives the watch
        /// another number.
        #[test]
        fn an_edit_of_the_path_a_scan_setting_or_events_replaces_the_watch() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/", "/v/"], &block("w", "/w", &[]), config_path);
            let mut held = watch(&rig, "w").id();

            // Each edit adds its knob to the ones before it; the first moves the path alone.
            let mut knobs = Vec::new();
            for (edit, knob) in [
                ("the path", None),
                ("a scan setting", Some("hidden = true")),
                ("events", Some(r#"events = ["content"]"#)),
            ] {
                knobs.extend(knob);
                reload_to(&mut rig, &block("w", "/v", &knobs));
                let replaced = watch(&rig, "w").id();
                assert_ne!(replaced, held, "an edit of {edit} replaces the watch");
                held = replaced;
            }
        }

        /// Where `events` is left out, a `scope` edit moves the default mask, and so replaces the
        /// watch.
        #[test]
        fn a_scope_edit_with_events_left_out_replaces_the_watch() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let held = watch(&rig, "w").id();

            reload_to(&mut rig, &block("w", "/w", &[r#"scope = "per-stable-file""#]));
            let w = watch(&rig, "w");
            assert_eq!(
                (w.id() == held, events(w)),
                (false, ClassSet::DEFAULT_PER_FILE),
                "the mask moved with the scope, and the watch was replaced"
            );
        }

        /// Where `max_settle` is left out, it is an hour or four `settle`, whichever is longer: a
        /// `settle` edit that moves it applies in place, the watch keeping its number.
        #[test]
        fn a_settle_edit_that_moves_the_default_max_settle_applies_in_place() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let five = block("w", "/w", &[r#"settle = "5m""#]);
            let mut rig = rig_over(["/w/"], &five, config_path);
            let held = watch(&rig, "w").id();

            reload_to(&mut rig, &block("w", "/w", &[r#"settle = "20m""#]));
            let w = watch(&rig, "w");
            assert_eq!(
                (w.id(), max_settle(w)),
                (held, Duration::from_mins(80)),
                "the ceiling is four settle, and the watch keeps its number"
            );
        }

        /// `events` written as the default their scope gives leave the watch as it was.
        #[test]
        fn events_written_as_their_default_leave_the_watch_as_it_was() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let held = watch(&rig, "w").id();

            reload_to(&mut rig, &block("w", "/w", &[r#"events = ["structure", "content"]"#]));
            assert_eq!(watch(&rig, "w").id(), held);
        }

        /// A dynamic watch is replaced by an edit of its pattern, or of a scan setting its matches'
        /// trees are read under.
        #[test]
        fn an_edit_of_a_dynamic_watchs_pattern_or_a_scan_setting_replaces_it() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let logs = block("logs", "/w/*/log", &[]);
            let mut rig = rig_over(["/w/a/log/"], &logs, config_path);
            let mut held = watch(&rig, "logs").id();

            for (edit, knobs) in [("the pattern", &[][..]), ("a scan setting", &["hidden = true"])]
            {
                reload_to(&mut rig, &block("logs", "/w/*/logs", knobs));
                let replaced = watch(&rig, "logs").id();
                assert_ne!(replaced, held, "an edit of {edit} replaces the dynamic watch");
                held = replaced;
            }
        }

        /// A block the file holds off (`enabled = false`) reaches no engine, edited or not; enabled,
        /// it attaches as the file then says.
        #[test]
        fn a_block_held_off_in_the_file_attaches_as_last_edited_once_enabled() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let held_off = block("w", "/w", &["enabled = false"]);
            let mut rig = rig_over(["/w/"], &held_off, config_path);
            assert!(rig.driver.engine.watch("w").is_none(), "the file holds it off");

            reload_to(&mut rig, &block("w", "/w", &["enabled = false", r#"settle = "2s""#]));
            assert!(rig.driver.engine.watch("w").is_none(), "an edit while held off is no attach");

            reload_to(&mut rig, &block("w", "/w", &[r#"settle = "2s""#]));
            assert_eq!(
                watch(&rig, "w").settle_spec().settle,
                Duration::from_secs(2),
                "it attaches as edited"
            );
        }

        /// A watch `disable` holds off is edited by no reload; `enable` attaches it as the file the
        /// daemon last took says.
        #[test]
        fn a_watch_enabled_after_its_block_was_edited_attaches_as_edited() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let held = watch(&rig, "w").id();
            let mut client = ipc_connect(&rig);
            let disable = WireRequest::Disable { name: CompactString::const_new("w") };
            let reply = ipc_round_trip(&mut rig, &mut client, &disable);
            assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

            reload_to(&mut rig, &block("w", "/w", &[r#"settle = "2s""#]));
            assert!(rig.driver.engine.watch("w").is_none(), "a reload leaves it held off");

            let mut client = ipc_connect(&rig);
            let enable = WireRequest::Enable { name: CompactString::const_new("w") };
            let reply = ipc_round_trip(&mut rig, &mut client, &enable);
            assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
            let w = watch(&rig, "w");
            assert_eq!(
                (w.id() == held, w.settle_spec().settle),
                (false, Duration::from_secs(2)),
                "enable attaches it anew, as edited"
            );
        }

        /// A watch `disable` holds off whose block a reload then holds off in the file is attached
        /// by no `enable`: the override is let go, and the answer says the file holds it off.
        #[test]
        fn a_watch_enabled_after_the_file_held_its_block_off_answers_toml_disabled() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let mut client = ipc_connect(&rig);
            let disable = WireRequest::Disable { name: CompactString::const_new("w") };
            let reply = ipc_round_trip(&mut rig, &mut client, &disable);
            assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

            reload_to(&mut rig, &block("w", "/w", &["enabled = false"]));

            let mut client = ipc_connect(&rig);
            let enable = WireRequest::Enable { name: CompactString::const_new("w") };
            match ipc_round_trip(&mut rig, &mut client, &enable) {
                ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::TomlDisabled),
                other => panic!("expected Err(TomlDisabled), got {other:?}"),
            }
            assert!(rig.driver.loader.disabled_runtime().is_empty(), "the override is let go");
            assert!(rig.driver.engine.watch("w").is_none(), "and nothing attaches");
        }

        /// An edit of what a dynamic watch runs applies in place: the watch and each match it minted
        /// keep their numbers, and each match runs the new program, which the watch stamps on it.
        #[test]
        fn an_edit_of_a_dynamic_watchs_command_rebinds_it_and_each_match() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            // The dynamic watch `logs`, running `exec`.
            let runs = |exec: &str| {
                format!(
                    r#"
[[watch]]
name    = "logs"
path    = "/w/{{a,b}}/access.log"
actions = [{{ exec = ["{exec}"] }}]
"#
                )
            };
            // What the config's first attach leaves: the template's walk found both matches and
            // minted a watch each.
            let mut rig =
                rig_over(["/w/a/access.log", "/w/b/access.log"], &runs("true"), config_path);
            let template = watch(&rig, "logs").id();
            // The template's matches, in id order.
            let matches = |engine: &Engine| -> Vec<WatchId> {
                engine
                    .watches()
                    .filter(|watch| watch.minted_by() == Some(template))
                    .map(WatchAccount::id)
                    .collect()
            };
            let minted = matches(&rig.driver.engine);
            assert_eq!(minted.len(), 2, "premise: the walk mints both matches");

            reload_to(&mut rig, &runs("echo"));

            let engine = &rig.driver.engine;
            let logs = engine.watch("logs").expect("the template stays");
            assert_eq!(logs.id(), template, "the template keeps its id");
            assert_eq!(matches(engine), minted, "and so does every match it minted");
            let edited = Config::from_str(&runs("echo")).expect("the edit parses");
            let new_program = edited
                .watches()
                .get("logs")
                .expect("the edit enables `logs`")
                .parameters
                .spawn
                .program();
            // What a match runs, and what its template stamps on each.
            let runs_new = |watch: WatchAccount<'_>| match watch.reaction() {
                ReactionAccount::Spawn { parameters, .. }
                | ReactionAccount::Mint { parameters, .. } => {
                    parameters.spawn.program() == new_program
                }
            };
            assert!(runs_new(logs), "the template stamps the new program");
            assert!(
                engine.watches().filter(|watch| minted.contains(&watch.id())).all(runs_new),
                "and each match runs it",
            );
        }

        /// A watch whose path is edited across the pattern's boundary is replaced by the other kind
        /// of watch, each way.
        #[test]
        fn a_path_edited_across_the_patterns_boundary_replaces_the_watch_each_way() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let mut held = watch(&rig, "w").id();

            for (path, dynamic) in [("/w/*", true), ("/w", false)] {
                reload_to(&mut rig, &block("w", path, &[]));
                let w = watch(&rig, "w");
                assert_eq!(
                    (w.id() == held, matches!(w.reaction(), ReactionAccount::Mint { .. })),
                    (false, dynamic),
                    "edited to {path}, the watch is replaced by the other kind"
                );
                held = w.id();
            }
        }

        /// A file the daemon refuses leaves what it holds as it was: the config it last took, and
        /// each watch at its number. Here the file is gone.
        #[test]
        fn a_file_the_daemon_refuses_leaves_its_config_and_every_watch_as_they_were() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            let config = rig.driver.loader.current_config().clone();
            let held = watch(&rig, "w").id();

            std::fs::remove_file(rig.driver.loader.path()).expect("remove the config");
            let refused = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

            assert!(refused.is_err(), "the reload is refused: {refused:?}");
            assert_eq!(rig.driver.loader.current_config(), &config, "the config stands");
            assert_eq!(watch(&rig, "w").id(), held, "and so does its watch");
        }

        /// A reload hands the log the file's `[log]` before it says anything of the file, so the
        /// level the file asks for governs all of it: what the disk refuses of a watch's path, here
        /// one below a file, among the rest.
        #[test]
        fn a_reload_applies_the_files_log_level_before_it_says_more() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let refused = block("w", &format!("{}/w", config_path.display()), &[]);
            let mut rig = rig_over([], "", config_path);
            assert_eq!(rig.driver.log_handle.level(), LevelFilter::INFO, "the rig's log");

            let log = MockLog::default();
            tracing::subscriber::with_default(log.clone(), || {
                reload_to(&mut rig, &format!("[log]\nlevel = \"debug\"\n{refused}"));
            });

            assert_eq!(rig.driver.log_handle.level(), LevelFilter::DEBUG);
            let said = log.take_lines();
            assert_eq!(
                said[..3],
                [
                    (tracing::Level::INFO, "log level updated"),
                    (
                        tracing::Level::WARN,
                        "watched path could not be looked up; specter reload looks again",
                    ),
                    (tracing::Level::INFO, "config reload applied"),
                ]
                .map(|(level, line)| (level, line.to_owned())),
                "{said:?}",
            );
        }

        /// Once a stop has begun a reload takes nothing, whatever asked for it, and says so: the
        /// file adds a watch, and none is added or counted.
        #[test]
        fn a_reload_once_a_stop_has_begun_is_refused_and_takes_nothing() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let taken = block("w", "/w", &[]);
            let mut rig = rig_over(["/w/"], &taken, config_path);
            let added = taken + &block("v", "/w", &[]);
            std::fs::write(rig.driver.loader.path(), added).expect("write the config");
            rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, Instant::now());

            let log = MockLog::default();
            let refused = tracing::subscriber::with_default(log.clone(), || {
                rig.driver.reload(ReloadTrigger::Sighup, Instant::now())
            });

            assert!(matches!(refused, Err(ReloadRefusal::ShuttingDown)), "got {refused:?}");
            assert_eq!(
                log.take_lines(),
                [(tracing::Level::INFO, "config reload refused; shutting down".to_owned())],
            );
            assert!(rig.driver.engine.watch("v").is_none(), "no watch is added");
            assert_eq!(rig.driver.driver_state.reload_count, 0, "and none is counted");
        }

        /// A reload an operator asks for finds another directory at the path of a watch at rest,
        /// which no event told of, by a SIGHUP and by `specter reload` alike. The config file's own
        /// run leaves the watch as it was: an edit of the file touches none it does not name.
        #[test]
        fn a_reload_an_operator_asks_for_looks_at_each_watched_path_again() {
            for (trigger, label) in [
                (ReloadTrigger::Sighup, StateLabel::Verifying),
                (ReloadTrigger::Ipc, StateLabel::Verifying),
                (ReloadTrigger::Auto, StateLabel::Idle),
            ] {
                let temp_dir = tempfile::TempDir::new().unwrap();
                let config_path = temp_dir.path().join("specter.toml");
                let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
                rig.driver.reactor.watcher_mut().serve("/w", UNSERVED_STAT);

                rig.driver.reload(trigger, Instant::now()).expect("the reload is taken");

                assert_eq!(watch(&rig, "w").label(), label, "{trigger:?}");
            }
        }

        /// The file's watches are taken before the look: the path of one the file no longer names,
        /// which may be on a share that answers nobody, is asked after no more. Here another
        /// directory stands at that path, and no read of it is sent.
        #[test]
        fn a_watch_the_file_no_longer_names_is_let_go_before_the_look() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("w", "/w", &[]), config_path);
            rig.driver.reactor.watcher_mut().serve("/w", UNSERVED_STAT);

            reload_to(&mut rig, "");

            assert!(rig.driver.engine.watch("w").is_none(), "let go");
            assert!(rig.driver.prober.take_submitted().is_empty(), "nothing at its path is read");
        }

        /// A watch renamed at rest is another watch: the old name leaves, its tree with it, and the
        /// new one finds its anchor anew, its Seed reading.
        #[test]
        fn a_watch_renamed_at_rest_starts_from_the_tree_it_finds() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/w/"], &block("a", "/w", &[]), config_path);
            let stood = watch(&rig, "a").id();

            reload_to(&mut rig, &block("b", "/w", &[]));
            assert!(rig.driver.engine.watch("a").is_none(), "the old name leaves");
            let b = watch(&rig, "b");
            assert_eq!(
                (b.id() == stood, b.label()),
                (false, StateLabel::Verifying),
                "the new name reads a tree of its own"
            );
        }

        /// A watch added at the seat a reload moves another watch off takes no tree of it: each finds
        /// the anchor anew, its Seed reading over no view.
        #[test]
        fn a_watch_added_at_the_seat_an_edited_watch_leaves_takes_no_tree_of_it() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over(["/x/f"], &block("z", "/x", &[]), config_path);

            let edited = block("a", "/x", &[]) + &block("z", "/x", &["hidden = true"]);
            reload_to(&mut rig, &edited);
            for name in ["a", "z"] {
                let arrived = watch(&rig, name);
                assert_eq!(arrived.label(), StateLabel::Verifying, "{name}");
                assert!(arrived.view().is_none(), "{name} holds a view it never read");
            }
        }

        /// Two watches a reload trades the paths of at rest both start from the tree they find: each
        /// leaves before either arrives, so neither takes the tree the other stood on, and each finds
        /// its anchor anew, its Seed reading.
        #[test]
        fn two_watches_trading_paths_at_rest_both_start_from_the_tree_they_find() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let traded = block("a", "/x", &[]) + &block("b", "/y", &[]);
            let mut rig = rig_over(["/x/f", "/y/g"], &traded, config_path);
            let stood = watch(&rig, "b").id();

            reload_to(&mut rig, &(block("a", "/y", &[]) + &block("b", "/x", &[])));
            let a = watch(&rig, "a");
            assert_eq!(
                (a.id() == stood, a.label()),
                (false, StateLabel::Verifying),
                "a takes no tree b stood on"
            );
            assert_eq!(watch(&rig, "b").label(), StateLabel::Verifying, "b reads afresh");
        }

        /// A reload of a file whose blocks moved but not changed, and a `disable` then an `enable`
        /// of a watch beside another on its tree, leave every other watch as it was: it keeps its
        /// number, and the stream says nothing of it. A second `disable` bounds the silence: its
        /// line is the next said.
        #[test]
        fn a_reload_that_moves_no_watch_and_a_toggle_of_one_say_nothing_of_the_others() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let kept = block("kept", "/v", &[]);
            let logs = block("logs", "/w/*/log", &[]);
            let toggled = block("toggled", "/v", &[r#"settle = "1s""#]);
            let text = format!("{kept}{logs}{toggled}");
            let mut rig = rig_over(["/v/", "/w/a/log/"], &text, config_path);
            let numbers = |rig: &TestRig| [watch(rig, "kept").id(), watch(rig, "logs").id()];
            let held = numbers(&rig);
            let mut stream = subscribe(&mut rig, None, Vec::new());

            reload_to(&mut rig, &format!("{toggled}{logs}{kept}"));
            let name = CompactString::const_new("toggled");
            for verb in [
                WireRequest::Disable { name: name.clone() },
                WireRequest::Enable { name: name.clone() },
                WireRequest::Disable { name },
            ] {
                let mut client = ipc_connect(&rig);
                let reply = ipc_round_trip(&mut rig, &mut client, &verb);
                assert!(matches!(reply, ResponsePayload::Ok), "{verb:?}: got {reply:?}");
            }

            assert_eq!(
                watch_lines(
                    &mut rig,
                    &mut stream,
                    &["watch_attached", "watch_detached", "watch_rebound"],
                    3
                ),
                ["watch_detached", "watch_attached", "watch_detached"]
                    .map(|kind| (kind.to_owned(), "toggled".to_owned())),
                "the stream says the toggles alone"
            );
            assert_eq!(numbers(&rig), held, "every other watch keeps its number");
        }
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

        let mut rig = rig_started(initial, config_path.clone());

        assert_eq!(rig.driver.driver_state.reload_count, 0);
        assert!(rig.driver.driver_state.last_reload.is_none());

        std::fs::write(&config_path, &text_v2).unwrap();
        let _ = rig.driver.reload(ReloadTrigger::Sighup, Instant::now());

        assert_eq!(rig.driver.driver_state.reload_count, 1);
        let last_reload =
            rig.driver.driver_state.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Sighup);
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
    // forward: the effects channel
    // ============================================================

    /// Every Effect on the wire, taken off it.
    fn take_effects(rig: &TestRig) -> Vec<Effect> {
        rig.actuator_side.effects_rx.try_iter().collect()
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
        let request = request("w", "/w");
        let spawn = SpawnSpec::new(true_program(), EffectScope::PerStableFile);
        // Under a mask that hears listings alone no file holds a watch: the checkout's files ask
        // the watcher nothing.
        let per_file = WatchRequest {
            events: ClassSet::STRUCTURE,
            parameters: WatchParameters { spawn, ..request.parameters },
            ..request
        };
        let mut harness = Harness::new(["/w/"]);
        harness.attach(per_file);
        harness.read("w");
        for file in 0..3000 {
            harness.disk_mut().create(&format!("/w/f{file:04}"));
        }
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        let out = harness.conclude("w");
        let emitted: Vec<u64> =
            out.effects.iter().map(|effect| effect.correlation.as_u64()).collect();
        assert_eq!(emitted.len(), 3000, "the fire runs each file of the checkout");

        rig.driver.forward(out, Instant::now());

        let sent: Vec<u64> =
            take_effects(&rig).iter().map(|effect| effect.correlation.as_u64()).collect();
        assert_eq!(sent, emitted);
    }

    /// A step whose Effects meet the actuator gone says its lines all the same: the fire's line
    /// reaches the stream, though its run reaches no actuator.
    #[test]
    fn a_step_that_meets_the_actuator_gone_says_its_lines() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut stream = subscribe(&mut rig, None, Vec::new());
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        harness.disk_mut().create("/w/a");
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "the watch fires");
        // The actuator's run is over: its side of each channel goes, its sink not yet dropped.
        rig.actuator_side = ActuatorIO::pair().1;

        rig.driver.forward(fired, Instant::now());

        assert_eq!(
            watch_lines(&mut rig, &mut stream, &["watch_fired"], 1),
            [("watch_fired".to_owned(), "w".to_owned())],
        );
    }

    // ============================================================
    // forward: the config file's own watch's run
    // ============================================================

    /// A rig whose loader took the config file at `config_path`, written `text`, and wants the file's
    /// own watch; its engine a harness's over a disk holding the file, where that watch, on the
    /// loader's own request, read the file, heard an edit and concluded over it. Hands back the rig,
    /// the step that concluded, whose Effect is the watch's run, and the instant it was taken at.
    fn rig_at_the_configs_run(config_path: PathBuf, text: &str) -> (TestRig, StepOutput, Instant) {
        std::fs::write(&config_path, text).expect("write the config");
        let config = Loader::read(&config_path).expect("the config is taken");
        let config_watch = ConfigWatch::resolve(&config_path);
        let mut rig = rig_for(config.clone(), config_path.clone());
        rig.driver.loader = Loader::new(config_path, config, config_watch);
        let wanted = rig.driver.loader.wanted();
        let file = wanted.get(CONFIG_WATCH).expect("the file's own watch is wanted");
        let file = file.target.path().as_str().to_owned();
        let mut harness = Harness::new([file.as_str()]);
        harness.step(Input::Watches(wanted));
        harness.read(CONFIG_WATCH);
        harness.disk_mut().write(&file, 1);
        harness.inject(&file, FsEvent::Changed(ClassSet::CONTENT));
        let concluded = harness.conclude(CONFIG_WATCH);
        assert_eq!(concluded.effects.len(), 1, "the watch runs");
        let now = harness.now();
        rig.driver.engine = harness.into_engine();
        (rig, concluded, now)
    }

    /// A run of the config file's own watch is the driver's: the file is reloaded, `via auto`, the
    /// actuator is handed nothing, and the run is completed in the forward that met it. The run's
    /// line is said before what its reload attaches, and the reload sits on the watch it ran for.
    #[test]
    fn a_run_of_the_configs_own_watch_is_the_drivers_reload() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (mut rig, concluded, now) =
            rig_at_the_configs_run(temp_dir.path().join("specter.toml"), "");
        let held = rig.driver.engine.watch(CONFIG_WATCH).expect("the file's own watch").id();
        let mut stream = subscribe(&mut rig, None, Vec::new());
        let added = "[[watch]]\nname = \"w\"\npath = \"/w\"\nactions = [{ exec = [\"true\"] }]\n";
        std::fs::write(rig.driver.loader.path(), added).expect("edit the config");

        rig.driver.forward(concluded, now);

        let last_reload = rig.driver.driver_state.last_reload.expect("the run reloads");
        assert_eq!(
            (rig.driver.driver_state.reload_count, last_reload.via),
            (1, ReloadTrigger::Auto)
        );
        assert!(take_effects(&rig).is_empty(), "the actuator is handed nothing");
        let config_watch = rig.driver.engine.watch(CONFIG_WATCH).expect("the file's own watch");
        assert_eq!(
            (config_watch.id(), config_watch.label()),
            (held, StateLabel::Rebasing),
            "the run is completed, on the watch the reload sat on"
        );
        assert_eq!(
            watch_lines(&mut rig, &mut stream, &["watch_fired", "watch_attached"], 2),
            [("watch_fired", CONFIG_WATCH), ("watch_attached", "w")]
                .map(|(kind, name)| (kind.to_owned(), name.to_owned())),
        );
    }

    /// A subscription that names a tag is sent the lines under it alone: of a run of the config
    /// file's own watch, the attach its reload makes, and not the fire said before it.
    #[test]
    fn a_subscription_that_names_a_tag_is_sent_its_lines_alone() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (mut rig, concluded, now) =
            rig_at_the_configs_run(temp_dir.path().join("specter.toml"), "");
        let mut stream = subscribe(&mut rig, None, vec![DiagnosticTag::WatchAttached]);
        let added = "[[watch]]\nname = \"w\"\npath = \"/w\"\nactions = [{ exec = [\"true\"] }]\n";
        std::fs::write(rig.driver.loader.path(), added).expect("edit the config");

        rig.driver.forward(concluded, now);

        assert_eq!(
            watch_lines(&mut rig, &mut stream, &["watch_fired", "watch_attached"], 1),
            [("watch_attached".to_owned(), "w".to_owned())],
        );
    }

    /// A refused run of the config file's own watch is completed failed: the stream says the run
    /// failed after it fired, nothing is taken, and the watch is not left awaiting its run.
    #[test]
    fn a_refused_run_of_the_configs_own_watch_is_completed_failed() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (mut rig, concluded, now) =
            rig_at_the_configs_run(temp_dir.path().join("specter.toml"), "");
        let mut stream = subscribe(&mut rig, None, Vec::new());
        std::fs::write(rig.driver.loader.path(), "not valid toml [[[").expect("edit the config");

        rig.driver.forward(concluded, now);

        assert_eq!(rig.driver.driver_state.reload_count, 0, "nothing is taken");
        assert_eq!(
            rig.driver.engine.watch(CONFIG_WATCH).map(WatchAccount::label),
            Some(StateLabel::Rebasing),
            "the run is completed"
        );
        assert_eq!(
            watch_lines(&mut rig, &mut stream, &["watch_fired", "run_failed"], 2),
            [("watch_fired", CONFIG_WATCH), ("run_failed", CONFIG_WATCH)]
                .map(|(kind, name)| (kind.to_owned(), name.to_owned())),
        );
    }

    // ============================================================
    // step: an ask's answer is handled before anything leaves
    // ============================================================

    /// A step that sends a held anchor's walk and asks for its watch, which the sensor refuses, sends
    /// no walk: the engine's step answers the refusal before anything leaves, which parks the watch
    /// and cancels the walk in its place. Here an overflow reseeds a watch at rest and asks again
    /// for the directory it stands on, then for its anchor.
    #[test]
    fn a_refused_anchors_walk_is_never_submitted() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/a/"]);
        harness.attach(request("a", "/a"));
        harness.read("a");
        let watch = harness.watch("a").id();
        rig.driver.engine = harness.into_engine();
        let watcher = rig.driver.reactor.watcher_mut();
        watcher.answer_next_watch(WatchOutcome::Placed(UNSERVED_STAT));
        watcher.fail_next_watch(WatchFailure::Pressure { errno: 24 });
        watcher.inject_overflow();

        wake_reactor(&rig);
        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

        assert!(
            rig.driver.prober.take_submitted().is_empty(),
            "the reseed's walk is never submitted"
        );
        assert_eq!(
            rig.driver.prober.take_cancelled(),
            [watch],
            "its cancel reaches the prober in its place"
        );
        assert_eq!(rig.driver.engine.watch("a").map(WatchAccount::label), Some(StateLabel::Parked));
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
                assert_eq!(status.socket_path, LossyPath::from(expected_socket));
                assert_eq!(status.attached_count, 0);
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

        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
        match reply {
            ResponsePayload::SubscribeAck { id: None } => {}
            other => panic!("expected SubscribeAck(None), got {other:?}"),
        }
        // One ConnRole::Sub conn is one subscriber.
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(matches!(
            conn.role,
            ConnRole::Sub {
                filter: StreamFilter { watch: None, .. },
                missed: MissedWindow::Closed
            }
        ));
    }

    /// Subscribe { name: Some("nope") } against an empty engine returns `Err { code:
    /// WireErrorCode::UnknownWatch }` and DOES NOT flip the conn role.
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
            &WireRequest::Subscribe {
                name: Some(CompactString::const_new("nope")),
                tags: Vec::new(),
            },
        );
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownWatch);
                assert!(
                    error.contains("no watch named nope"),
                    "error carries the resolution detail; got {error:?}",
                );
            }
            other => panic!("expected Err(WireErrorCode::UnknownWatch), got {other:?}"),
        }
        // The conn stays alive as a Requests conn: no role flip happened.
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(matches!(conn.role, ConnRole::Requests));
    }

    /// Subscribe { name: Some("build") } against a config with a `build` watch attached resolves
    /// the name to its number and acks carrying it.
    #[test]
    fn ipc_subscribe_known_name_resolves_and_acks() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);

        let build = rig.driver.engine.watch("build").expect("build attached").id();

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe {
                name: Some(CompactString::const_new("build")),
                tags: Vec::new(),
            },
        );
        match reply {
            ResponsePayload::SubscribeAck { id: Some(id) } => assert_eq!(id, build),
            other => panic!("expected SubscribeAck(Some), got {other:?}"),
        }
        let conn = rig.driver.ipc.conn_ref(mio::Token(TOKEN_CONN_BASE)).expect("conn lives");
        assert!(matches!(
            conn.role,
            ConnRole::Sub { filter: StreamFilter { watch: Some(watch), .. }, .. }
                if watch == build
        ));
    }

    /// A subscription that names a watch is sent every line about it: the arm of an `absorb`, which
    /// runs nothing, among them.
    #[test]
    fn a_subscription_that_names_a_watch_is_sent_every_line_about_it() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let mut rig = rig_started(config_with_one_watch(temp_dir.path()), config_path);
        let mut stream = subscribe(&mut rig, Some("build"), Vec::new());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Absorb { name: CompactString::const_new("build"), duration_ms: None },
        );

        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert_eq!(
            watch_lines(&mut rig, &mut stream, &["absorb_armed"], 1),
            [("absorb_armed".to_owned(), "build".to_owned())],
        );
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
        let mut rig = rig_started(config, config_path);

        let mut client = ipc_connect(&rig);

        // First Subscribe: `name = None` → unfiltered tail. The handler acks with `id = None` and
        // flips the conn role to a `Sub` whose filter names no watch, its missed window closed.
        let reply1 = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
        assert!(
            matches!(reply1, ResponsePayload::SubscribeAck { id: None }),
            "first Subscribe acks with id=None; got {reply1:?}",
        );

        // First accepted conn lands on `TOKEN_CONN_BASE`.
        let token = mio::Token(TOKEN_CONN_BASE);
        {
            let conn =
                rig.driver.ipc.conn_ref(token).expect("conn lives across the first round-trip");
            assert!(
                matches!(
                    conn.role,
                    ConnRole::Sub {
                        filter: StreamFilter { watch: None, .. },
                        missed: MissedWindow::Closed
                    }
                ),
                "post-first-Subscribe role is fresh Sub state",
            );
        }

        // Second Subscribe on the SAME conn: `name = Some("build")`. The gate refuses with
        // WireErrorCode::AlreadySubscribed before reaching `transition_to_sub`.
        let reply2 = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe {
                name: Some(CompactString::const_new("build")),
                tags: Vec::new(),
            },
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

        // The first subscription's role is untouched — its filter names no watch (not `build`),
        // missed window still `Closed` (none opened).
        let conn = rig.driver.ipc.conn_ref(token).expect("conn still in map after refusal");
        assert!(
            matches!(
                conn.role,
                ConnRole::Sub {
                    filter: StreamFilter { watch: None, .. },
                    missed: MissedWindow::Closed
                }
            ),
            "the first subscription's state survives; got {:?}",
            conn.role,
        );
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
        let mut rig = rig_started(config, config_path);

        let mut client = ipc_connect(&rig);
        let _ = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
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
            &WireRequest::Subscribe {
                name: Some(CompactString::const_new("build")),
                tags: Vec::new(),
            },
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
        wake_reactor(&rig);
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
            wake_reactor(&rig);
            let _ = rig.driver.tick();
            if rig.driver.ipc.conn_ref(token).is_none() {
                break;
            }
        }
        assert!(
            rig.driver.ipc.conn_ref(token).is_none(),
            "flushed-then-terminated within a handful of ticks",
        );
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
        wake_reactor(&rig);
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
            wake_reactor(&rig);
            let _ = rig.driver.tick();
            if rig.driver.ipc.conn_ref(token).is_none() {
                break;
            }
        }
        assert!(
            rig.driver.ipc.conn_ref(token).is_none(),
            "flushed-then-terminated within a handful of ticks",
        );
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
        let mut rig = rig_started(config, config_path);
        let build = rig.driver.engine.watch("build").expect("build attached").reference();

        let mut client = ipc_connect(&rig);
        let _ = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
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
        let diagnostic = Diagnostic::WatchAttached { watch: build };
        let line = |at: &WireTime| WireLine::new(at.clone(), &diagnostic);
        rig.driver.ipc.dispatch_to_subscribers(&line(&at_drop));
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
        rig.driver.ipc.dispatch_to_subscribers(&line(&at_flush));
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
    }

    /// IPC `Reload` routes through the driver-side reload pipeline and records `last_reload_via =
    /// Ipc`.
    #[test]
    fn ipc_reload_via_pipeline_records_ipc_trigger() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, "").expect("write empty config");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Reload);
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        assert_eq!(rig.driver.driver_state.reload_count, 1);
        let last_reload =
            rig.driver.driver_state.last_reload.expect("IPC reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Ipc);
    }

    /// IPC `Reload` of a config the loader refuses answers why, as the loader says it, and leaves
    /// the running config and its watch in place, the reload uncounted.
    #[test]
    fn ipc_reload_of_a_refused_config_answers_why_and_keeps_the_running_one() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let w = r#"
[[watch]]
name    = "w"
path    = "/w"
actions = [{ exec = ["true"] }]
"#;
        let mut rig = rig_over(["/w/"], w, config_path.clone());
        let config = rig.driver.loader.current_config().clone();
        let held = rig.driver.engine.watch("w").expect("the start holds the watch").id();
        std::fs::write(&config_path, format!("{w}settle = \"500ms\"\nmax_settle = \"1s\"\n"))
            .expect("write a config under the max_settle floor");
        let refusal = Loader::read(&config_path).expect_err("the floor refuses it");
        let mut client = ipc_connect(&rig);

        let reply = ipc_round_trip(&mut rig, &mut client, &WireRequest::Reload);
        match reply {
            ResponsePayload::Err { code: WireErrorCode::ReloadRefused, error } => {
                assert_eq!(error, refusal.to_string());
            }
            other => panic!("expected Err(ReloadRefused), got {other:?}"),
        }

        assert_eq!(rig.driver.loader.current_config(), &config);
        assert_eq!(rig.driver.engine.watch("w").map(WatchAccount::id), Some(held));
        assert_eq!(rig.driver.driver_state.reload_count, 0);
    }

    /// Disable happy path over IPC: removes the watch from the engine and records the runtime
    /// override.
    #[test]
    fn ipc_disable_static_watch_detaches_and_records_override() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        assert!(rig.driver.engine.watch("build").is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Disable { name: CompactString::const_new("build") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        assert!(rig.driver.engine.watch("build").is_none());
        assert!(rig.driver.loader.disabled_runtime().contains("build"));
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
                assert_eq!(code, WireErrorCode::UnknownWatch);
                assert!(error.contains("no watch named ghost"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.loader.disabled_runtime().is_empty());
    }

    #[test]
    fn ipc_disable_unknown_dynamic_shape_name_returns_unknown_watch() {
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
                assert_eq!(code, WireErrorCode::UnknownWatch);
                assert!(error.contains("no watch named template@/tmp/x"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.loader.disabled_runtime().is_empty());
    }

    /// Disable against a match refuses with [`WireErrorCode::MintedWatchNoOp`], naming the dynamic
    /// watch it is a match of.
    #[test]
    fn ipc_disable_minted_watch_returns_minted_watch_no_op() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        rig.driver.engine = minted(["a"]).into_engine();
        let name = CompactString::const_new("disc@/srv/a");
        let a = rig.driver.engine.watch(&name).expect("the dynamic watch minted it").id();

        let mut client = ipc_connect(&rig);
        let reply =
            ipc_round_trip(&mut rig, &mut client, &WireRequest::Disable { name: name.clone() });
        match reply {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::MintedWatchNoOp);
                assert!(
                    error.contains("a match of the dynamic watch disc"),
                    "the refusal names the watch: {error:?}",
                );
            }
            other => panic!("expected Err, got {other:?}"),
        }
        assert!(rig.driver.loader.disabled_runtime().is_empty());
        assert_eq!(rig.driver.engine.watch(&name).map(WatchAccount::id), Some(a));
    }

    /// A **dynamic watch** is an operator-declared watch and carries the full disable/enable surface
    /// — only its matches are the refusal class. Disable detaches it (cascading its matches
    /// engine-side) and records the override; enable clears the override and attaches it again as a
    /// template, as the start's step did.
    #[test]
    fn ipc_disable_and_enable_discovery_template_round_trip() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_discovery(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        let logs = rig.driver.engine.watch("logs").expect("template attached");
        assert!(
            matches!(logs.reaction(), ReactionAccount::Mint { .. }),
            "fixture lowered to a template",
        );
        assert!(logs.minted_by().is_none(), "a template is operator-declared");

        let mut client_a = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_a,
            &WireRequest::Disable { name: CompactString::const_new("logs") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.engine.watch("logs").is_none());
        assert!(rig.driver.loader.disabled_runtime().contains("logs"));

        let mut client_b = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_b,
            &WireRequest::Enable { name: CompactString::const_new("logs") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.loader.disabled_runtime().is_empty());
        let logs = rig.driver.engine.watch("logs").expect("template re-attached");
        assert!(
            matches!(logs.reaction(), ReactionAccount::Mint { .. }),
            "re-attach went through the discovery lowering",
        );
    }

    /// A second `disable` of a watch is refused as already disabled, though the first detached it
    /// and the engine no longer holds its name.
    #[test]
    fn ipc_disable_already_disabled_returns_err() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        let disable = WireRequest::Disable { name: CompactString::const_new("build") };

        let mut first = ipc_connect(&rig);
        let reply = ipc_round_trip(&mut rig, &mut first, &disable);
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");

        let mut second = ipc_connect(&rig);
        match ipc_round_trip(&mut rig, &mut second, &disable) {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::NotDisabled),
            other => panic!("expected Err(NotDisabled), got {other:?}"),
        }
    }

    /// Enable happy path: clears the override AND re-attaches.
    #[test]
    fn ipc_enable_clears_override_and_reattaches() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);

        // Drive a real disable round-trip first so the override is recorded by the production path,
        // mirroring the lifecycle a disable→enable client sees.
        let mut client_a = ipc_connect(&rig);
        let _ = ipc_round_trip(
            &mut rig,
            &mut client_a,
            &WireRequest::Disable { name: CompactString::const_new("build") },
        );
        assert!(rig.driver.engine.watch("build").is_none());
        assert_eq!(rig.driver.loader.disabled_runtime().len(), 1);

        let mut client_b = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client_b,
            &WireRequest::Enable { name: CompactString::const_new("build") },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
        assert!(rig.driver.engine.watch("build").is_some());
        assert!(rig.driver.loader.disabled_runtime().is_empty());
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

    /// `absorb` against a name absent from the engine registry refuses with
    /// [`WireErrorCode::UnknownWatch`] — the same name-resolution gate `disable` carries, minus the
    /// `disabled_runtime` interaction.
    #[test]
    fn ipc_absorb_unknown_name_returns_unknown_watch() {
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
                assert_eq!(code, WireErrorCode::UnknownWatch);
                assert!(error.contains("no watch named ghost"), "got {error:?}");
            }
            other => panic!("expected Err(UnknownWatch), got {other:?}"),
        }
    }

    /// `absorb` against a match refuses with [`WireErrorCode::MintedWatchNoOp`] — matches vanish
    /// and re-mint with the match set, the same reason `disable` refuses them.
    #[test]
    fn ipc_absorb_minted_watch_returns_minted_watch_no_op() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        rig.driver.engine = minted(["a"]).into_engine();
        let name = CompactString::const_new("disc@/srv/a");

        let mut client = ipc_connect(&rig);
        let reply =
            ipc_round_trip(&mut rig, &mut client, &WireRequest::Absorb { name, duration_ms: None });
        match reply {
            ResponsePayload::Err { code, .. } => assert_eq!(code, WireErrorCode::MintedWatchNoOp),
            other => panic!("expected Err(MintedWatchNoOp), got {other:?}"),
        }
    }

    /// `absorb` against a live static watch acks `Ok` and arms a window on it of the length asked
    /// for, the longest the wire says uncut — the engine step lands an `AbsorbWindow` the `show`
    /// projection can later surface.
    #[test]
    fn ipc_absorb_static_watch_acks_ok_and_arms_window() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        let expiry = |rig: &TestRig| {
            let build = rig.driver.engine.watch("build").expect("build attached");
            build.absorb_windows(Instant::now()).next().map(|window| window.expiry)
        };
        assert_eq!(expiry(&rig), None, "no window armed before the absorb verb");

        let mut client = ipc_connect(&rig);
        for millis in [30_000, u64::MAX] {
            let asked = Instant::now();
            let name = CompactString::const_new("build");
            let request = WireRequest::Absorb { name, duration_ms: Some(millis) };
            let reply = ipc_round_trip(&mut rig, &mut client, &request);
            assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
            let expiry = expiry(&rig).expect("absorb verb armed a window on the watch");
            assert!(expiry >= asked + Duration::from_millis(millis), "{millis} ms, cut");
        }
    }

    /// `absorb` is shutdown-gated: after a SIGINT arms `first_termination`, the verb refuses with
    /// [`WireErrorCode::ShuttingDown`] and leaves engine state untouched — the gate `Disable` and
    /// `Enable` sit behind.
    #[test]
    fn ipc_absorb_refused_mid_shutdown_with_shutting_down_code() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, Instant::now());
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
        let build = rig.driver.engine.watch("build").expect("build attached");
        assert!(
            build.absorb_windows(Instant::now()).next().is_none(),
            "absorb refused without arming a window",
        );
    }

    /// The verbs read the operator's watches, and the daemon's own is none of them: `list` holds no
    /// row of it and `status` counts it in no `watches`, and `show`, `disable`, `absorb` and `wait`
    /// answer its name as one no `[[watch]]` declares, though the engine holds it.
    #[test]
    fn ipc_verbs_answer_the_daemons_own_watch_as_unknown() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config = config_from_watches(&[("w", "/w", true)]);
        let mut harness = attached(&config);
        harness.attach(anchor_request(CONFIG_WATCH, "/etc/specter.toml"));
        let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
        rig.driver.engine = harness.into_engine();
        assert!(rig.driver.engine.watch(CONFIG_WATCH).is_some(), "the engine holds it");
        let mut client = ipc_connect(&rig);

        match ipc_round_trip(&mut rig, &mut client, &WireRequest::List) {
            ResponsePayload::List(list) => {
                let names: Vec<&str> = list.rows.iter().map(|row| row.name.as_str()).collect();
                assert_eq!(names, ["w"]);
            }
            other => panic!("expected List, got {other:?}"),
        }
        match ipc_round_trip(&mut rig, &mut client, &WireRequest::Status) {
            ResponsePayload::Status(status) => assert_eq!(status.attached_count, 1),
            other => panic!("expected Status, got {other:?}"),
        }
        let name = CompactString::const_new(CONFIG_WATCH);
        match ipc_round_trip(&mut rig, &mut client, &WireRequest::Show { name: name.clone() }) {
            ResponsePayload::Show(ShowResponse::Unknown { name }) => assert_eq!(name, CONFIG_WATCH),
            other => panic!("expected Show(Unknown), got {other:?}"),
        }
        // A subscribe acked would turn the connection to a stream: it is asked last.
        for request in [
            WireRequest::Disable { name: name.clone() },
            WireRequest::Absorb { name: name.clone(), duration_ms: None },
            WireRequest::Subscribe { name: Some(name), tags: Vec::new() },
        ] {
            match ipc_round_trip(&mut rig, &mut client, &request) {
                ResponsePayload::Err { code, error } => assert_eq!(
                    (code, error.as_str()),
                    (WireErrorCode::UnknownWatch, "no watch named @config")
                ),
                other => panic!("expected Err(UnknownWatch) for {request:?}, got {other:?}"),
            }
        }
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
        let mut rig = rig_started(config, config_path);
        let build = rig.driver.engine.watch("build").expect("attached").reference();

        let mut client = ipc_connect(&rig);
        client.set_read_timeout(Some(Duration::from_millis(50))).expect("set read timeout");
        write_request(&mut client, &WireRequest::Subscribe { name: None, tags: Vec::new() });

        // Drive ticks until the ack lands on the wire. The presence of the ack proves the role
        // flipped to Sub — only then can the diagnostic enqueue against this conn.
        let mut ack_bytes: Vec<u8> = Vec::new();
        let deadline_ack = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline_ack {
            wake_reactor(&rig);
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
        out.diagnostics.push(specter_core::Diagnostic::WatchAttached { watch: build });
        rig.driver.forward(out, Instant::now());

        // Drive ticks to flush the diagnostic.
        let deadline_diagnostic = Instant::now() + Duration::from_secs(2);
        let mut diagnostic_bytes: Vec<u8> = Vec::new();
        while Instant::now() < deadline_diagnostic {
            wake_reactor(&rig);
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
            Some("watch_attached"),
            "second wire line is the diagnostic; got {diagnostic:?}",
        );
    }

    // ============================================================
    // Drain order: the watcher's drain, the walks' answers, what is due, the completions
    // ============================================================

    /// `w` on `/w`, timed by `settle`, the closing read of a write to its one file in flight.
    fn closing(settle: SettleSpec) -> Harness {
        let request = request("w", "/w");
        let mut harness = Harness::new(["/w/a"]);
        harness.attach(WatchRequest {
            parameters: WatchParameters { settle, ..request.parameters },
            ..request
        });
        harness.read("w");
        harness.disk_mut().write("/w/a", 1);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance_to_read("w");
        harness
    }

    /// The watcher's drain is stepped before the answers its poll took: a write heard in the tick
    /// that takes a closing read's answer opens the window that answer finds, and nothing runs. Taken
    /// first, the answer runs a command on the tree as it was before the write, as it does where
    /// none is heard.
    #[test]
    fn the_tick_steps_a_drain_before_a_walks_answer() {
        let ms = Duration::from_millis;
        for (heard, runs) in [(false, 1), (true, 0)] {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let mut rig = rig_for(
                Config::from_str("").expect("empty config"),
                temp_dir.path().join("c.toml"),
            );
            let mut harness = closing(SettleSpec { settle: ms(1), max_settle: ms(60_000) });
            let read = harness.request("w").clone();
            let outcome = harness.disk().probe(&read);
            let written = harness.raise("/w/a", FsEvent::Changed(ClassSet::CONTENT));
            // The harness's clock starts at the wall's, and is a millisecond on: the window closes
            // inside the sleep.
            std::thread::sleep(ms(10));
            rig.driver.engine = harness.into_engine();
            if heard {
                queue(&mut rig, written);
            }
            let ProbeRequest { owner, correlation, .. } = read;
            rig.prober_sink
                .send(ProbeResponse { owner, correlation, outcome })
                .expect("send into wake'd channel");

            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

            assert_eq!(take_effects(&rig).len(), runs, "a write heard: {heard}");
        }
    }

    /// The watcher's drain is stepped before the completions its poll took: what a command wrote,
    /// heard in the tick that takes its end, is the run's, and the read after the run takes it in.
    /// Taken first, the end leaves nothing to read, and the write opens a burst that runs again.
    #[test]
    fn the_tick_steps_a_drain_before_a_completion() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        harness.disk_mut().create("/w/a");
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        let fired = harness.conclude("w");
        let [effect] = &fired.effects[..] else { panic!("w runs once: {:?}", fired.effects) };
        let made = harness.raise("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        rig.driver.engine = harness.into_engine();
        queue(&mut rig, made);
        rig.effect_sink()
            .send(EffectCompletion::new(effect, EffectOutcome::Ok))
            .expect("send into wake'd channel");

        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

        assert_eq!(
            rig.driver.engine.watch("w").map(WatchAccount::label),
            Some(StateLabel::Rebasing),
            "what the command made is read after its run"
        );
    }

    /// A walk's answer is stepped before what is due in its tick, so it meets its burst's deadline
    /// armed though the deadline fell before the tick: a write heard under the walk keeps the answer
    /// from being the burst's last, the burst rests, and the deadline sends its closing read. Taken
    /// after what is due, the answer would be the burst's last, and would run.
    #[test]
    fn the_tick_steps_a_walks_answer_before_what_is_due() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let ms = Duration::from_millis;
        let mut harness = closing(SettleSpec { settle: ms(1), max_settle: ms(5) });
        harness.disk_mut().write("/w/a", 2);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        let read = harness.request("w");
        let (watch, correlation) = (read.owner, read.correlation);
        let outcome = harness.disk().probe(read);
        // The harness's clock starts at the wall's, and is a millisecond on: the deadline falls
        // inside the sleep.
        std::thread::sleep(ms(10));
        rig.driver.engine = harness.into_engine();
        rig.prober_sink
            .send(ProbeResponse { owner: watch, correlation, outcome })
            .expect("send into wake'd channel");

        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

        assert!(take_effects(&rig).is_empty(), "nothing runs");
        let reads = rig.driver.prober.take_submitted();
        assert!(
            matches!(reads.as_slice(), [ProbeRequest { owner, .. }] if *owner == watch),
            "w reads again: {reads:?}",
        );
    }

    /// An overflow the watcher reads reaches the engine in the tick that drains it: the watch it
    /// puts in doubt reads its tree again.
    #[test]
    fn an_overflow_the_watcher_reads_reseeds_the_watch_it_puts_in_doubt() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        let w = harness.watch("w");
        let watch = w.id();
        let Some(TreeSnapshot::Dir(listing)) = w.view() else { panic!("w read its listing") };
        // The overflow asks again for the watch the harness's watcher placed on `/w`, which the rig's
        // never did: it finds there the object `w` read.
        rig.driver.reactor.watcher_mut().serve("/w", EntryStat::Dir(listing.root_metadata()));
        rig.driver.engine = harness.into_engine();
        rig.driver.reactor.watcher_mut().inject_overflow();

        wake_reactor(&rig);
        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

        let walks = rig.driver.prober.take_submitted();
        assert!(
            matches!(
                walks.as_slice(),
                [ProbeRequest { owner, read: ProbeRead::Subtree(_), .. }] if *owner == watch
            ),
            "w reads its tree again: {walks:?}",
        );
    }

    /// `event`, of the engine a harness built and the rig was given, queued on the rig's watcher.
    fn queue(rig: &mut TestRig, event: WatcherEvent) {
        let watcher = rig.driver.reactor.watcher_mut();
        match event {
            WatcherEvent::Fs { resource, event } => watcher.inject(resource, event),
            WatcherEvent::Overflow => watcher.inject_overflow(),
        }
    }

    /// What one drain hands over is stepped as one input: a watch whose anchor departs in the drain
    /// of an overflow is sent to read once, by the last word of the step, where each stepped alone
    /// sends a read of its own.
    #[test]
    fn the_tick_steps_a_drain_whole() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        let departed = harness.raise("/w", FsEvent::Gone(Departure::Removed));
        rig.driver.engine = harness.into_engine();
        queue(&mut rig, departed);
        queue(&mut rig, WatcherEvent::Overflow);

        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

        let reads = rig.driver.prober.take_submitted();
        assert_eq!(reads.len(), 1, "one read: {reads:?}");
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
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
        }
        let timeout = rig.driver.block_timeout(Instant::now());
        assert!(timeout.is_some_and(|t| t <= PacedMockFsWatcher::PACE), "{timeout:?}");
    }

    /// A watch past its fire waits on its run alone, which bounds no poll: the deadline its burst
    /// held up to the fire is due at nothing past it.
    #[test]
    fn a_watch_past_its_fire_bounds_no_poll() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        harness.disk_mut().create("/w/a");
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "the watch fires");
        let fired_at = harness.now();
        rig.driver.engine = harness.into_engine();
        rig.driver.forward(fired, Instant::now());
        assert_eq!(rig.driver.block_timeout(fired_at), None, "nothing is due");
    }

    /// A watcher that owes an event no queued record announces is due at once: the driver's poll
    /// does not wait, and the tick's drain hands the event over.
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
        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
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

        /// SIGHUP returns `Reload` without touching the actuator-coord channels — the inner function
        /// defers the apply effect to the caller; the only side effect inside the inner function is
        /// the `tracing::info!` log.
        #[test]
        fn sighup_returns_reload_without_pulsing_actuator() {
            let fixture = fixture();
            let mut first_termination: Option<Instant> = None;
            let action =
                resolve_signal(SIGHUP, Instant::now(), &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::Reload);
            assert!(first_termination.is_none(), "SIGHUP must not arm first_termination");
            assert!(fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
        }

        /// First SIGTERM: arms `first_termination`, pulses `shutdown_actuator_tx`, returns
        /// `Shutdown`. Does NOT pulse `hard_shutdown_actuator_tx`.
        #[test]
        fn first_sigterm_arms_first_termination_and_pulses_shutdown() {
            let fixture = fixture();
            let mut first_termination: Option<Instant> = None;
            let now = Instant::now();
            let action = resolve_signal(SIGTERM, now, &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::Shutdown);
            assert_eq!(first_termination, Some(now));
            assert!(!fixture.shutdown_actuator_rx.is_empty(), "shutdown pulse queued");
            assert!(
                fixture.hard_shutdown_actuator_rx.is_empty(),
                "hard-shutdown must NOT fire on first observation",
            );
        }

        /// First SIGINT mirrors first SIGTERM — pinned separately because the dispatch branches on
        /// both signums identically; a future refactor that accidentally limited the arm to SIGTERM
        /// would fail this test.
        #[test]
        fn first_sigint_arms_first_termination_and_pulses_shutdown() {
            let fixture = fixture();
            let mut first_termination: Option<Instant> = None;
            let action =
                resolve_signal(SIGINT, Instant::now(), &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::Shutdown);
            assert!(first_termination.is_some());
            assert!(!fixture.shutdown_actuator_rx.is_empty());
        }

        /// Second SIGINT within the hard-exit window: pulses `hard_shutdown_actuator_tx`, waits for
        /// the planted confirm pulse, and returns `HardExit`.
        #[test]
        fn second_sigint_within_window_triggers_hard_exit() {
            let fixture = fixture();
            // Plant the actuator's "phase 3 done" pulse so the inner function's `recv_timeout`
            // returns `Ok(())` immediately rather than waiting the full
            // HARD_SHUTDOWN_CONFIRM_TIMEOUT.
            fixture.hard_shutdown_done_tx.try_send(()).expect("plant confirm pulse");
            let mut first_termination: Option<Instant> = None;

            let t0 = Instant::now();
            assert_eq!(
                resolve_signal(SIGINT, t0, &mut first_termination, &fixture.io),
                SignalAction::Shutdown,
                "first SIGINT does not escalate"
            );

            let t1 = t0 + Duration::from_millis(100);
            let action = resolve_signal(SIGINT, t1, &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::HardExit);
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
            let mut first_termination: Option<Instant> = None;

            let t0 = Instant::now();
            let _ = resolve_signal(SIGTERM, t0, &mut first_termination, &fixture.io);
            // Drain the first shutdown pulse so the channel has room for the second (bounded(1)).
            let _ = fixture.shutdown_actuator_rx.try_recv();

            // 3s later — outside the 2s HARD_EXIT_WINDOW.
            let t1 = t0 + Duration::from_secs(3);
            let action = resolve_signal(SIGTERM, t1, &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::Shutdown);
            assert_eq!(first_termination, Some(t1), "first_termination re-armed to t1");
            assert!(!fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
        }

        /// An unknown signal value returns `None` without side effects — the production signal-hook
        /// handler only registers `HANDLED_SIGNALS`, but the inner function defends against a future
        /// addition that wires through an unexpected signum.
        #[test]
        fn unknown_signum_returns_none() {
            let fixture = fixture();
            let mut first_termination: Option<Instant> = None;
            let action =
                resolve_signal(SIGUSR1, Instant::now(), &mut first_termination, &fixture.io);
            assert_eq!(action, SignalAction::None);
            assert!(first_termination.is_none());
            assert!(fixture.shutdown_actuator_rx.is_empty());
            assert!(fixture.hard_shutdown_actuator_rx.is_empty());
        }
    }
}
