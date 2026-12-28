//! Engine driver — the bin's main-thread loop, split across focused submodules with the spine here.
//!
//! [`EngineDriver`] owns the [`Engine`], the [`Loader`], the actuator-coordination channels, the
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
//! - [`reactor`] — owner of the mio reactor surface for kernel-driven non-IPC sources (watcher,
//!   signal pipe, waker, channel receivers).
//! - [`ipc`] — the daemon-side IPC concern: kernel-fd owner ([`ipc::Hub`]), each client's connection
//!   ([`ipc::conns`]), verb dispatch ([`ipc::dispatch`]), and engine-state projection
//!   ([`ipc::project`]) — all registered against the same Poll selector as the Reactor via a
//!   [`mio::Registry::try_clone()`] handle.
//!
//! All file I/O is on this thread — no Mutex.

mod forward;
mod ipc;
mod reactor;
mod reload;
mod tick;
mod wake;

use crate::actuator::ActuatorIO;
use crate::loader::Loader;
use crate::log::LogHandle;
use specter_core::ReloadTrigger;
use specter_engine::{Engine, Input, Moment};
use specter_sensor::{DefaultWatcher, FsWatcher, Prober, WorkerProber};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

pub(crate) use ipc::Hub;
pub(crate) use reactor::Reactor;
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
    /// When the daemon started, by the wall clock: what `status` counts the uptime from.
    start_wall: SystemTime,
    /// The path the IPC socket is bound at, as `status` says it.
    socket_path: PathBuf,
    prober: P,
    actuator_io: ActuatorIO,
    /// Timestamp of the first SIGINT / SIGTERM the driver observed. `None` until the first signal
    /// lands; the next SIGINT / SIGTERM within [`crate::signals::HARD_EXIT_WINDOW`] escalates to
    /// the hard-exit path. Outside the window, the field re-arms with the new timestamp.
    ///
    /// **Dual role.** `Some` from the first termination on, never `None` again: it is the one record
    /// that a stop has begun ([`Self::is_stopping`]), and no flag beside it repeats it.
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
            .field("start_wall", &self.start_wall)
            .field("socket_path", &self.socket_path)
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
            start_wall: now().wall,
            socket_path,
            prober,
            actuator_io,
            first_termination: None,
            ipc,
            reactor,
        }
    }

    /// Whether a stop has begun: from the first SIGINT or SIGTERM on.
    const fn is_stopping(&self) -> bool {
        self.first_termination.is_some()
    }

    /// Step the engine to the watches the loader wants.
    fn step_watches(&mut self, now: Moment) {
        self.step(Input::Watches(self.loader.wanted()), now);
    }

    /// The driver's life: the engine stepped to the watches the loader wants, then a tick at a time
    /// until one stops, and how.
    pub(crate) fn run(&mut self) -> Stop {
        self.step_watches(now());
        loop {
            if let ControlFlow::Break(stop) = self.tick() {
                break stop;
            }
        }
    }

    /// One signal the reactor read off its pipe: a SIGHUP reloads the config, a first SIGINT or
    /// SIGTERM starts the actuator's stop, and a second within [`crate::signals::HARD_EXIT_WINDOW`]
    /// exits the process ([`resolve_signal`]).
    fn dispatch_signal(&mut self, signal: i32, now: Moment) {
        match resolve_signal(signal, now.instant, &mut self.first_termination, &self.actuator_io) {
            SignalAction::None | SignalAction::Shutdown => {}
            // What comes of it is said by the reload's own lines: a signal has no one to answer.
            SignalAction::Reload => {
                let _ = self.reload(ReloadTrigger::Sighup, now);
            }
            SignalAction::HardExit => std::process::exit(crate::signals::HARD_EXIT_CODE),
        }
    }
}

/// Both clocks, read together.
fn now() -> Moment {
    Moment { instant: Instant::now(), wall: SystemTime::now() }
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
    use super::ipc::hub::MAX_IPC_CONNS;
    use super::{EngineDriver, Hub, Reactor, Stop, now};
    use crate::actuator::ActuatorIO;
    use crate::ipc::protocol::{ResponsePayload, ShowResponse, WireErrorCode, WireRequest};
    use crate::loader::{CONFIG_WATCH, ConfigWatch, LastReload, Loader, Reloads};
    use crate::testkit::{MockLog, attached, config_from_watches, idle, minted};
    use compact_str::CompactString;
    use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
    use serde_json::{Value, json};
    use specter_actuator::RunWiring;
    use specter_config::{Config, LogArgs, LogConfig};
    use specter_core::testkit::{key, watch_name};
    use specter_core::{
        ClassSet, Departure, Diagnostic, DiagnosticTag, Effect, EffectCompletion, EffectOutcome,
        EffectScope, EntryStat, FsEvent, LossyPath, ProbeRead, ProbeRequest, ProbeResponse,
        ReloadTrigger, ResourceId, SettleSpec, StateLabel, Termination, WatchFailure, WatchId,
        WatchOutcome, WatchParameters, WatchRef, WatchRequest, WatcherEvent,
    };
    use specter_engine::testkit::{
        DEFAULT_EVENTS, Harness, SETTLE_SPEC, anchor_request, probe_response,
    };
    use specter_engine::{
        Engine, Input, Moment, ReactionAccount, StepOutput, TreeSnapshot, WatchAccount,
    };
    use specter_sensor::testkit::{MockFsWatcher, MockProber, PacedMockFsWatcher, UNSERVED_STAT};
    use specter_sensor::{FsWatcher, Watcher};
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
        rig.driver.step_watches(now());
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
        for (_, path, stat) in harness.watcher().bound() {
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
        assert!(matches!(ack, ResponsePayload::Ok), "got {ack:?}");
        client
    }

    /// The first `count` lines `stream` carries of the kinds `kinds`, in the order said.
    fn lines(
        rig: &mut TestRig, stream: &mut UnixStream, kinds: &[&str], count: usize,
    ) -> Vec<Value> {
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
                let line: Value = serde_json::from_slice(&line).expect("a line is JSON");
                if kinds.contains(&line["diag"].as_str().expect("a line says its kind")) {
                    said.push(line);
                }
            }
        }
        said
    }

    /// [`lines`], each as its kind and the name of the watch it is about.
    fn watch_lines(
        rig: &mut TestRig, stream: &mut UnixStream, kinds: &[&str], count: usize,
    ) -> Vec<(String, String)> {
        let word = |value: &Value| value.as_str().expect("a watch's line names it").to_owned();
        lines(rig, stream, kinds, count)
            .iter()
            .map(|line| (word(&line["diag"]), word(&line["watch"])))
            .collect()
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

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, now());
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
            harness.edit(|disk| disk.write("/w/a", 1));
            harness.advance_to_read("w");
            let read = harness.request("w");
            let (owner, correlation) = (read.owner, read.correlation);
            let outcome = harness.disk().probe(read);
            rig.driver.engine = harness.into_engine();
            if stopping {
                rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, now());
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

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, now());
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

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, now());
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

    /// `Subscribe` is answered once a stop has begun, for it moves nothing of the engine's: an
    /// operator can `specter tail` the stop.
    #[test]
    fn ipc_subscribe_allowed_mid_shutdown() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);

        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, now());
        assert!(rig.driver.first_termination.is_some());

        let mut client = ipc_connect(&rig);
        let reply = ipc_round_trip(
            &mut rig,
            &mut client,
            &WireRequest::Subscribe { name: None, tags: Vec::new() },
        );
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
    }

    /// The actuator's end once a termination has begun the stop is the stop asked for: the tick
    /// stops, and says nothing of it.
    #[test]
    fn the_actuators_end_after_a_termination_stops_the_tick_asked() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, now());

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

    mod clients {
        //! Whom the hub takes, and how each is served: a request at a time, in the order asked.

        use super::*;
        use crate::ipc::framing::{MAX_REQUEST_BYTES, encode_line};
        use crossbeam::channel::TryRecvError;
        use std::net::Shutdown;

        /// How long a client waits on the daemon before it calls it deaf.
        const PATIENCE: Duration = Duration::from_secs(5);

        /// The most ticks a client's few requests and the wake that ends a span come to
        /// ([`ticks_within`]): a daemon that spins takes thousands.
        const AT_REST: usize = 5;

        /// Set the soft open-file limit to `soft`, the hard one kept. A test process is its own:
        /// nextest runs each test in a process of its own, and the limit is the process's.
        fn set_open_file_limit(soft: rlim_t) {
            let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
            setrlimit(Resource::RLIMIT_NOFILE, soft, hard).expect("setrlimit");
        }

        /// A client of the rig's that writes `requests` in one go and has read no answer yet.
        fn ask(rig: &TestRig, requests: &[WireRequest]) -> UnixStream {
            let mut client = ipc_connect(rig);
            let lines: Vec<u8> = requests.iter().flat_map(encode_line).collect();
            client.write_all(&lines).expect("write the requests");
            client
        }

        /// The kind of each line in `sent`, a response's or a stream's.
        fn kinds(sent: &[u8]) -> Vec<String> {
            let kind = |line: &[u8]| {
                let line: serde_json::Value = serde_json::from_slice(line).expect("a line is JSON");
                let kind =
                    line.get("kind").or_else(|| line.get("diag")).expect("a line says its kind");
                kind.as_str().expect("a kind is a word").to_owned()
            };
            sent.split(|&byte| byte == b'\n').filter(|line| !line.is_empty()).map(kind).collect()
        }

        /// The kinds of the lines `client` has been sent and not read.
        fn read_kinds(client: &mut UnixStream) -> Vec<String> {
            let mut sent = Vec::new();
            let _ = client.read_to_end(&mut sent);
            kinds(&sent)
        }

        /// How often the rig ticks within `span`, by the wakes that come of themselves: once, by
        /// the wake that ends it, where the daemon is at rest.
        fn ticks_within(rig: &mut TestRig, span: Duration) -> usize {
            let start = Instant::now();
            let waker = rig.driver.reactor.wake_handle();
            let bound = std::thread::spawn(move || {
                std::thread::sleep(span);
                waker.wake().expect("the reactor wakes");
            });
            let mut ticks = 0;
            while start.elapsed() < span {
                assert_eq!(rig.driver.tick(), ControlFlow::Continue(()), "the daemon lives");
                ticks += 1;
            }
            bound.join().expect("the bound's thread ends");
            ticks
        }

        /// Run `act`, a client's part, on a thread of its own, the rig ticking meanwhile by the wakes
        /// that brings and by no other, and hand back its answer. Where the daemon is deaf to the
        /// client, the client's own timeout ends it ([`PATIENCE`]).
        fn play<T: Send + 'static>(
            rig: &mut TestRig, act: impl FnOnce() -> T + Send + 'static,
        ) -> T {
            let (tx, rx) = crossbeam::channel::bounded(1);
            let sink = WakingSink::new(tx, rig.driver.reactor.wake_handle());
            std::thread::spawn(move || sink.send(act()));
            loop {
                assert_eq!(rig.driver.tick(), ControlFlow::Continue(()), "the daemon lives");
                match rx.try_recv() {
                    Ok(answer) => return answer,
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => panic!("the client's thread has panicked"),
                }
            }
        }

        /// What `client` reads to its end, the rig ticking by the wakes its reads bring.
        fn read_to_end(rig: &mut TestRig, mut client: UnixStream) -> Vec<u8> {
            play(rig, move || {
                client.set_read_timeout(Some(PATIENCE)).expect("set read timeout");
                let mut sent = Vec::new();
                client.read_to_end(&mut sent).expect("the daemon hears its client read");
                sent
            })
        }

        /// A config whose `list` is longer than any socket holds: the watch `w`, and a row for each
        /// of many the file holds off.
        fn config_with_a_long_list() -> Config {
            let names: Vec<String> = (0..2000).map(|row| format!("held-off-{row:04}")).collect();
            let held_off = names.iter().map(|name| (name.as_str(), "/w", false));
            config_from_watches(&held_off.chain([("w", "/w", true)]).collect::<Vec<_>>())
        }

        /// A burst of clients past the accepts of one tick is drained across ticks, though no client
        /// connects after it to report the listener again: the cap's worth are answered, and each
        /// past it is told it is refused. Once they have gone, as many more are answered.
        #[test]
        fn a_burst_of_clients_past_a_ticks_accepts_is_drained_across_ticks() {
            // The first tick takes the cap's worth and refuses as many, its bound; the listener it
            // registers again brings the rest, who are refused.
            const CLIENTS: usize = 3 * MAX_IPC_CONNS;

            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, config_path);
            let mut clients: Vec<_> = (0..CLIENTS).map(|_| ipc_connect(&rig)).collect();

            // A listener queues its clients first in, first out (xnu `bsd/kern/uipc_socket2.c` and
            // FreeBSD `sys/kern/uipc_socket.c` `soisconnected`, Linux `net/unix/af_unix.c`
            // `unix_stream_connect`), so the first to connect are the ones taken.
            let (taken, refused) = clients.split_at_mut(MAX_IPC_CONNS);
            for client in taken {
                let reply = ipc_round_trip(&mut rig, client, &WireRequest::Status);
                assert!(
                    matches!(reply, ResponsePayload::Status(_)),
                    "one taken is answered: {reply:?}"
                );
            }
            for client in refused {
                let reply = run_until_response(&mut rig, client);
                assert!(
                    matches!(reply, Some(ResponsePayload::Err { code: WireErrorCode::Busy, .. })),
                    "a client past the cap is refused busy: {reply:?}",
                );
            }

            // A tick reads that they have gone, after its accepts.
            drop(clients);
            wake_reactor(&rig);
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
            let mut clients: Vec<_> = (0..MAX_IPC_CONNS).map(|_| ipc_connect(&rig)).collect();
            for client in &mut clients {
                let reply = ipc_round_trip(&mut rig, client, &WireRequest::Status);
                assert!(
                    matches!(reply, ResponsePayload::Status(_)),
                    "each place is free: {reply:?}"
                );
            }
        }

        /// A client that connects when no descriptor is free is refused with a busy line, and the
        /// daemon lives to answer the next.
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
            assert_eq!(
                refused.read(&mut [0]).expect("the refused client reads on"),
                0,
                "then the end"
            );

            drop(held);
            let mut next = ipc_connect(&rig);
            let reply = ipc_round_trip(&mut rig, &mut next, &WireRequest::Status);
            assert!(
                matches!(reply, ResponsePayload::Status(_)),
                "the next client is answered: {reply:?}"
            );
        }

        /// An accept that goes on failing holds the listener back a pause at a time, where reading
        /// it at once would spin the driver; once the error clears, the client still queued is taken
        /// and answered. Not on macOS, where an accept that finds no descriptor drops its connection,
        /// so none is left queued.
        #[cfg(not(target_os = "macos"))]
        #[test]
        fn an_accept_error_that_stands_is_waited_out_a_pause_at_a_time() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, config_path);

            let mut queued = ipc_connect(&rig);
            let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
            // Below what the rig holds, so no open succeeds, the spare's given up or not.
            set_open_file_limit(8);
            let ticks = ticks_within(&mut rig, Duration::from_millis(600));
            assert!((3..=12).contains(&ticks), "{ticks} ticks in 600 ms, for one a pause");

            set_open_file_limit(soft);
            let reply = ipc_round_trip(&mut rig, &mut queued, &WireRequest::Status);
            assert!(
                matches!(reply, ResponsePayload::Status(_)),
                "the queued client is answered: {reply:?}"
            );
        }

        /// A client that has asked its last and reads nothing costs the daemon nothing: its answer,
        /// longer than its socket holds, waits with no tick, is sent whole as it reads, and then
        /// the connection ends. Its request needs no newline.
        #[test]
        fn an_answer_nobody_reads_yet_waits_with_no_tick_and_comes_whole() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let mut rig = rig_for(config_with_a_long_list(), temp_dir.path().join("specter.toml"));
            let mut client = ipc_connect(&rig);
            client.write_all(br#"{"op":"list"}"#).expect("write the request");
            client.shutdown(Shutdown::Write).expect("ask no more");
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

            assert!(ticks_within(&mut rig, Duration::from_millis(300)) <= AT_REST);

            let sent = read_to_end(&mut rig, client);
            assert_eq!(kinds(&sent), ["list"]);
            assert!(sent.ends_with(b"\n") && sent.len() > 300_000, "whole: {} bytes", sent.len());
        }

        /// What a client asks is done in its turn, once the response before it is written: a watch
        /// it disables behind a `list` it has not read stands until it has. Each request is answered,
        /// in the order asked.
        #[test]
        fn what_a_client_asks_behind_an_answer_it_has_not_read_is_done_in_its_turn() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_started(config_with_a_long_list(), config_path);
            let disable = WireRequest::Disable { name: CompactString::const_new("w") };
            let client = ask(&rig, &[WireRequest::List, disable, WireRequest::Status]);
            client.shutdown(Shutdown::Write).expect("ask no more");

            assert!(ticks_within(&mut rig, Duration::from_millis(300)) <= AT_REST);
            assert!(rig.driver.engine.watch("w").is_some(), "its turn has not come");

            assert_eq!(kinds(&read_to_end(&mut rig, client)), ["list", "ok", "status"]);
            assert!(rig.driver.engine.watch("w").is_none(), "its turn came");
        }

        /// A client may write thousands of requests before it reads an answer: they are read as they
        /// come, so its write ends though its socket holds a fraction of them, and each is answered.
        #[test]
        fn a_batch_written_before_any_answer_is_read_is_answered_whole() {
            const REQUESTS: usize = 2000;
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
            let mut client = ipc_connect(&rig);

            let sent = play(&mut rig, move || {
                client.set_write_timeout(Some(PATIENCE)).expect("set write timeout");
                client.set_read_timeout(Some(PATIENCE)).expect("set read timeout");
                let batch = encode_line(&WireRequest::Status).repeat(REQUESTS);
                client.write_all(&batch).expect("its write ends");
                client.shutdown(Shutdown::Write).expect("ask no more");
                let mut sent = Vec::new();
                client.read_to_end(&mut sent).expect("the daemon hears its client read");
                sent
            });

            assert_eq!(kinds(&sent), vec!["status"; REQUESTS]);
        }

        /// Requests that come in one write are answered one a tick, the next tick at once while one
        /// stands read, though nothing more comes to wake it; once the last is answered nothing is
        /// due.
        #[test]
        fn requests_of_one_write_are_answered_one_a_tick() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
            let mut client = ask(&rig, &[WireRequest::Status, WireRequest::List]);
            for (answer, due) in [("status", Some(Duration::ZERO)), ("list", None)] {
                assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
                assert_eq!(read_kinds(&mut client), [answer]);
                assert_eq!(rig.driver.block_timeout(Instant::now()), due, "past the {answer}");
            }
        }

        /// What a client asked behind a response it never read is not done once it has gone: of two
        /// watches it disables in one write, and closes, the first alone is.
        #[test]
        fn what_a_client_that_has_gone_asked_after_its_first_request_is_not_done() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = config_from_watches(&[("a", "/a", true), ("b", "/b", true)]);
            let mut rig = rig_started(config, temp_dir.path().join("specter.toml"));
            let disable = |name| WireRequest::Disable { name: CompactString::const_new(name) };
            drop(ask(&rig, &[disable("a"), disable("b")]));

            assert!(ticks_within(&mut rig, Duration::from_millis(300)) <= AT_REST);
            assert!(rig.driver.engine.watch("a").is_none(), "the first is done");
            assert!(rig.driver.engine.watch("b").is_some(), "the second is not");
        }

        /// A client that subscribes is sent its ack before any line, though another's request, met
        /// in the same tick, has the engine say one.
        #[test]
        fn a_subscriber_reads_its_ack_before_a_line_said_in_the_same_tick() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = config_from_watches(&[("w", "/w", true)]);
            let mut rig = rig_started(config, temp_dir.path().join("specter.toml"));
            let subscribe = WireRequest::Subscribe { name: None, tags: Vec::new() };
            let mut subscriber = ask(&rig, &[subscribe]);
            let disable = WireRequest::Disable { name: CompactString::const_new("w") };
            let mut other = ask(&rig, &[disable]);

            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));

            assert_eq!(read_kinds(&mut other), ["ok"], "both are answered in the one tick");
            assert_eq!(read_kinds(&mut subscriber), ["ok", "watch_detached"]);
        }

        /// A line said to a subscriber goes before the answer to what it asks: a request that stands
        /// read is answered by the next tick, which comes at once for it.
        #[test]
        fn a_line_said_to_a_subscriber_goes_before_its_answer() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
            let subscribe = WireRequest::Subscribe { name: None, tags: Vec::new() };
            let mut client = ask(&rig, &[subscribe, WireRequest::Status]);
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
            assert_eq!(read_kinds(&mut client), ["ok"]);

            rig.driver.reactor.watcher_mut().inject_overflow();
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
            assert_eq!(read_kinds(&mut client), ["sensor_overflow"]);

            assert_eq!(rig.driver.block_timeout(Instant::now()), Some(Duration::ZERO));
            assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
            assert_eq!(read_kinds(&mut client), ["status"]);
        }

        /// The tick that reads the actuator's end serves its clients first: a stream is sent what
        /// the last completions say, and a request that came is answered.
        #[test]
        fn the_tick_that_stops_sends_its_lines_and_its_answers() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config = Config::from_str("").expect("empty config parses");
            let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
            let mut harness = Harness::new(["/w/"]);
            harness.attach(request("w", "/w"));
            harness.read("w");
            harness.edit(|disk| disk.create("/w/a"));
            let fired = harness.conclude("w");
            let [effect] = &fired.effects[..] else { panic!("w runs once: {:?}", fired.effects) };
            rig.driver.engine = harness.into_engine();
            let mut stream = subscribe(&mut rig, None, Vec::new());
            let mut client = ask(&rig, &[WireRequest::Status]);

            rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, now());
            let stopped = EffectOutcome::Failed(Termination::Stopped);
            rig.effect_sink()
                .send(EffectCompletion::new(effect, stopped))
                .expect("send into wake'd channel");
            rig.drop_effect_sink();
            assert_eq!(rig.driver.tick(), ControlFlow::Break(Stop::Asked));

            assert_eq!(read_kinds(&mut stream), ["run_failed"]);
            assert_eq!(read_kinds(&mut client), ["status"]);
        }

        /// A line longer than a request may be ends its connection with no answer, and the log warns
        /// of it. A client that has asked its last ends its own with no word in the log.
        #[test]
        fn a_line_too_long_ends_its_connection_and_the_log_says_so() {
            let too_long =
                format!("ipc request line exceeds {MAX_REQUEST_BYTES} bytes; connection closed");
            for (sent, warned) in [
                (vec![b'x'; MAX_REQUEST_BYTES], vec![(tracing::Level::WARN, too_long)]),
                (encode_line(&WireRequest::Status), Vec::new()),
            ] {
                let temp_dir = tempfile::TempDir::new().unwrap();
                let config = Config::from_str("").expect("empty config parses");
                let mut rig = rig_for(config, temp_dir.path().join("specter.toml"));
                let mut client = ipc_connect(&rig);
                client.set_nonblocking(true).expect("set nonblocking");
                let log = MockLog::default();
                tracing::subscriber::with_default(log.clone(), || {
                    // A socket holds a part of it, and each tick reads what it holds.
                    let mut left = sent.as_slice();
                    while !left.is_empty() {
                        left = &left[client.write(left).expect("the last tick read it empty")..];
                        assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
                    }
                    let _ = client.shutdown(Shutdown::Write);
                    wake_reactor(&rig);
                    assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
                });
                assert_eq!(log.take_lines(), warned, "{} bytes", sent.len());
            }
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
            rig.driver.reload(ReloadTrigger::Sighup, now()).expect("the reload is taken");
        }

        /// The watch `name` the rig's engine holds. Panics where it holds none.
        fn watch<'r>(rig: &'r TestRig, name: &str) -> WatchAccount<'r> {
            rig.driver.engine.watch(name).unwrap_or_else(|| panic!("no watch is named {name}"))
        }

        /// The watch's `scope`.
        fn scope(watch: WatchAccount<'_>) -> EffectScope {
            match watch.reaction() {
                ReactionAccount::Spawn { parameters, .. }
                | ReactionAccount::Mint { parameters, .. } => parameters.spawn.scope,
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
        /// keep their numbers, and each match runs the new actions, which the watch stamps on it.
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
            let new_actions = &edited
                .watches()
                .get("logs")
                .expect("the edit enables `logs`")
                .parameters
                .spawn
                .actions;
            // What a match runs, and what its template stamps on each.
            let runs_new = |watch: WatchAccount<'_>| match watch.reaction() {
                ReactionAccount::Spawn { parameters, .. }
                | ReactionAccount::Mint { parameters, .. } => {
                    parameters.spawn.actions == *new_actions
                }
            };
            assert!(runs_new(logs), "the template stamps the new actions");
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
            let refused = rig.driver.reload(ReloadTrigger::Sighup, now());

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
                    (tracing::Level::INFO, "config_taken  via=sighup"),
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
            rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, now());

            let log = MockLog::default();
            let refused = tracing::subscriber::with_default(log.clone(), || {
                rig.driver.reload(ReloadTrigger::Sighup, now())
            });

            assert!(matches!(refused, Err(ReloadRefusal::ShuttingDown)), "got {refused:?}");
            assert_eq!(
                log.take_lines(),
                [(tracing::Level::INFO, "config reload refused; shutting down".to_owned())],
            );
            assert!(rig.driver.engine.watch("v").is_none(), "no watch is added");
            assert_eq!(rig.driver.loader.reloads().taken, 0, "and none is counted");
        }

        /// What `status` says of the reloads: how many took the file, the last that did, and when
        /// the last was refused, where it was, and for how many mistakes.
        fn reloads_told(rig: &mut TestRig, client: &mut UnixStream) -> Value {
            let status = ipc_round_trip(rig, client, &WireRequest::Status);
            let status = serde_json::to_value(status).expect("an answer is JSON");
            let refused = &status["config_refused"];
            json!([status["reload_count"], status["last_reload"], refused["at"], refused["count"]])
        }

        /// What a reload came to is told by `status` from then on, at the reload's own time, and
        /// alike whatever asked for it: the last to refuse the file until one takes it, beside the
        /// last to take it. A reload that a stop refuses reads no file, and moves neither.
        #[test]
        fn status_tells_a_refusal_until_a_reload_takes_the_file() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let mut rig = rig_over([], "", config_path.clone());
            let mut client = ipc_connect(&rig);
            assert_eq!(reloads_told(&mut rig, &mut client), json!([0, null, null, null]));

            let mistaken = "[log]\nlevel = \"loud\"\nfile = 3\n";
            let ipc = json!({"at": "1970-01-01T02:00:00Z", "via": "ipc"});
            let sighup = json!({"at": "1970-01-01T05:00:00Z", "via": "sighup"});
            for (hours, trigger, text, told) in [
                (1, ReloadTrigger::Sighup, mistaken, json!([0, null, "1970-01-01T01:00:00Z", 2])),
                (2, ReloadTrigger::Ipc, "", json!([1, ipc, null, null])),
                (3, ReloadTrigger::Auto, mistaken, json!([1, ipc, "1970-01-01T03:00:00Z", 2])),
                (4, ReloadTrigger::Ipc, mistaken, json!([1, ipc, "1970-01-01T04:00:00Z", 2])),
                (5, ReloadTrigger::Sighup, "", json!([2, sighup, null, null])),
            ] {
                std::fs::write(&config_path, text).expect("write the config");
                let wall = UNIX_EPOCH + Duration::from_hours(hours);
                let _ = rig.driver.reload(trigger, Moment { wall, ..now() });
                assert_eq!(reloads_told(&mut rig, &mut client), told, "{trigger:?} at {hours}");
            }

            std::fs::write(&config_path, mistaken).expect("write the config");
            rig.driver.dispatch_signal(signal_hook::consts::SIGTERM, now());
            let refused = rig.driver.reload(ReloadTrigger::Ipc, now());
            assert!(matches!(refused, Err(ReloadRefusal::ShuttingDown)), "got {refused:?}");
            assert_eq!(reloads_told(&mut rig, &mut client), json!([2, sighup, null, null]));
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

                rig.driver.reload(trigger, now()).expect("the reload is taken");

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

        /// A stream that names a watch goes on under its name: across an edit that replaces the
        /// watch, and across a `disable` and an `enable`, it is sent the line of the one that leaves
        /// and the line of the one that comes, and none of a watch the same edit replaces beside it.
        #[test]
        fn a_stream_that_names_a_watch_goes_on_under_its_name() {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let config_path = temp_dir.path().join("specter.toml");
            let both = |knobs: &[&str]| block("v", "/v", knobs) + &block("w", "/w", knobs);
            let mut rig = rig_over(["/v/", "/w/"], &both(&[]), config_path);
            let mut stream = subscribe(&mut rig, Some("w"), Vec::new());

            reload_to(&mut rig, &both(&["hidden = true"]));
            let name = CompactString::const_new("w");
            for verb in [WireRequest::Disable { name: name.clone() }, WireRequest::Enable { name }]
            {
                let mut client = ipc_connect(&rig);
                let reply = ipc_round_trip(&mut rig, &mut client, &verb);
                assert!(matches!(reply, ResponsePayload::Ok), "{verb:?}: got {reply:?}");
            }

            assert_eq!(
                watch_lines(&mut rig, &mut stream, &["watch_attached", "watch_detached"], 4),
                ["watch_detached", "watch_attached", "watch_detached", "watch_attached"]
                    .map(|kind| (kind.to_owned(), "w".to_owned())),
            );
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
        // Under a mask that hears listings alone no file holds a watch: the checkout's files ask
        // the watcher nothing.
        let mut per_file = WatchRequest { events: ClassSet::STRUCTURE, ..request("w", "/w") };
        per_file.parameters.spawn.scope = EffectScope::PerStableFile;
        let mut harness = Harness::new(["/w/"]);
        harness.attach(per_file);
        harness.read("w");
        harness.edit(|disk| {
            for file in 0..3000 {
                disk.create(&format!("/w/f{file:04}"));
            }
        });
        let out = harness.conclude("w");
        let emitted: Vec<u64> =
            out.effects.iter().map(|effect| effect.correlation.as_u64()).collect();
        assert_eq!(emitted.len(), 3000, "the fire runs each file of the checkout");

        rig.driver.forward(out, now());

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
        harness.edit(|disk| disk.create("/w/a"));
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "the watch fires");
        // The actuator's run is over: its side of each channel goes, its sink not yet dropped.
        rig.actuator_side = ActuatorIO::pair().1;

        rig.driver.forward(fired, now());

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
    /// the step that concluded, whose Effect is the watch's run, and when it was taken.
    fn rig_at_the_configs_run(config_path: PathBuf, text: &str) -> (TestRig, StepOutput, Moment) {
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
        harness.edit(|disk| disk.write(&file, 1));
        let concluded = harness.conclude(CONFIG_WATCH);
        assert_eq!(concluded.effects.len(), 1, "the watch runs");
        let now = harness.moment();
        rig.driver.engine = harness.into_engine();
        (rig, concluded, now)
    }

    /// A run of the config file's own watch is the driver's: the file is reloaded, `via auto`, the
    /// actuator is handed nothing, and the run is completed in the forward that met it, on the watch
    /// the reload sat on. The run's line is said first, then that the file was taken, then what it
    /// attaches, all at one time.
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

        let Reloads { taken, last_taken, .. } = rig.driver.loader.reloads();
        assert_eq!(
            (*taken, *last_taken),
            (1, Some(LastReload { at: now.wall, via: ReloadTrigger::Auto })),
            "at the step that ran it"
        );
        assert!(take_effects(&rig).is_empty(), "the actuator is handed nothing");
        let config_watch = rig.driver.engine.watch(CONFIG_WATCH).expect("the file's own watch");
        assert_eq!(
            (config_watch.id(), config_watch.label()),
            (held, StateLabel::Rebasing),
            "the run is completed, on the watch the reload sat on"
        );
        let kinds = ["watch_fired", "config_taken", "watch_attached"];
        let said = lines(&mut rig, &mut stream, &kinds, kinds.len());
        assert_eq!(said.iter().map(|line| &line["diag"]).collect::<Vec<_>>(), kinds);
        assert!(said.iter().all(|line| line["at"] == said[0]["at"]), "at one time: {said:?}");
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

    /// A refused run of the config file's own watch is completed failed: nothing is taken, and the
    /// watch is not left awaiting its run. Between the run's line and its failure's the stream says
    /// what the file was refused for, a line a mistake, all at one time.
    #[test]
    fn a_refused_run_of_the_configs_own_watch_is_completed_failed() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (mut rig, concluded, now) =
            rig_at_the_configs_run(temp_dir.path().join("specter.toml"), "");
        let mut stream = subscribe(&mut rig, None, Vec::new());
        std::fs::write(rig.driver.loader.path(), "[log]\nlevel = \"loud\"\nfile = 3\n")
            .expect("edit the config");

        rig.driver.forward(concluded, now);

        assert_eq!(rig.driver.loader.reloads().taken, 0, "nothing is taken");
        assert_eq!(
            rig.driver.engine.watch(CONFIG_WATCH).map(WatchAccount::label),
            Some(StateLabel::Rebasing),
            "the run is completed"
        );
        let kinds = ["watch_fired", "config_refused", "config_refused", "run_failed"];
        let said = lines(&mut rig, &mut stream, &kinds, kinds.len());
        assert_eq!(said.iter().map(|line| &line["diag"]).collect::<Vec<_>>(), kinds);
        assert_eq!([&said[1]["line"], &said[2]["line"]], [2, 3], "in the file's order: {said:?}");
        assert!(said.iter().all(|line| line["at"] == said[0]["at"]), "at one time: {said:?}");
    }

    // ============================================================
    // forward: the time a run and its end are told by
    // ============================================================

    /// A run and its end are each told by one time, the wall clock's as it came, on its line, on
    /// `list` and on `show`: the run at eight hours and its command's failure at sixteen, neither
    /// of which the engine's own clock moves by.
    #[test]
    fn a_run_and_its_end_are_each_told_by_one_time_over_a_sleep() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let harness = closing(SETTLE_SPEC);
        let read = harness.request("w");
        let concludes = probe_response(read, harness.disk().probe(read));
        let [ran, ended] = [8, 16].map(|hours| Moment {
            wall: UNIX_EPOCH + Duration::from_hours(hours),
            ..harness.moment()
        });
        rig.driver.engine = harness.into_engine();
        let mut stream = subscribe(&mut rig, None, Vec::new());

        rig.driver.step(concludes, ran);
        let effects = take_effects(&rig);
        let [effect] = &effects[..] else { panic!("w runs once: {effects:?}") };
        let failure = EffectOutcome::Failed(Termination::Exit { code: 1 });
        rig.driver.step(Input::EffectComplete(EffectCompletion::new(effect, failure)), ended);

        let said = lines(&mut rig, &mut stream, &["watch_fired", "run_failed"], 2);
        let [fired, failed] = &said[..] else { panic!("the run and its failure: {said:?}") };
        let mut client = ipc_connect(&rig);
        let mut answer = |request| {
            serde_json::to_value(ipc_round_trip(&mut rig, &mut client, &request))
                .expect("an answer is JSON")
        };
        let list = answer(WireRequest::List);
        let show = answer(WireRequest::Show { name: CompactString::const_new("w") });
        let row = &list["rows"][0];
        assert_eq!(
            [&fired["at"], &row["last_fired_at"], &show["last_fired_at"]],
            ["1970-01-01T08:00:00Z"; 3],
        );
        assert_eq!(
            [&failed["at"], &row["last_run"]["at"], &show["last_run"]["at"]],
            ["1970-01-01T16:00:00Z"; 3],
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

    /// A subscribe to a name no watch holds is refused, and subscribes its connection to nothing:
    /// the client subscribes again on it, and is acked.
    #[test]
    fn a_refused_subscribe_leaves_its_connection_to_subscribe_again() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let named = WireRequest::Subscribe {
            name: Some(CompactString::const_new("nope")),
            tags: Vec::new(),
        };
        match ipc_round_trip(&mut rig, &mut client, &named) {
            ResponsePayload::Err { code, error } => assert_eq!(
                (code, error.as_str()),
                (WireErrorCode::UnknownWatch, "no watch named nope")
            ),
            other => panic!("expected Err(UnknownWatch), got {other:?}"),
        }

        let unnamed = WireRequest::Subscribe { name: None, tags: Vec::new() };
        let reply = ipc_round_trip(&mut rig, &mut client, &unnamed);
        assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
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

    /// A connection subscribes once: a second subscribe on it is refused, and the first stands. Its
    /// client is still sent a line about a watch the second does not name.
    #[test]
    fn a_second_subscribe_is_refused_and_leaves_the_first_as_it_stands() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let mut rig = rig_started(config_with_one_watch(temp_dir.path()), config_path);
        let mut client = subscribe(&mut rig, None, Vec::new());

        let second = WireRequest::Subscribe {
            name: Some(CompactString::const_new("build")),
            tags: Vec::new(),
        };
        match ipc_round_trip(&mut rig, &mut client, &second) {
            ResponsePayload::Err { code, error } => assert_eq!(
                (code, error.as_str()),
                (WireErrorCode::AlreadySubscribed, "conn already in subscribe mode")
            ),
            other => panic!("expected Err(AlreadySubscribed), got {other:?}"),
        }

        let other = WatchRef { id: key(7), name: watch_name("other"), minted_by: None };
        let mut out = StepOutput::default();
        out.diagnostics.push(Diagnostic::WatchRebound { watch: other });
        rig.driver.forward(out, now());
        assert_eq!(
            watch_lines(&mut rig, &mut client, &["watch_rebound"], 1),
            [("watch_rebound".to_owned(), "other".to_owned())],
        );
    }

    /// IPC `Reload` routes through the driver-side reload pipeline, and is recorded `via` `Ipc` at
    /// the time it came: asked of a driver that waits, no earlier than it was asked, however long
    /// the tick that takes it had been waiting.
    #[test]
    fn ipc_reload_is_recorded_by_its_trigger_and_when_it_came() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        std::fs::write(&config_path, "").expect("write empty config");
        let config = Config::from_str("").expect("empty config parses");
        let mut rig = rig_for(config, config_path);
        let mut client = ipc_connect(&rig);

        let asked_at = std::thread::scope(|scope| {
            let asks = scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                let asked_at = SystemTime::now();
                write_request(&mut client, &WireRequest::Reload);
                asked_at
            });
            while rig.driver.loader.reloads().taken == 0 {
                assert_eq!(rig.driver.tick(), ControlFlow::Continue(()));
            }
            asks.join().expect("the client asks")
        });

        let reply = run_until_response(&mut rig, &mut client);
        assert!(matches!(reply, Some(ResponsePayload::Ok)), "got {reply:?}");
        let Reloads { taken, last_taken, .. } = rig.driver.loader.reloads();
        let LastReload { at, via } = last_taken.expect("a reload was taken");
        assert_eq!((*taken, via), (1, ReloadTrigger::Ipc));
        assert!(at >= asked_at, "told {at:?}, asked {asked_at:?}");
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
        assert_eq!(rig.driver.loader.reloads().taken, 0);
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
    /// for, the longest the wire says uncut — the engine step lands a window the `show` projection
    /// can later surface.
    #[test]
    fn ipc_absorb_static_watch_acks_ok_and_arms_window() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let config = config_with_one_watch(temp_dir.path());
        let mut rig = rig_started(config, config_path);
        let left = |rig: &TestRig, asked| {
            let build = rig.driver.engine.watch("build").expect("build attached");
            build.absorb_windows(asked).next().map(|window| window.left_ms)
        };
        assert_eq!(left(&rig, Instant::now()), None, "no window armed before the absorb verb");

        let mut client = ipc_connect(&rig);
        for millis in [30_000, u64::MAX] {
            let asked = Instant::now();
            let name = CompactString::const_new("build");
            let request = WireRequest::Absorb { name, duration_ms: Some(millis) };
            let reply = ipc_round_trip(&mut rig, &mut client, &request);
            assert!(matches!(reply, ResponsePayload::Ok), "got {reply:?}");
            let left = left(&rig, asked).expect("absorb verb armed a window on the watch");
            assert!(left >= millis, "{millis} ms, cut to {left}");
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
        rig.driver.dispatch_signal(signal_hook::consts::SIGINT, now());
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
        harness.edit(|disk| disk.write("/w/a", 1));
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
            harness.disk_mut().write("/w/a", 2);
            let written = harness.watcher_mut().drain();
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
        harness.edit(|disk| disk.create("/w/a"));
        let fired = harness.conclude("w");
        let [effect] = &fired.effects[..] else { panic!("w runs once: {:?}", fired.effects) };
        harness.disk_mut().create("/w/made");
        let made = harness.watcher_mut().drain();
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
        harness.edit(|disk| disk.write("/w/a", 2));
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

    /// `drained`, a drain of the watcher of the harness whose engine the rig was given, queued on
    /// the rig's own.
    fn queue(rig: &mut TestRig, drained: Vec<WatcherEvent>) {
        let watcher = rig.driver.reactor.watcher_mut();
        for event in drained {
            match event {
                WatcherEvent::Fs { resource, event } => watcher.inject(resource, event),
                WatcherEvent::Overflow => watcher.inject_overflow(),
            }
        }
    }

    /// What one drain hands over is stepped as one input: a watch whose anchor is replaced in the
    /// drain of an overflow is sent to read once, by the last word of the step, where each stepped
    /// alone sends a read of its own.
    #[test]
    fn the_tick_steps_a_drain_whole() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let mut rig =
            rig_for(Config::from_str("").expect("empty config"), temp_dir.path().join("c.toml"));
        let mut harness = Harness::new(["/w/"]);
        harness.attach(request("w", "/w"));
        harness.read("w");
        harness.disk_mut().remove("/w");
        harness.disk_mut().create("/w/");
        let mut drained = harness.watcher_mut().drain();
        drained.push(harness.watcher_mut().overflow());
        rig.driver.engine = harness.into_engine();
        queue(&mut rig, drained);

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
        harness.edit(|disk| disk.create("/w/a"));
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "the watch fires");
        let fired_at = harness.now();
        rig.driver.engine = harness.into_engine();
        rig.driver.forward(fired, now());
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
