//! [`run`] — the bin's lifecycle entry point.
//!
//! Builds what the driver's thread holds, spawns the actors' threads, constructs the [`EngineDriver`]
//! on the main thread and runs it ([`EngineDriver::run`]), then runs the shutdown sequence.
//!
//! # Init order
//!
//! Load-bearing across the prologue:
//!
//! 1. **Signal handlers first** — [`signals::register_signal_handlers`] installs `sa_sigaction` for
//!    SIGHUP / SIGINT / SIGTERM before any other production action runs. The returned
//!    [`signals::SignalPipe`] owns the signal-pipeline's internal pipe; every signal arriving during
//!    init lands in that pipe, and ends the driver's first wait. Without this lift, SIGTERM during
//!    config load would fall through to the kernel default (immediate process death) and bypass
//!    orderly shutdown.
//! 2. **Config + log** — a config that does not parse, or a log file that does not open, fails the
//!    start; the subscriber installed here takes every later step's lines through `tracing::*` rather
//!    than `eprintln!`. Once the log stands, to say what is refused, the disk is asked where the
//!    config's paths lead: the file's own ([`ConfigWatch::resolve`]) and its watches'
//!    ([`Loader::new`]).
//! 3. **Sensor watcher** — over what the rest of the daemon leaves it of the open-file limit
//!    ([`DESCRIPTORS_AT_REST`]).
//! 4. **IPC socket bind** — `resolve::resolve` commits the bind path and
//!    `socket::precheck_bind_parent` checks its parent dir before `socket::bind_socket_atomic` writes
//!    the socket file with the correct permissions; the returned [`UnlinkGuard`](socket::UnlinkGuard)
//!    cleans up on graceful shutdown or panic.
//! 5. **Reactor and channels** — [`ActuatorIO::pair`] for the actuator seam, and the two the actors
//!    answer the driver on ([`Reactor::channel`]).
//! 6. **Worker spawns** — the prober pool and the actuator thread, each with its channel's sink.
//! 7. **Engine driver** — [`EngineDriver::new`] takes ownership of what is left; runs on the main
//!    thread.
//!
//! # Single-threaded reactor
//!
//! At idle the daemon's threads are the driver (main), the actuator's controller, the prober's
//! workers, and a log file's writer. No watcher thread, no signal thread, no IPC server thread, no
//! per-conn worker threads: the driver waits for all of them in one call ([`Reactor`]).

use crate::actuator::ActuatorIO;
use crate::driver::{EngineDriver, Hub, Reactor, Stop, WakingSink};
use crate::ipc::{resolve, socket};
use crate::loader::{ConfigWatch, Loader};
use crate::log;
use crate::signals;
use specter_actuator::{RunWiring, SubprocessActuator};
use specter_config::DaemonArgs;
use specter_core::EffectCompletion;
use specter_sensor::{Descriptors, WorkerProber, default_watcher};
use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroUsize;
use std::process::ExitCode;
use std::thread::{self, JoinHandle};

/// What the daemon holds beside its watches, the config file's own among them, its walks, its spawn
/// and its clients: its stdio, its log, its socket, its signal pipe's two ends, its poll and the
/// waker, and the watcher's queue — ten at most — and two it opens for a moment, which can meet in
/// a reload: the driver thread's, a rebind's new descriptor before the old one goes or a reload's
/// read of the config, and the log file's writer's, the next file before the old one goes. A
/// descriptor the daemon comes to hold beside them is counted here, or the watcher's share takes it.
const DESCRIPTORS_AT_REST: usize = 12;

/// Run the bin against the parsed daemon arguments.
///
/// Loads + validates the config, starts the log, builds what the driver's thread holds and the
/// actors' threads, drives the engine to completion, and runs the shutdown sequence. Returns
/// `ExitCode::SUCCESS` where the daemon stopped as asked and its actuator's thread ended well
/// ([`answer_stop`]); `ExitCode::from(1)` where a step refused the start, a stop nobody asked for,
/// or an actuator that panicked.
pub(crate) fn run(args: DaemonArgs) -> ExitCode {
    match try_run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::from(1),
    }
}

/// [`run`], `Err` where a step refused the start or the way out answers a failure ([`answer_stop`]),
/// having said why: on stderr before the log stands, through it after.
fn try_run(args: DaemonArgs) -> Result<(), ()> {
    let DaemonArgs {
        config,
        socket,
        log: log_args,
        concurrency,
        probe_concurrency,
        no_config_watch,
    } = args;

    // Register signal handlers BEFORE any other production action. `SignalPipe::new` installs
    // `sa_sigaction` for HANDLED_SIGNALS synchronously on construction; any signal arriving in the
    // rest of init is captured by the signal-pipeline's internal pipe and ends the driver's first
    // wait. `eprintln!` (not `tracing::error!`): the subscriber isn't installed yet.
    let signals = signals::register_signal_handlers()
        .map_err(|error| eprintln!("specter: signal-hook init failed: {error}"))?;

    // The config, read before the log stands: its refusal is said on stderr.
    let initial_config =
        Loader::read(&config).map_err(|file| eprintln!("specter: config load failed:\n{file}"))?;

    // `_log_guard` drops last, after the last line, and its drop stops the log file's writer once
    // it has written what was queued.
    let (log_handle, _log_guard) = log::init(log_args, &initial_config.log)
        .map_err(|error| eprintln!("specter: log init failed: {error}"))?;
    // Each block the file holds off, `{}` where none rather than a branch in the format: an operator
    // asking why a watch never runs finds its name in the log.
    let disabled: BTreeSet<_> = initial_config
        .blocks()
        .iter()
        .filter_map(|(name, block)| (!block.enabled).then_some(name))
        .collect();
    tracing::info!(
        level = %log_handle.level(),
        path = log_handle.path().map(|path| tracing::field::display(path.display())),
        watches = initial_config.blocks().len(),
        dynamic = initial_config.dynamic_count(),
        disabled_watches = ?disabled,
        config = %config.display(),
        "specter starting"
    );
    let config_watch = if no_config_watch {
        tracing::info!("auto-reload disabled via --no-config-watch");
        ConfigWatch::Off
    } else {
        ConfigWatch::resolve(&config)
    };
    let loader = Loader::new(config, initial_config, config_watch);

    // Kqueue on macOS / FreeBSD, inotify on Linux. Where a watch holds a descriptor, the watcher
    // keeps to what the rest of the daemon leaves of the open-file limit: what it holds at rest, a
    // walk's a prober worker, a spawn's and the clients'.
    let probe_concurrency = probe_concurrency.unwrap_or_else(specter_sensor::default_concurrency);
    let reserve = DESCRIPTORS_AT_REST
        + probe_concurrency.get() * specter_sensor::WALK_DESCRIPTORS
        + specter_actuator::SPAWN_DESCRIPTORS
        + Hub::DESCRIPTORS;
    let (watcher, descriptors) =
        default_watcher(reserve).map_err(|error| tracing::error!(?error, "watcher init failed"))?;
    match descriptors {
        Some(Descriptors { found, left, share: 0 }) => tracing::warn!(
            found,
            left,
            reserve,
            "the open-file limit leaves the watcher no share: every watch parks"
        ),
        Some(Descriptors { found, left, share }) => {
            tracing::info!(
                found,
                left,
                share,
                "the watcher keeps to its share of the open-file limit"
            );
        }
        None => {}
    }

    // Operator IPC socket — resolve the path policy into the single committed bind path, pre-check
    // its parent directory, recover from a stale prior socket, then bind via atomic-rename + chmod
    // 0600 BEFORE Hub construction (the Hub takes ownership of the listener fd). `resolve` reads
    // `--socket`, then `$SPECTER_SOCK`, then the per-platform convention through one env touchpoint
    // (`resolve::env_os`); its committed path is exactly the head of a client's probe cascade, so
    // daemon and client rendezvous by construction. `precheck_bind_parent` runs first so a missing
    // runtime dir (a system unit without its `RuntimeDirectory`, a bare container) fails with
    // source-tagged, actionable advice rather than a raw bind `ENOENT`. The `unlink_guard` armed
    // here unlinks the socket on graceful shutdown (via explicit `unlink_now` after the driver drops)
    // and on panic (Drop runs unconditionally), so the next boot never trips over our residue.
    let bind = resolve::resolve(socket.as_deref(), resolve::env_os)
        .map_err(|error| {
            tracing::error!(%error, "ipc socket path unresolvable; daemon refusing to start");
        })?
        .into_commit();
    socket::precheck_bind_parent(&bind).map_err(|error| {
        tracing::error!(%error, "ipc socket parent unusable; daemon refusing to start");
    })?;
    socket::remove_stale_socket(&bind.path).map_err(|error| {
        tracing::error!(
            ?error,
            source = bind.source.label(),
            path = %bind.path.display(),
            "ipc socket path unusable; daemon refusing to start",
        );
    })?;
    let (listener, unlink_guard) = socket::bind_socket_atomic(&bind.path).map_err(|error| {
        tracing::error!(
            ?error,
            source = bind.source.label(),
            path = %bind.path.display(),
            "ipc bind_socket_atomic failed",
        );
    })?;
    // The committed path threads on to the driver, for `status`, exactly as bound — the resolved
    // `SocketSource` is a startup-log detail, not state the running daemon carries.
    let socket_path = bind.path;

    // One bundle-pair for the actuator's effects + shutdown legs, and a channel for each actor's
    // answers.
    let (actuator_io, actuator_wiring) = ActuatorIO::pair();
    let reactor =
        Reactor::new().map_err(|error| tracing::error!(?error, "Reactor construction failed"))?;
    let (answer_sink, answers) = reactor.channel();
    let (completion_sink, completions) = reactor.channel();

    let prober = WorkerProber::new(answer_sink, probe_concurrency)
        .map_err(|error| tracing::error!(?error, "prober init failed"))?;

    let actuator_concurrency = concurrency.unwrap_or_else(specter_actuator::default_concurrency);
    let actuator_handle = spawn_actuator_thread(
        actuator_concurrency,
        descriptors.and_then(Descriptors::raised_from),
        actuator_wiring,
        completion_sink,
    )
    .map_err(|error| tracing::error!(?error, "failed to spawn actuator thread"))?;

    // Engine driver — main thread.
    let mut driver = EngineDriver::new(
        loader,
        log_handle,
        signals,
        watcher,
        prober,
        answers,
        actuator_io,
        completions,
        Hub::new(listener),
        socket_path,
        reactor,
    );

    // Run, until a tick stops, and how ([`EngineDriver::run`]). A hard exit leaves from inside it,
    // and nothing below runs.
    let stop = driver.run();
    tracing::info!("engine driver exited");

    // Before the join: where the loop failed nobody has told the actuator to stop, and the close of
    // its channels, which go with the driver, is all that does.
    drop(driver);

    // On a panic anywhere between the bind and here, `unlink_guard`'s own drop does it.
    unlink_guard.unlink_now();

    answer_stop(stop, actuator_handle.join())
}

/// Spawn the actuator thread. Constructs [`SubprocessActuator`] with the resolved concurrency and
/// the open-file limit its commands start with, runs the controller blocking until either
/// `wiring.effects_rx` disconnects or `wiring.shutdown_rx` fires.
///
/// The thread owns `sink`: its drop as the thread ends, cleanly or by a panic's unwind, closes the
/// completions' channel and wakes the driver.
///
/// `wiring.hard_shutdown_done_tx` is the back-channel the actuator pulses after phase 3 SIGKILL
/// fanout; the driver's hard-exit path (running inside the reactor thread) waits on its paired
/// receiver before `process::exit(130)` so the parent never aborts mid-fanout.
///
/// Returns [`io::Error`] on `thread::Builder::spawn` failure, which refuses the start as every other
/// init failure in [`try_run`] does.
fn spawn_actuator_thread(
    concurrency: NonZeroUsize, open_file_limit: Option<usize>, wiring: RunWiring,
    sink: WakingSink<EffectCompletion>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("act-pool".into()).spawn(move || {
        let actuator = SubprocessActuator::new(concurrency, open_file_limit);
        // No `catch_unwind` wrapper: on panic, `run` unwinds, the run's state signals every job still
        // running SIGTERM then SIGKILL as it drops, and the thread exits with the panic payload
        // intact. The caller's `actuator_handle.join()` becomes the load-bearing observation point
        // — its `Err(payload)` arm extracts the panic message for operator logs (see `run`'s
        // teardown).
        actuator.run(wiring, &sink);
    })
}

/// What the daemon's exit says of `stop`, its actuator's thread having ended as `actuator` says:
/// `Ok`, with the closing line, where the stop was asked and the thread ended well; `Err` for any
/// other, each said where it was met, a panic of the actuator's here.
fn answer_stop(stop: Stop, actuator: thread::Result<()>) -> Result<(), ()> {
    match (stop, actuator) {
        (Stop::Asked, Ok(())) => {
            tracing::info!("specter exited cleanly");
            Ok(())
        }
        (_, Err(payload)) => {
            // Its text, where it is a string: the `Box<dyn Any>` it comes in prints as `Any { .. }`.
            let message = payload
                .downcast_ref::<&'static str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("(non-string panic payload)");
            tracing::error!(payload = %message, "actuator thread panicked");
            Err(())
        }
        // No closing line: why it stopped was said where it was met.
        (Stop::Unasked, Ok(())) => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Stop, answer_stop};
    use crate::testkit::MockLog;
    use std::thread;
    use tracing::Level;

    /// A stop asked for, its actuator's thread ended well, answers `Ok`, with the closing line; any
    /// other answers `Err` with none, the actuator's panic said.
    #[test]
    fn only_an_asked_stop_whose_actuator_ended_well_exits_cleanly() {
        let panicked = || -> thread::Result<()> { Err(Box::new("boom")) };
        let said = |level, line: &str| vec![(level, line.to_owned())];
        for (stop, actuator, answer, lines) in [
            (Stop::Asked, Ok(()), Ok(()), said(Level::INFO, "specter exited cleanly")),
            (Stop::Unasked, Ok(()), Err(()), vec![]),
            (Stop::Asked, panicked(), Err(()), said(Level::ERROR, "actuator thread panicked")),
            (Stop::Unasked, panicked(), Err(()), said(Level::ERROR, "actuator thread panicked")),
        ] {
            let log = MockLog::default();
            let answered =
                tracing::subscriber::with_default(log.clone(), || answer_stop(stop, actuator));
            assert_eq!((answered, log.take_lines()), (answer, lines), "{stop:?}");
        }
    }
}
