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
//! 4. **IPC socket bind** — `resolve::resolve` commits the bind path, and [`Socket::bind`] takes it.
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
use crate::driver::{EngineDriver, Hub, Life, Reactor, WakingSink};
use crate::ipc::resolve;
use crate::ipc::socket::Socket;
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
/// actors' threads, drives the engine to completion, and runs the shutdown sequence: 1 where a step
/// refused the start, and else what the daemon's end comes to ([`exit_status`]).
pub(crate) fn run(args: DaemonArgs) -> ExitCode {
    try_run(args).unwrap_or(ExitCode::FAILURE)
}

/// [`run`], `Err` where a step refused the start, having said why: on stderr before the log stands,
/// through it after.
fn try_run(args: DaemonArgs) -> Result<ExitCode, ()> {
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

    // The first of the paths a client tries, so the two meet.
    let candidate = resolve::resolve(socket.as_deref(), resolve::env_os)
        .map_err(|error| tracing::error!("{error}"))?
        .into_commit();
    let socket = Socket::bind(candidate).map_err(|refusal| tracing::error!("{refusal}"))?;

    // What the actuator is told through, and a channel for each actor's answers.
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
    let driver = EngineDriver::new(
        loader,
        log_handle,
        signals,
        watcher,
        prober,
        answers,
        actuator_io,
        completions,
        Hub::new(socket),
        reactor,
    );

    Ok(exit_status(driver.run(), actuator_handle))
}

/// Spawn the actuator thread. Constructs [`SubprocessActuator`] with the resolved concurrency and
/// the open-file limit its commands start with, and runs the controller until it is told to end
/// ([`RunWiring`]).
///
/// The thread owns `sink`: its drop as the thread ends, cleanly or by a panic's unwind, closes the
/// completions' channel and wakes the driver.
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
        // intact, for its join to tell of ([`exit_status`]).
        actuator.run(wiring, &sink);
    })
}

/// The status the daemon exits with, its loop having `ended`: 0 where one termination stopped it,
/// 130 where a second cut that short, and 1 where nobody asked for the end or the actuator's thread
/// panicked.
///
/// How the loop ended is said first: behind the join it would wait for what the actuator still runs.
fn exit_status(ended: io::Result<Life>, actuator: JoinHandle<()>) -> ExitCode {
    match &ended {
        Ok(_) => tracing::info!("engine driver exited"),
        Err(error) => tracing::error!(%error, "engine driver failed"),
    }
    let joined = match ended {
        // What a third termination gives up on: a join would wait for it.
        Ok(Life::Leaving) => Ok(()),
        _ => actuator.join(),
    };
    match (ended, joined) {
        (_, Err(payload)) => {
            // Its text, where it is a string: the `Box<dyn Any>` it comes in prints as `Any { .. }`.
            let message = payload
                .downcast_ref::<&'static str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("(non-string panic payload)");
            tracing::error!(payload = %message, "actuator thread panicked");
            ExitCode::FAILURE
        }
        (Ok(Life::Stopping), Ok(())) => {
            tracing::info!("specter exited cleanly");
            ExitCode::SUCCESS
        }
        // As a shell tells of a command that a SIGINT ended.
        (Ok(Life::Killing | Life::Leaving), Ok(())) => ExitCode::from(130),
        (Ok(Life::Running), Ok(())) => {
            tracing::error!("the actuator ended unasked");
            ExitCode::FAILURE
        }
        (Err(_), Ok(())) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::{Life, exit_status};
    use crate::testkit::MockLog;
    use std::io;
    use std::process::ExitCode;
    use std::thread;
    use tracing::Level;

    /// Each end of the loop has its status, and its lines: how the loop ended, then what became of
    /// the actuator, a panic of its thread whatever the loop's end. A third termination's joins
    /// nobody: here a thread that never ends.
    #[test]
    fn each_end_of_the_loop_has_its_status_and_its_line() {
        let ends: fn() = || {};
        let panics: fn() = || panic!("boom");
        let hangs: fn() = || {
            loop {
                thread::park();
            }
        };
        let failed = || Err(io::Error::other("watcher drain failed: unreadable"));
        let cut_short = ExitCode::from(130);
        let exited = (Level::INFO, "engine driver exited");
        let broke = (Level::ERROR, "engine driver failed");
        let panicked = (Level::ERROR, "actuator thread panicked");
        for (ended, actuator, status, said) in [
            (
                Ok(Life::Stopping),
                ends,
                ExitCode::SUCCESS,
                &[exited, (Level::INFO, "specter exited cleanly")][..],
            ),
            (Ok(Life::Killing), ends, cut_short, &[exited]),
            (Ok(Life::Leaving), hangs, cut_short, &[exited]),
            (
                Ok(Life::Running),
                ends,
                ExitCode::FAILURE,
                &[exited, (Level::ERROR, "the actuator ended unasked")],
            ),
            (failed(), ends, ExitCode::FAILURE, &[broke]),
            (Ok(Life::Running), panics, ExitCode::FAILURE, &[exited, panicked]),
            (Ok(Life::Stopping), panics, ExitCode::FAILURE, &[exited, panicked]),
            (Ok(Life::Killing), panics, ExitCode::FAILURE, &[exited, panicked]),
            (failed(), panics, ExitCode::FAILURE, &[broke, panicked]),
        ] {
            let end = format!("{ended:?}");
            let log = MockLog::default();
            let exits = tracing::subscriber::with_default(log.clone(), || {
                exit_status(ended, thread::spawn(actuator))
            });
            let lines = log.take_lines();
            let lines: Vec<_> = lines.iter().map(|(level, line)| (*level, line.as_str())).collect();
            assert_eq!((exits, &*lines), (status, said), "{end}");
        }
    }
}
