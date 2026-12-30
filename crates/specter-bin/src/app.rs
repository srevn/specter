//! The daemon around its thread's loop ([`EngineDriver`]): its start, from its arguments to a driver
//! that runs or to why it was refused, and its end, from how the loop ended to an exit status.

use crate::actuator::ActuatorIO;
use crate::driver::{EngineDriver, Hub, Life, Reactor};
use crate::ipc::resolve;
use crate::ipc::socket::Socket;
use crate::loader::{ConfigWatch, Loader};
use crate::log::{self, LogHandle};
use crate::signals::SignalPipe;
use specter_actuator::SubprocessActuator;
use specter_config::DaemonArgs;
use specter_sensor::{Descriptors, WorkerProber, default_watcher};
use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::ExitCode;
use std::thread::{self, JoinHandle};

/// What the daemon holds beside its watches, the config file's own among them, its walks, its spawn
/// and its clients: its stdio, its log, its socket, its signal pipe's two ends, its poll and the
/// waker, and the watcher's queue — ten at most — and two it opens for a moment, which can meet in
/// a reload: the driver thread's, a rebind's new descriptor before the old one goes or a reload's
/// read of the config, and the log file's writer's, the next file before the old one goes. A
/// descriptor the daemon comes to hold beside them is counted here, or the watcher's share takes it.
const DESCRIPTORS_AT_REST: usize = 12;

/// Run the daemon `args` ask for, to its exit status. A start that is refused exits 1, and says why
/// on stderr, where it was asked for, wherever its log goes.
pub(crate) fn run(args: DaemonArgs) -> ExitCode {
    try_run(args).unwrap_or_else(|refusal| {
        eprintln!("specter: {refusal}");
        ExitCode::FAILURE
    })
}

/// [`run`], or why the start was refused, in a sentence.
fn try_run(args: DaemonArgs) -> Result<ExitCode, String> {
    let DaemonArgs {
        config: config_path,
        socket,
        log: log_args,
        concurrency,
        probe_concurrency,
        no_config_watch,
    } = args;

    // Before anything else: a SIGHUP that met no handler would end the daemon it asks to reload,
    // and a thread started ahead of this would keep the signals that the daemon's parent blocked.
    let signals = SignalPipe::new().map_err(|error| format!("cannot catch signals: {error}"))?;
    let config =
        Loader::read(&config_path).map_err(|file| format!("config load failed:\n{file}"))?;
    // The guard stands past the last line, and past a refusal told below: as it drops, a log file's
    // writer writes what is queued.
    let (log_handle, log_guard) =
        log::init(log_args, &config.log).map_err(|error| error.to_string())?;

    // Each block the file holds off, `{}` where none rather than a branch in the format: an operator
    // asking why a watch never runs finds its name in the log.
    let disabled: BTreeSet<_> = config
        .blocks()
        .iter()
        .filter_map(|(name, block)| (!block.enabled).then_some(name))
        .collect();
    tracing::info!(
        level = %log_handle.level(),
        path = log_handle.path().map(|path| tracing::field::display(path.display())),
        watches = config.blocks().len(),
        dynamic = config.dynamic_count(),
        disabled_watches = ?disabled,
        config = %config_path.display(),
        "specter starting"
    );
    // Once the log stands, for it says what the disk refuses of a path.
    let config_watch = if no_config_watch {
        tracing::info!("auto-reload disabled via --no-config-watch");
        ConfigWatch::Off
    } else {
        ConfigWatch::resolve(&config_path)
    };
    let loader = Loader::new(config_path, config, config_watch);

    let (driver, actuator) =
        start(signals, loader, log_handle, socket.as_deref(), concurrency, probe_concurrency)
            .inspect_err(|refusal| {
                // For whoever reads the file later: `run` says it to whoever started the daemon.
                if log_guard.is_file() {
                    tracing::error!("{refusal}");
                }
            })?;
    Ok(exit_status(driver.run(), actuator))
}

/// Build what the driver's thread holds and start its actors' threads, the actuator's handed back
/// beside the driver; or why not, in a sentence. A refusal leaves nothing behind it: the socket's
/// file goes with the socket.
fn start(
    signals: SignalPipe, loader: Loader, log_handle: LogHandle, socket: Option<&Path>,
    concurrency: Option<NonZeroUsize>, probe_concurrency: Option<NonZeroUsize>,
) -> Result<(EngineDriver, JoinHandle<()>), String> {
    // Where a watch holds a descriptor, the watcher keeps to what the rest of the daemon leaves of
    // the open-file limit: what it holds at rest, a walk's a prober worker, a spawn's and the
    // clients'.
    let probe_concurrency = probe_concurrency.unwrap_or_else(specter_sensor::default_concurrency);
    let reserve = DESCRIPTORS_AT_REST
        + probe_concurrency.get() * specter_sensor::WALK_DESCRIPTORS
        + specter_actuator::SPAWN_DESCRIPTORS
        + Hub::DESCRIPTORS;
    let (watcher, descriptors) = default_watcher(reserve)
        .map_err(|error| format!("cannot watch the filesystem: {error}"))?;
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

    let socket = Socket::bind(resolve::resolve(socket)?.into_first())?;

    let reactor = Reactor::new().map_err(|error| format!("cannot wait for events: {error}"))?;
    let (answer_sink, answers) = reactor.channel();
    let (completion_sink, completions) = reactor.channel();
    let prober = WorkerProber::new(answer_sink, probe_concurrency)
        .map_err(|error| format!("cannot start a thread: {error}"))?;
    let (actuator_io, wiring) = ActuatorIO::pair();
    let actuator = SubprocessActuator::new(
        concurrency.unwrap_or_else(specter_actuator::default_concurrency),
        descriptors.and_then(Descriptors::raised_from),
    );
    let actuator = thread::Builder::new()
        .name("act-pool".into())
        // The sink is the thread's: its drop as the thread ends, by a panic's unwind too, closes
        // the completions' channel and wakes the driver.
        .spawn(move || actuator.run(wiring, &completion_sink))
        .map_err(|error| format!("cannot start a thread: {error}"))?;

    let driver = EngineDriver::new(
        loader,
        log_handle,
        signals,
        watcher,
        prober,
        answers,
        actuator_io,
        completions,
        socket,
        reactor,
    );
    Ok((driver, actuator))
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
        // A breach: the pool returns once told to, or once its driver has gone.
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
