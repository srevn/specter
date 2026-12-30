//! The daemon around its main thread's loop ([`EngineDriver`]): its start, from its arguments to a
//! driver that runs or to why it was refused, and its end, from how the loop ended to an exit status.

use crate::actuator::ActuatorThread;
use crate::driver::{DaemonExit, EngineDriver, Hub, Reactor};
use crate::ipc::resolve;
use crate::ipc::socket::Socket;
use crate::loader::{ConfigWatch, Loader};
use crate::log::{self, LogHandle};
use crate::signals::SignalPipe;
use specter_config::DaemonArgs;
use specter_sensor::{Descriptors, WorkerProber, default_watcher};
use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::ExitCode;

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

    let mut driver =
        start(signals, loader, log_handle, socket.as_deref(), concurrency, probe_concurrency)
            .inspect_err(|refusal| {
                // For whoever reads the file later: `run` says it to whoever started the daemon.
                if log_guard.is_file() {
                    tracing::error!("{refusal}");
                }
            })?;
    // Said ahead of the driver's drop, which waits for what the actuator still runs.
    Ok(exit_status(driver.run()))
}

/// Build what the driver's thread holds and start its actors' threads; or why not, in a sentence. A
/// refusal leaves nothing behind it: the socket's file goes with the socket.
fn start(
    signals: SignalPipe, loader: Loader, log_handle: LogHandle, socket: Option<&Path>,
    concurrency: Option<NonZeroUsize>, probe_concurrency: Option<NonZeroUsize>,
) -> Result<EngineDriver, String> {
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
    let actuator = ActuatorThread::start(
        concurrency.unwrap_or_else(specter_actuator::default_concurrency),
        descriptors.and_then(Descriptors::raised_from),
        completion_sink,
    )
    .map_err(|error| format!("cannot start a thread: {error}"))?;

    Ok(EngineDriver::new(
        loader,
        log_handle,
        signals,
        watcher,
        prober,
        answers,
        actuator,
        completions,
        socket,
        reactor,
    ))
}

/// The status the daemon exits with, its loop having `ended`: 0 where one termination stopped it,
/// 130 where a second cut that short, and 1 where the loop failed.
fn exit_status(ended: io::Result<DaemonExit>) -> ExitCode {
    match ended {
        Ok(DaemonExit::Stopping) => {
            tracing::info!("engine driver exited");
            tracing::info!("specter exited cleanly");
            ExitCode::SUCCESS
        }
        Ok(DaemonExit::Killing | DaemonExit::Leaving) => {
            tracing::info!("engine driver exited");
            // As a shell tells of a command that a SIGINT ended.
            ExitCode::from(130)
        }
        Err(error) => {
            tracing::error!(%error, "engine driver failed");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DaemonExit, exit_status};
    use crate::testkit::MockLog;
    use std::io;
    use std::process::ExitCode;
    use tracing::Level;

    /// Each end of the loop has its status, and its lines.
    #[test]
    fn each_end_of_the_loop_has_its_status_and_its_lines() {
        let exited = (Level::INFO, "engine driver exited");
        for (ended, status, said) in [
            (
                Ok(DaemonExit::Stopping),
                ExitCode::SUCCESS,
                &[exited, (Level::INFO, "specter exited cleanly")][..],
            ),
            (Ok(DaemonExit::Killing), ExitCode::from(130), &[exited]),
            (Ok(DaemonExit::Leaving), ExitCode::from(130), &[exited]),
            (
                Err(io::Error::other("watcher drain failed: unreadable")),
                ExitCode::FAILURE,
                &[(Level::ERROR, "engine driver failed")],
            ),
        ] {
            let end = format!("{ended:?}");
            let log = MockLog::default();
            let exits = tracing::subscriber::with_default(log.clone(), || exit_status(ended));
            let lines = log.take_lines();
            let lines: Vec<_> = lines.iter().map(|(level, line)| (*level, line.as_str())).collect();
            assert_eq!((exits, &*lines), (status, said), "{end}");
        }
    }
}
