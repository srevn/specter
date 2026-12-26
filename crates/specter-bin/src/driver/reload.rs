//! The reload pipeline — until a stop has begun, the config file read again, and refused whole or
//! taken, the engine then stepped to the watches it wants, whatever asked for it: a SIGHUP, `specter
//! reload` or a run of the config file's own watch. After either of the first two, which an operator
//! asks for, each watch looks down its path again.

use super::EngineDriver;
use crate::ipc::protocol::ReloadTrigger;
use crate::loader::Loader;
use specter_config::ConfigError;
use specter_engine::Input;
use specter_sensor::{FsWatcher, Prober};
use std::time::Instant;

/// Why a reload took no file.
#[derive(Debug)]
pub(super) enum ReloadRefusal {
    /// A stop has begun: the file is not read.
    ShuttingDown,
    /// The loader refused the file: unreadable, not TOML, or invalid.
    Config(ConfigError),
}

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Read the config file again, and step the engine to the watches it wants; then, where an
    /// operator asked for the reload, have each look down its path again ([`Input::LookAgain`]).
    /// `Ok` once the loader took the file, an unchanged one too, counted under `trigger`; `Err` where
    /// the reload takes nothing, said here, the running config kept.
    pub(super) fn reload(
        &mut self, trigger: ReloadTrigger, now: Instant,
    ) -> Result<(), ReloadRefusal> {
        // First, whatever the file holds and whether or not a stop has begun: a logrotate's reopen
        // waits on neither.
        self.log_handle.reopen_file();

        // A watch attached from here would never be read: no walk's answer is taken any more.
        if self.first_termination.is_some() {
            tracing::info!("config reload refused; shutting down");
            return Err(ReloadRefusal::ShuttingDown);
        }

        let new_config = Loader::read(self.loader.path()).map_err(|refusal| {
            tracing::error!(
                error = %refusal,
                path = %self.loader.path().display(),
                "config reload failed; keeping running config",
            );
            ReloadRefusal::Config(refusal)
        })?;

        self.driver_state.record_reload(trigger);
        // The log first: the level the file asks for governs what the loader says of the rest.
        self.log_handle.take(&new_config.log);
        self.loader.take(new_config);
        let config = self.loader.current_config();
        tracing::info!(
            watches = config.watches().len() + config.disabled().len(),
            discovery = config.dynamic_count(),
            disabled_watches = ?config.disabled(),
            "config reload applied",
        );

        self.step_watches(now);
        match trigger {
            // Last: a look at a path on a share whose server is gone holds the daemon, and by now a
            // watch the file no longer names is let go.
            ReloadTrigger::Sighup | ReloadTrigger::Ipc => self.step(Input::LookAgain, now),
            // An edit asks that the file be taken, and runs no watch it leaves as it was. Nor may
            // the file itself be asked for: its own watch awaits this very run, and a save found
            // then would be folded as that run's.
            ReloadTrigger::Auto => {}
        }
        Ok(())
    }
}
