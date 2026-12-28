//! The reload pipeline — until a stop has begun, the config file read again, and refused whole or
//! taken, what came of it said, the engine then stepped to the watches it wants, whatever asked for
//! it: a SIGHUP, `specter reload` or a run of the config file's own watch. After either of the first
//! two, which an operator asks for, each watch looks down its path again.

use super::EngineDriver;
use crate::loader::{Loader, RefusedFile};
use specter_core::{Diagnostic, Line, ReloadTrigger};
use specter_engine::{Input, Moment};
use specter_sensor::{FsWatcher, Prober};

/// Why a reload took no file.
#[derive(Debug)]
pub(super) enum ReloadRefusal<'a> {
    /// A stop has begun: the file is not read.
    ShuttingDown,
    /// The loader refused the file, unreadable, not TOML, or invalid, and keeps it.
    Config(&'a RefusedFile),
}

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Read the config file again, and step the engine to the watches it wants; then, where an
    /// operator asked for the reload, have each look down its path again ([`Input::LookAgain`]).
    /// `Ok` once the loader took the file, an unchanged one too, counted under `trigger`; `Err` where
    /// the reload takes nothing, said here, the running config kept.
    pub(super) fn reload(
        &mut self, trigger: ReloadTrigger, now: Moment,
    ) -> Result<(), ReloadRefusal<'_>> {
        // First, whatever the file holds and whether or not a stop has begun: a logrotate's reopen
        // waits on neither.
        self.log_handle.reopen_file();

        // A watch attached from here would never be read: no walk's answer is taken any more.
        if self.is_stopping() {
            tracing::info!("config reload refused; shutting down");
            return Err(ReloadRefusal::ShuttingDown);
        }

        let new_config = match Loader::read(self.loader.path()) {
            Ok(config) => config,
            Err(file) => {
                let lines: Vec<_> = file
                    .refusals
                    .iter()
                    .map(|refusal| Line {
                        watch: None,
                        diagnostic: Diagnostic::ConfigRefused(refusal.clone()),
                    })
                    .collect();
                self.forward_lines(&lines, now.wall);
                return Err(ReloadRefusal::Config(self.loader.refuse(file, now.wall)));
            }
        };

        // The log first: the level the file asks for governs what the loader says of the rest.
        self.log_handle.take(&new_config.log);
        self.loader.take(new_config, trigger, now.wall);
        // Before the watches are stepped: it stands over the lines of what the file moves.
        self.forward_lines(
            &[Line { watch: None, diagnostic: Diagnostic::ConfigTaken { via: trigger } }],
            now.wall,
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
