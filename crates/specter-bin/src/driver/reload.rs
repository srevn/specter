//! The reload pipeline — until a stop has begun, the config file read again, and refused whole or
//! taken, the engine then stepped to the watches it wants, whatever asked for it: a SIGHUP, `specter
//! reload` or a run of the config file's own watch.

use super::EngineDriver;
use crate::ipc::protocol::ReloadTrigger;
use crate::loader::Loader;
use specter_config::{Config, ConfigError, LogConfig};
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
    /// Read the config file again, and step the engine to the watches it wants: `Ok` once the loader
    /// took the file, an unchanged one too, counted under `trigger`; `Err` where the reload takes
    /// nothing, said here, the running config kept.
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
        let applied_log = self.apply_log_reload(&new_config);
        self.loader.take(new_config, applied_log);
        let config = self.loader.current_config();
        tracing::info!(
            watches = config.watches().len() + config.disabled().len(),
            discovery = config.dynamic_count(),
            disabled_watches = ?config.disabled(),
            "config reload applied",
        );

        self.step_watches(now);
        Ok(())
    }

    /// Resolve `new_config.log` with CLI overrides re-applied (CLI wins, matching startup precedence)
    /// and apply per-field against the running runtime state. Returns the *actually-applied*
    /// [`LogConfig`] — the shape that rotates into [`crate::loader::Loader::current_log`].
    ///
    /// Per-field discipline — level and destination dispatch independently, no enum intermediate:
    ///
    /// - **level** — hot-reloadable. When the request differs from runtime, `log_handle.set_level`
    ///   sets it, and the applied level is the requested one.
    /// - **destination / path** — NOT hot-reloadable. When the request differs from runtime, logs
    ///   an `error!` instructing the operator to restart. The applied destination / path are always
    ///   the running values; the log does not move.
    ///
    /// On `merge_cli` validation failure (operator typo, missing `path` under `destination =
    /// "file"`), logs the issue and returns the running log unchanged — the watch-side reload can
    /// still proceed independently. `merge_cli` surfaces a bare [`specter_config::ValidationIssue`];
    /// the structured `issue` field renders the issue's `Display` directly (`<field>: <detail>
    /// (<kind>)`), without the `<inline>: N validation error(s)` envelope the
    /// [`specter_config::ConfigError::Validate`] shape would impose on a CLI-merge failure.
    ///
    /// The applied-state framing closes a phantom-warning class: because the rotated `current_log`
    /// carries the running shape, a destination flip-back compares runtime-vs-runtime on the next
    /// reload and reports no change — instead of comparing requested-vs-running and re-firing
    /// "restart to apply" on every flip. The trade-off is that a *sustained* mismatch (operator
    /// requests a new destination and leaves it that way) re-fires the warning on every reload until
    /// restart — accepted because the warning is correct on every firing and reload frequency is
    /// operator-bounded.
    fn apply_log_reload(&self, new_config: &Config) -> LogConfig {
        let requested = match new_config.log.clone().merge_cli(
            self.cli_log_overrides.level,
            self.cli_log_overrides.destination,
            self.cli_log_overrides.path.as_deref(),
        ) {
            Ok(r) => r,
            Err(issue) => {
                tracing::error!(
                    %issue,
                    "log reload failed; keeping running log config",
                );
                return self.loader.current_log().clone();
            }
        };

        let running = self.loader.current_log();

        if requested.level != running.level {
            self.log_handle.set_level(requested.level);
            tracing::info!(new_level = ?requested.level, "log level updated");
        }

        if requested.destination != running.destination || requested.path != running.path {
            tracing::error!(
                new_destination = ?requested.destination,
                new_path = ?requested.path.as_ref().map(|p| p.display().to_string()),
                "log destination / path change is not hot-reloadable; \
                 restart specter to apply",
            );
        }

        LogConfig { level: requested.level, ..running.clone() }
    }
}
