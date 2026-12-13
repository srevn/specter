//! The reload pipeline — the config file read again, and refused whole or taken, the engine then
//! stepped to the watches it wants, whatever asked for it: a SIGHUP, `specter reload`, the
//! auto-reload's settled edit, or the startup's check that the file did not move while the daemon
//! came up.

use super::EngineDriver;
use crate::ipc::protocol::ReloadTrigger;
use specter_config::{Config, ConfigError, FileMetadata, LogConfig};
use specter_sensor::FsWatcher;
use std::ops::ControlFlow;
use std::time::Instant;

impl<W: FsWatcher> EngineDriver<W> {
    /// The auto-reload's settled edit: once the config's pulses have been quiet past
    /// `config_settle_until`, reload where the file's lstat moved
    /// ([`Self::config_metadata_differs`]). A sibling's write pulses the watcher on the config's
    /// directory and moves nothing, so the filter skips its parse. A refused file is said by the
    /// log alone: nothing asked that could be answered.
    ///
    /// `pub(super)` so the driver's tests pass a synthetic `now` across the window; `tick` passes
    /// `Instant::now()`. `Break` is [`Self::reload`]'s.
    pub(super) fn apply_config_settle_expiry(&mut self, now: Instant) -> ControlFlow<()> {
        let Some(deadline) = self.config_settle_until else {
            return ControlFlow::Continue(());
        };
        if now < deadline {
            return ControlFlow::Continue(());
        }
        self.config_settle_until = None;
        if self.config_metadata_differs() {
            self.reload(ReloadTrigger::Auto, now).unwrap_or(ControlFlow::Continue(()))
        } else {
            ControlFlow::Continue(())
        }
    }

    /// Cheap (one syscall) lstat-vs-stored-metadata compare. Returns `true` if the on-disk file's
    /// [`FileMetadata`] differs from `loader.config_metadata`, **or** if the lstat itself fails.
    ///
    /// Treating an lstat error as "changed" is a defensive choice with two desirable properties:
    ///
    /// 1. **Recovery semantics.** An ENOENT / EACCES that recovers (operator un-deletes / chmods 644)
    ///    flips the lstat from `Err` to `Ok`, which is structurally a transition — `reload` runs on
    ///    the next pulse and either succeeds (rotation) or fails again (parse-fail; metadata NOT
    ///    rotated; retry on next pulse).
    /// 2. **Fail-stable.** If the file is permanently unreachable, the next pulse fires a parse
    ///    attempt that logs and returns early. `loader.config_metadata` is preserved across
    ///    parse-fails, so the next pulse repeats — but we do not loop on our own
    ///    (`config_settle_until` is consumed regardless), so the error is paced by external pulse
    ///    rate, not internal spinning.
    fn config_metadata_differs(&self) -> bool {
        match FileMetadata::from_path(&self.config_path) {
            Ok(m) => m != self.loader.config_metadata(),
            Err(_) => true,
        }
    }

    /// Read the config file again, and step the engine to the watches it wants: `Err` where the
    /// loader refuses it — unreadable, not TOML, or invalid — logged here, the running config kept;
    /// `Ok` once the loader took it, an unchanged file too, counted under `trigger`.
    ///
    /// `Break` is a shutdown the step's `forward` met; the reads the step armed are drained before
    /// it returns, so a caller may drop the driver on it.
    pub(crate) fn reload(
        &mut self, trigger: ReloadTrigger, now: Instant,
    ) -> Result<ControlFlow<()>, ConfigError> {
        // A SIGHUP or `specter reload` takes the edit the auto-reload's window would have taken; a
        // deadline left armed would apply it again, or race an edit made inside the window.
        self.config_settle_until = None;

        // First, whatever the file holds: a logrotate's reopen does not wait on a config that parses.
        self.log_handle.reopen_file();

        let (new_config, new_metadata) = match Config::from_path_with_metadata(&self.config_path) {
            Ok(read) => read,
            Err(refusal) => {
                tracing::error!(
                    error = %refusal,
                    path = %self.config_path.display(),
                    "config reload failed; keeping running config",
                );
                // The refused file's lstat, where it has one, so a fix of it reads as a change to
                // the auto-reload (`Loader::rotate_metadata_only`); where it has none, the filter
                // takes the failed lstat itself as a change.
                if let Ok(post_fail_metadata) = FileMetadata::from_path(&self.config_path) {
                    self.loader.rotate_metadata_only(post_fail_metadata);
                }
                return Err(refusal);
            }
        };

        // Taken and counted before the step, whatever the step then meets.
        self.driver_state.record_reload(trigger);
        let applied_log = self.apply_log_reload(&new_config);
        self.loader.rotate_apply(new_config, applied_log, new_metadata);
        let config = self.loader.current_config();
        tracing::info!(
            watches = config.watches().len() + config.disabled().len(),
            discovery = config.dynamic_count(),
            disabled_watches = ?config.disabled(),
            "config reload applied",
        );

        let outcome = self.step_watches(now);
        // A caller outside the tick drops the driver on `Break` (the start's check, `app::try_run`),
        // where a read the step armed would trip its probe slot: the reads are drained here. A tick
        // drains again on the `Break` it is handed, over none.
        if outcome.is_break() {
            let _ = self.begin_shutdown();
        }

        Ok(outcome)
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
