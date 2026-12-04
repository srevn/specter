//! The reload pipeline — the config file read again, refused whole or applied as a diff, whatever
//! asked for it: a SIGHUP, `specter reload`, the auto-reload's settled edit, or the startup's check
//! that the file did not move while the daemon came up.

use super::EngineDriver;
use super::state::ReloadTrigger;
use specter_config::{Config, ConfigError, FileMeta, LogConfig};
use specter_core::Input;
use specter_sensor::FsWatcher;
use std::ops::ControlFlow;
use std::time::Instant;

impl<W: FsWatcher> EngineDriver<W> {
    /// The auto-reload's settled edit: once the config's pulses have been quiet past
    /// `config_settle_until`, reload where the file's lstat moved ([`Self::config_meta_changed`]).
    /// A sibling's write pulses the watcher on the config's directory and moves nothing, so the
    /// filter skips its parse. A refused file is said by the log alone: nothing asked that could be
    /// answered.
    ///
    /// `pub(super)` so the driver's tests pass a synthetic `now` across the window; `tick` passes
    /// `Instant::now()`. `Break` is [`Self::dispatch_reload`]'s.
    pub(super) fn apply_config_settle_expiry(&mut self, now: Instant) -> ControlFlow<()> {
        let Some(deadline) = self.config_settle_until else {
            return ControlFlow::Continue(());
        };
        if now < deadline {
            return ControlFlow::Continue(());
        }
        self.config_settle_until = None;
        if self.config_meta_changed() {
            self.dispatch_reload(ReloadTrigger::AutoReload, now)
                .unwrap_or(ControlFlow::Continue(()))
        } else {
            ControlFlow::Continue(())
        }
    }

    /// Cheap (one syscall) lstat-vs-stored-meta compare. Returns `true` if the on-disk file's
    /// [`FileMeta`] differs from `loader.config_meta`, **or** if the lstat itself fails.
    ///
    /// Treating an lstat error as "changed" is a defensive choice with two desirable properties:
    ///
    /// 1. **Recovery semantics.** An ENOENT / EACCES that recovers (operator un-deletes / chmods 644)
    ///    flips the lstat from `Err` to `Ok`, which is structurally a transition — dispatch_reload
    ///    runs on the next pulse and either succeeds (rotation) or fails again (parse-fail; meta
    ///    NOT rotated; retry on next pulse).
    /// 2. **Fail-stable.** If the file is permanently unreachable, the next pulse fires a parse
    ///    attempt that logs and returns early. `loader.config_meta` is preserved across parse-fails,
    ///    so the next pulse repeats — but we do not loop on our own (`config_settle_until` is
    ///    consumed regardless), so the error is paced by external pulse rate, not internal spinning.
    fn config_meta_changed(&self) -> bool {
        match FileMeta::from_path(&self.config_path) {
            Ok(m) => m != self.loader.config_meta(),
            Err(_) => true,
        }
    }

    /// Read the config file again and apply what moved: `Err` where the loader refuses it —
    /// unreadable, not TOML, or invalid — logged here, the running config kept; `Ok` once the loader
    /// took it, an unchanged file too, counted under `trigger`. `Ok` says the loader took the file,
    /// not that the engine attached each watch it names: a request the engine refuses says so on
    /// its own line, and the config crate lowers none it would refuse.
    ///
    /// `Break` is a shutdown the apply's `forward` met; the probes the apply armed are drained before
    /// it returns, so a caller may drop the driver on it.
    pub(crate) fn dispatch_reload(
        &mut self, trigger: ReloadTrigger, now: Instant,
    ) -> Result<ControlFlow<()>, ConfigError> {
        // A SIGHUP or `specter reload` takes the edit the auto-reload's window would have taken; a
        // deadline left armed would apply it again, or race an edit made inside the window.
        self.config_settle_until = None;

        // First, whatever the file holds: a logrotate's reopen does not wait on a config that parses.
        self.reopen_log_file();

        let (new_config, new_meta) = match Config::from_path_with_meta(&self.config_path) {
            Ok(read) => read,
            Err(refusal) => {
                tracing::error!(
                    error = %refusal,
                    path = %self.config_path.display(),
                    "config reload failed; keeping running config",
                );
                // The refused file's lstat, where it has one, so a fix of it reads as a change to
                // the auto-reload (`Loader::rotate_meta_only`); where it has none, the filter takes
                // the failed lstat itself as a change.
                if let Ok(post_fail_meta) = FileMeta::from_path(&self.config_path) {
                    self.loader.rotate_meta_only(post_fail_meta);
                }
                return Err(refusal);
            }
        };

        // Counted whatever the apply then meets: the loader took the file, an unchanged one too,
        // and rotates below even where the apply's `forward` meets a shutdown.
        self.driver_state.record_reload(trigger);

        let applied_log = self.apply_log_reload(&new_config);

        // Filter the diff against `disabled_runtime` BEFORE the engine sees it: any attach /
        // re-attach / re-bind / detach for a runtime-disabled Sub is dropped so the engine stays
        // consistent with the operator's "off" preference across the apply.
        let diff = self.compute_watch_diff(&new_config);
        let outcome = if diff.is_empty() {
            tracing::info!("config reload: no watch changes");
            ControlFlow::Continue(())
        } else {
            // The two modified counts apart, so triage sees at a glance whether a reload tore
            // Profiles down (identity) or only rebound a Sub's fields in place (params).
            tracing::info!(
                added = diff.added.len(),
                removed = diff.removed.len(),
                modified_identity = diff.modified_identity.len(),
                modified_params = diff.modified_params.len(),
                "config reload applied",
            );
            self.step(Input::ConfigDiff(diff), now)
        };

        self.loader.rotate_apply(new_config, applied_log, new_meta);

        // Prune `disabled_runtime` AFTER the loader rotation so the helper reads the freshly-applied
        // TOML. The prune runs on every successful parse (both empty-diff and apply-diff branches
        // converge here) — an edit that removes a runtime-disabled entry must clear the override on
        // the same pulse, even when no other diff bits moved.
        self.prune_disabled_runtime_against_current_config();

        // Cancel-first probe drain on `Break`, symmetric with `run_initial_attach`'s internal drain.
        // The apply-branch `engine.step` may have transitioned freshly-added Subs to Seed-Verifying
        // with armed `ProbeSlot`s; on a `Break` from `forward` the engine retains those probes.
        // Without this drain a caller that does not loop back through `tick` (the boot-time call
        // from `App::run`) would drop the driver with armed probes and trip `ProbeSlot::drop`'s
        // linear-edge tripwire. The drain is idempotent — tick-layer callers also call
        // `begin_shutdown` on the propagated `Break`, and the second pass iterates over an empty
        // in-flight set.
        if outcome.is_break() {
            let _ = self.begin_shutdown();
        }

        Ok(outcome)
    }

    /// Re-open the log file destination so `logrotate`'s `copytruncate` / move-then-create rotation
    /// cycles pick up a freshly-opened path without a daemon restart. Errors land at `warn!` — the
    /// rotator may have raced us to the path, in which case the existing fd is still usable.
    fn reopen_log_file(&self) {
        if let Err(e) = self.obs_handle.reopen_file() {
            tracing::warn!(
                error = ?e,
                path = ?self.obs_handle.file_path().map(|p| p.display().to_string()),
                "log file reopen failed; keeping existing fd",
            );
        }
    }

    /// Resolve `new_config.log` with CLI overrides re-applied (CLI wins, matching startup precedence)
    /// and apply per-field against the running runtime state. Returns the *actually-applied*
    /// [`LogConfig`] — the shape that rotates into [`crate::loader::Loader::current_log`].
    ///
    /// Per-field discipline — level and destination dispatch independently, no enum intermediate:
    ///
    /// - **level** — hot-reloadable. When the request differs from runtime, calls
    ///   `obs_handle.set_level`. On `Ok` the applied level is the new one; on `Err` it falls back
    ///   to the running value (with an `error!` log).
    /// - **destination / path** — NOT hot-reloadable. When the request differs from runtime, logs
    ///   an `error!` instructing the operator to restart. The applied destination / path are always
    ///   the running values; the appender does not move.
    ///
    /// On `merge_cli` validation failure (operator typo, missing `path` under `destination =
    /// "file"`), logs the issue and returns the running log unchanged — the watch-side reload can
    /// still proceed independently. `merge_cli` surfaces a bare [`specter_config::ValidationIssue`];
    /// the structured `error` field renders the issue's `Display` directly (`<field>: <detail>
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
                    issue = %issue,
                    "log reload failed; keeping running log config",
                );
                return self.loader.current_log().clone();
            }
        };

        let running = self.loader.current_log();

        let applied_level = if requested.level == running.level {
            running.level
        } else {
            match self.obs_handle.set_level(requested.level) {
                Ok(()) => {
                    tracing::info!(
                        new_level = ?requested.level,
                        "log level updated via SIGHUP",
                    );
                    requested.level
                }
                Err(e) => {
                    tracing::error!(
                        error = ?e,
                        "log level reload failed; keeping prior level",
                    );
                    running.level
                }
            }
        };

        if requested.destination != running.destination || requested.path != running.path {
            tracing::error!(
                new_destination = ?requested.destination,
                new_path = ?requested.path.as_ref().map(|p| p.display().to_string()),
                "log destination / path change is not hot-reloadable; \
                 restart specter to apply",
            );
        }

        LogConfig {
            level: applied_level,
            destination: running.destination,
            path: running.path.clone(),
        }
    }

    /// Compute the name-keyed diff between the running and freshly-parsed config, then strip every
    /// bucket of any Sub whose name lives in [`Self::disabled_runtime`].
    ///
    /// The unfiltered diff is the raw `specter_config::diff` output; the filter is the negative side
    /// of the `disabled_runtime ↔ engine` invariant — an attach / re-attach / re-bind / detach for
    /// a runtime-disabled Sub would re-introduce or churn the engine on a Sub the operator has
    /// disabled. The four buckets (`added`, `removed`, `modified_identity`, `modified_params`) are
    /// name-disjoint by construction, so retaining by name on each is exhaustive. Discovery templates
    /// are ordinary operator-named Subs here, so the runtime-disable override covers them uniformly.
    pub(super) fn compute_watch_diff(&self, new_config: &Config) -> specter_core::SubRegistryDiff {
        let mut diff = specter_config::diff(self.loader.current_config(), new_config);
        let disabled = &self.disabled_runtime;
        diff.added.retain(|r| !disabled.contains(r.name.as_str()));
        diff.modified_identity.retain(|r| !disabled.contains(r.name.as_str()));
        diff.modified_params.retain(|r| !disabled.contains(r.name.as_str()));
        diff.removed.retain(|n| !disabled.contains(n.as_str()));
        diff
    }

    /// Retain only those `disabled_runtime` entries whose `[[watch]]` entry still exists in the
    /// freshly-applied TOML (regardless of the per-row `enabled` flag).
    ///
    /// A name that left the TOML entirely is structurally invalid as a runtime override: the
    /// operator's "off" preference cannot anchor against a missing entry, and a future re-declaration
    /// is a fresh operator decision, not a revival. A `enabled = false` row stays operator-declared,
    /// so the runtime override stacked over it is preserved (the operator's "off twice" choice).
    ///
    /// Reads through the FULL [`Config::watches`] list so the TOML-disabled retention case works
    /// correctly — filtering through [`Config::active_watches`] would drop those entries.
    ///
    /// Sole production caller is [`Self::dispatch_reload`] *after*
    /// [`crate::loader::Loader::rotate_apply`] — so `current_config` is the newly-applied state.
    /// `pub(super)` so the driver's own tests can exercise the helper directly without driving the
    /// full reload pipeline.
    pub(super) fn prune_disabled_runtime_against_current_config(&mut self) {
        self.disabled_runtime.retain(|name| {
            self.loader.current_config().watches.iter().any(|s| s.name.as_str() == name.as_str())
        });
    }
}
