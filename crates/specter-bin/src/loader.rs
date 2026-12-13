//! `Loader` — what the operator asked, as the daemon last took it: the file's config, the log it
//! applied from it and the file's lstat, and the names `specter disable` holds off.

use compact_str::CompactString;
use specter_config::{Config, FileMetadata, LogConfig};
use specter_core::WatchSet;
use std::collections::BTreeSet;

#[derive(Debug)]
pub(crate) struct Loader {
    current_config: Config,
    /// `[log]` block as resolved at startup or after the last successful reload — *with* CLI
    /// overrides folded in: what the next reload's resolved value is compared against
    /// ([`EngineDriver::apply_log_reload`](crate::driver::EngineDriver::apply_log_reload)).
    current_log: LogConfig,
    /// The lstat of the file the daemon last read, which the auto-reload compares the path's lstat
    /// against, reloading where they differ. A file taken gives the lstat of the handle its bytes
    /// were read through ([`Config::from_path_with_metadata`]), so a `rename(2)` over the path
    /// between the two cannot pair them with another file's; an unchanged file's reload takes it
    /// too, or the filter would read that file as moved at every settle. A refused file gives its
    /// own ([`Self::rotate_metadata_only`]).
    config_metadata: FileMetadata,
    /// The names `specter disable` holds off, each a `[[watch]]` of `current_config`:
    /// [`Self::disable`] is handed a watch the engine holds, and [`Self::rotate_apply`] lets go of
    /// each name the file it takes lacks.
    disabled_runtime: BTreeSet<CompactString>,
}

impl Loader {
    /// The loader of the file the daemon starts on: its config, its log as the start applied it (CLI
    /// overrides folded in), and the lstat taken with its bytes; no name held off.
    #[must_use]
    pub(crate) const fn new(
        current_config: Config, current_log: LogConfig, config_metadata: FileMetadata,
    ) -> Self {
        Self { current_config, current_log, config_metadata, disabled_runtime: BTreeSet::new() }
    }

    /// Borrow the currently-applied [`Config`].
    pub(crate) const fn current_config(&self) -> &Config {
        &self.current_config
    }

    /// Borrow the currently-applied [`LogConfig`] — the runtime shape, with CLI overrides folded in.
    pub(crate) const fn current_log(&self) -> &LogConfig {
        &self.current_log
    }

    /// Read the stored [`FileMetadata`]. `FileMetadata` is [`Copy`] (a flat inode-level fingerprint),
    /// so the by-value return matches the comparison-then-discard usage on the auto-reload
    /// settle-expiry path without forcing callers to deref.
    pub(crate) const fn config_metadata(&self) -> FileMetadata {
        self.config_metadata
    }

    /// The names `specter disable` holds off.
    pub(crate) const fn disabled_runtime(&self) -> &BTreeSet<CompactString> {
        &self.disabled_runtime
    }

    /// The watches the operator wants: each block the file enables, less those `disable` holds off.
    #[must_use]
    pub(crate) fn wanted(&self) -> WatchSet {
        self.current_config
            .watches()
            .iter()
            .filter(|request| !self.disabled_runtime.contains(request.name.as_str()))
            .cloned()
            .collect()
    }

    /// Take the file a reload read: its config, the log applied from it, and the lstat taken with
    /// its bytes. An override whose block the file lacks is let go: a block of the name the file
    /// declares later is declared anew, not revived. One whose block the file holds off (`enabled =
    /// false`) stays, held off twice.
    pub(crate) fn rotate_apply(&mut self, config: Config, log: LogConfig, metadata: FileMetadata) {
        self.disabled_runtime.retain(|name| config.holds(name));
        self.current_config = config;
        self.current_log = log;
        self.config_metadata = metadata;
    }

    /// Meta-only rotation on parse-failure with a successful post-fail lstat. Closes the chmod-EACCES
    /// recovery loop: without this rotation, stored metadata would freeze at the pre-tighten state,
    /// and the post-loosen lstat would compare equal — silently breaking auto-recovery (see
    /// [`FileMetadata`]'s rustdoc on mode/uid/gid as the access-side fingerprint). The post-fail
    /// lstat captures the locked-out state instead, so the recovery chmod's lstat differs and
    /// re-fires `reload`.
    pub(crate) const fn rotate_metadata_only(&mut self, metadata: FileMetadata) {
        self.config_metadata = metadata;
    }

    /// Hold off `name`, a watch the engine holds and so a `[[watch]]` the config holds enabled.
    pub(crate) fn disable(&mut self, name: CompactString) {
        self.disabled_runtime.insert(name);
    }

    /// Let go of the override on `name`: whether one held it off.
    #[must_use]
    pub(crate) fn enable(&mut self, name: &str) -> bool {
        self.disabled_runtime.remove(name)
    }
}

#[cfg(test)]
mod tests {
    use super::Loader;
    use crate::testkit::{config_from_watches, dummy_metadata};
    use specter_config::LogConfig;
    use std::sync::Arc;

    #[test]
    fn wanted_is_each_block_the_file_enables_less_those_disable_holds_off() {
        let mut loader = Loader::new(
            config_from_watches(&[
                ("a", "/w", true),
                ("held", "/w", true),
                ("off", "/w", false),
                ("logs", "/srv/*", true),
            ]),
            LogConfig::default(),
            dummy_metadata(),
        );
        loader.disable("held".into());

        let wanted = loader.wanted();
        assert!(
            wanted.iter().map(|request| request.name.as_str()).eq(["a", "logs"]),
            "the file holds `off` off, and `disable` holds off `held`: {wanted:?}",
        );
        let held = loader.current_config().watches().get("a").expect("the file enables `a`");
        assert!(
            wanted.get("a").is_some_and(|handed| Arc::ptr_eq(handed, held)),
            "a step hands the config's own request",
        );
    }

    #[test]
    fn rotate_apply_lets_go_of_each_override_whose_block_left_the_file() {
        let mut loader = Loader::new(
            config_from_watches(&[
                ("kept", "/w", true),
                ("held", "/w", true),
                ("gone", "/w", true),
            ]),
            LogConfig::default(),
            dummy_metadata(),
        );
        for name in ["kept", "held", "gone"] {
            loader.disable(name.into());
        }

        loader.rotate_apply(
            config_from_watches(&[("kept", "/w", true), ("held", "/w", false)]),
            LogConfig::default(),
            dummy_metadata(),
        );

        assert!(
            loader.disabled_runtime().iter().eq(["held", "kept"]),
            "the file holds off `held` and keeps `kept`, and has no block of `gone`: {:?}",
            loader.disabled_runtime(),
        );
    }
}
