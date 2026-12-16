//! `Loader` — the config file the operator named, read here, and what the daemon last took of it:
//! the file's config, the log applied from it and the stat its read took, with the names `specter
//! disable` holds off.

use compact_str::CompactString;
use specter_config::{Config, ConfigError, FileMetadata, LogConfig};
use specter_core::WatchSet;
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _, Seek as _};
use std::path::{Path, PathBuf};

/// The name kept for the daemon's own watch on its config file. No operator's watch can take it:
/// the config's validator refuses `@` in a `[[watch]]`'s name, and a match is `<name>@<path>` under
/// a name that is never empty.
pub(crate) const CONFIG_WATCH: &str = "@config";

#[derive(Debug)]
pub(crate) struct Loader {
    /// The config file's path as the operator gave it: every read follows it as written.
    path: PathBuf,
    current_config: Config,
    /// `[log]` block as resolved at startup or after the last successful reload — *with* CLI
    /// overrides folded in: what the next reload's resolved value is compared against
    /// ([`EngineDriver::apply_log_reload`](crate::driver::EngineDriver::apply_log_reload)).
    current_log: LogConfig,
    /// The stat of the file the daemon last read, which the auto-reload compares the path's stat
    /// against, reloading where they differ. A file taken gives the stat of the handle its bytes
    /// were read through ([`Self::read`]), so a `rename(2)` over the path between the two cannot
    /// pair them with another file's; an unchanged file's reload takes it too, or the filter would
    /// read that file as moved at every settle. A refused file gives its own
    /// ([`Self::rotate_metadata_only`]).
    config_metadata: FileMetadata,
    /// The names `specter disable` holds off, each a `[[watch]]` of `current_config`:
    /// [`Self::disable`] is handed a watch the engine holds, and [`Self::rotate_apply`] lets go of
    /// each name the file it takes lacks.
    disabled_runtime: BTreeSet<CompactString>,
}

impl Loader {
    /// Read the config file at `path`, as the start and each reload do: refused whole — unreadable
    /// or no regular file, not TOML, or invalid — or its config, and the stat of the handle its bytes
    /// came through.
    pub(crate) fn read(path: &Path) -> Result<(Config, FileMetadata), ConfigError> {
        let (text, metadata) =
            read_file(path).map_err(|source| ConfigError::Io { path: path.to_owned(), source })?;
        Config::from_toml(&text, Some(path)).map(|config| (config, metadata))
    }

    /// The loader of the file the daemon starts on, at `path`: its config, its log as the start
    /// applied it (CLI overrides folded in), and the stat its read took; no name held off.
    #[must_use]
    pub(crate) const fn new(
        path: PathBuf, current_config: Config, current_log: LogConfig,
        config_metadata: FileMetadata,
    ) -> Self {
        Self {
            path,
            current_config,
            current_log,
            config_metadata,
            disabled_runtime: BTreeSet::new(),
        }
    }

    /// The config file's path, as the operator gave it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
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

    /// Take the file a reload read: its config, the log applied from it, and the stat its read took.
    /// An override whose block the file lacks is let go: a block of the name the file declares later
    /// is declared anew, not revived. One whose block the file holds off (`enabled = false`) stays,
    /// held off twice.
    pub(crate) fn rotate_apply(&mut self, config: Config, log: LogConfig, metadata: FileMetadata) {
        self.disabled_runtime.retain(|name| config.holds(name));
        self.current_config = config;
        self.current_log = log;
        self.config_metadata = metadata;
    }

    /// Keep the stat of a file a reload refused, taken of the path once the read failed. A mode moves
    /// no mtime: a file a `chmod` locked out and then let back in would compare equal to the stat
    /// of the file last taken, and its fix would never be read; against the locked-out stat kept
    /// here, it is a change.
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

/// The text of the regular file at `path`, from its first byte, and the stat of the handle it came
/// through, taken before it: a write that lands during the read leaves the stat older than the file,
/// so the path's next stat differs from it and the file is read again.
fn read_file(path: &Path) -> io::Result<(String, FileMetadata)> {
    // An open of a FIFO waits for a writer, on the thread that answers everything: what is no regular
    // file is refused before it is opened.
    regular(fs::metadata(path)?)?;
    let mut file = File::open(path)?;
    // The handle's own stat: the name may have come to hold another file since the stat above, and
    // what is read and kept is a regular file's.
    let metadata = regular(file.metadata()?)?;
    // A handle can share its offset with a descriptor an earlier read left at the end — an open of
    // a name under /dev/fd duplicates its descriptor on macOS — so the read starts at the first byte.
    file.rewind()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok((text, FileMetadata::from_metadata(&metadata)))
}

/// `metadata`, where it is a regular file's.
fn regular(metadata: Metadata) -> io::Result<Metadata> {
    if metadata.is_file() {
        Ok(metadata)
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))
    }
}

#[cfg(test)]
mod tests {
    use super::Loader;
    use crate::testkit::{config_from_watches, dummy_metadata, fresh_loader};
    use specter_config::{ConfigError, FileMetadata, LogConfig};
    use std::fs::{self, File};
    use std::io::{self, Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::sync::Arc;
    use tempfile::TempDir;

    /// A config of one watch, `x`.
    const ONE_WATCH: &str =
        "[[watch]]\nname = \"x\"\npath = \"/\"\nactions = [{ exec = [\"echo\"] }]\n";

    #[test]
    fn wanted_is_each_block_the_file_enables_less_those_disable_holds_off() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("a", "/w", true),
            ("held", "/w", true),
            ("off", "/w", false),
            ("logs", "/srv/*", true),
        ]));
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
        let mut loader = fresh_loader(config_from_watches(&[
            ("kept", "/w", true),
            ("held", "/w", true),
            ("gone", "/w", true),
        ]));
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

    /// A read takes the config the file says, and a stat the path's then equals: a file left as it
    /// was reads as unchanged to the auto-reload.
    #[test]
    fn a_read_takes_the_files_config_and_a_stat_the_paths_equals() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        fs::write(&config_path, ONE_WATCH).unwrap();

        let (config, metadata) = Loader::read(&config_path).expect("the file is read");

        assert!(config.watches().iter().map(|request| request.name.as_str()).eq(["x"]));
        assert_eq!(metadata, FileMetadata::from_path(&config_path).unwrap());
    }

    /// A file that is not there is refused, unreadable, under its name.
    #[test]
    fn a_file_that_is_not_there_is_refused_under_its_name() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");

        let Err(ConfigError::Io { path, source }) = Loader::read(&config_path) else {
            panic!("a file that is not there is refused unreadable");
        };
        assert_eq!((path, source.kind()), (config_path, io::ErrorKind::NotFound));
    }

    /// Text that is not TOML is refused, under the file's name.
    #[test]
    fn text_that_is_not_toml_is_refused_under_the_files_name() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        fs::write(&config_path, "this-is-not = = valid toml\n").unwrap();

        let Err(ConfigError::Parse { path, .. }) = Loader::read(&config_path) else {
            panic!("text that is not TOML is refused at its parse");
        };
        assert_eq!(path, Some(config_path));
    }

    /// What is no regular file is refused, under its name: here a directory, which an open takes
    /// and only a read refuses.
    #[test]
    fn a_directory_at_the_path_is_refused_as_no_regular_file() {
        let temp_dir = TempDir::new().unwrap();

        let Err(ConfigError::Io { path, source }) = Loader::read(temp_dir.path()) else {
            panic!("a directory is refused unreadable");
        };
        assert_eq!(path, temp_dir.path());
        assert_eq!(source.to_string(), "not a regular file");
    }

    /// A read reads the file from its first byte, wherever its handle stands: a name under /dev/fd
    /// opens the file its descriptor holds, on macOS a duplicate that shares its offset, here at
    /// the end.
    #[test]
    fn a_read_through_a_descriptor_left_at_the_end_reads_the_file_whole() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        fs::write(&config_path, ONE_WATCH).unwrap();
        let mut held = File::open(&config_path).unwrap();
        held.seek(SeekFrom::End(0)).unwrap();

        let (config, _) = Loader::read(Path::new(&format!("/dev/fd/{}", held.as_raw_fd())))
            .expect("the file is read");

        assert!(config.watches().iter().map(|request| request.name.as_str()).eq(["x"]));
    }
}
