//! `Loader` — the config file the operator named, read here, and what the daemon last took of it:
//! the file's config, the log applied from it and the file's own watch, with the names `specter
//! disable` holds off.

use compact_str::CompactString;
use specter_config::{Config, ConfigError, LogConfig, PathError, canonicalize_lenient};
use specter_core::{
    ClassSet, EffectScope, SpawnSpec, SubAttachRequest, SubAttachTarget, SubParameters,
    SubtreeScan, WatchSet,
};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _, Seek as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The name the config file's own watch answers to. No `[[watch]]` takes it, the config's validator
/// refusing `@`, and no match does: a match is `<name>@<path>` under a name that is never empty.
pub(crate) const CONFIG_WATCH: &str = "@config";

/// The config file's own watch's settle. An editor's save is over well inside it: a write, a rename
/// and its flush within some 30 ms, a write in place within a few. Fixed, and not the operator's to
/// tune.
const CONFIG_SETTLE: Duration = Duration::from_millis(100);

/// The config file's own watch's ceiling, a `[[watch]]`'s default: a file written without a pause
/// for an hour is read once, part-way, and any shorter writer is waited out.
const CONFIG_MAX_SETTLE: Duration = Duration::from_hours(1);

#[derive(Debug)]
pub(crate) struct Loader {
    /// The config file's path as the operator gave it: every read follows it as written.
    path: PathBuf,
    current_config: Config,
    /// `[log]` block as resolved at startup or after the last successful reload — *with* CLI
    /// overrides folded in: what the next reload's resolved value is compared against
    /// ([`EngineDriver::apply_log_reload`](crate::driver::EngineDriver::apply_log_reload)).
    current_log: LogConfig,
    /// The file's own watch, as the start or the last take resolved its path.
    config_watch: ConfigWatch,
    /// The names `specter disable` holds off, each a `[[watch]]` of `current_config`:
    /// [`Self::disable`] is handed a watch the engine holds, and [`Self::take`] lets go of each name
    /// the file it takes lacks.
    disabled_runtime: BTreeSet<CompactString>,
}

/// The config file's own watch, as the start or the last take left it.
#[derive(Debug)]
pub(crate) enum ConfigWatch {
    /// `--no-config-watch`: no take asks for one.
    Off,
    /// One of the set's own, at the path the file last resolved to.
    Wanted(Arc<SubAttachRequest>),
    /// The file's path has no resolution a watch can stand at, and why, in words; the next take
    /// resolves it again.
    Unresolved(String),
}

impl Loader {
    /// Read the config file at `path`, as the start and each reload do: refused whole — unreadable
    /// or no regular file, not TOML, or invalid — or its config.
    pub(crate) fn read(path: &Path) -> Result<Config, ConfigError> {
        let text =
            read_file(path).map_err(|source| ConfigError::Io { path: path.to_owned(), source })?;
        Config::from_toml(&text, Some(path))
    }

    /// The loader of the file the daemon starts on, at `path`: its config, its log as the start
    /// applied it (CLI overrides folded in), and the file's own watch; no name held off.
    #[must_use]
    pub(crate) const fn new(
        path: PathBuf, current_config: Config, current_log: LogConfig, config_watch: ConfigWatch,
    ) -> Self {
        Self { path, current_config, current_log, config_watch, disabled_runtime: BTreeSet::new() }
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

    /// The config file's own watch.
    pub(crate) const fn config_watch(&self) -> &ConfigWatch {
        &self.config_watch
    }

    /// The names `specter disable` holds off.
    pub(crate) const fn disabled_runtime(&self) -> &BTreeSet<CompactString> {
        &self.disabled_runtime
    }

    /// The watches the daemon wants: each block the file enables, less those `disable` holds off,
    /// and the file's own watch where one is wanted.
    #[must_use]
    pub(crate) fn wanted(&self) -> WatchSet {
        let config_watch = match &self.config_watch {
            ConfigWatch::Wanted(request) => Some(request),
            ConfigWatch::Off | ConfigWatch::Unresolved(_) => None,
        };
        self.current_config
            .watches()
            .iter()
            .filter(|request| !self.disabled_runtime.contains(request.name.as_str()))
            .chain(config_watch)
            .cloned()
            .collect()
    }

    /// Take the file a reload read: its config, and the log applied from it. An override whose block
    /// the file lacks is let go: a block of the name the file declares later is declared anew, not
    /// revived. One whose block the file holds off (`enabled = false`) stays, held off twice.
    ///
    /// The file's own path is resolved again, as a `[[watch]]`'s is at each load: a link retargeted
    /// on the way is followed here, and nowhere else.
    pub(crate) fn take(&mut self, config: Config, log: LogConfig) {
        self.disabled_runtime.retain(|name| config.holds(name));
        self.current_config = config;
        self.current_log = log;
        match self.config_watch {
            ConfigWatch::Off => {}
            ConfigWatch::Wanted(_) | ConfigWatch::Unresolved(_) => {
                self.config_watch = ConfigWatch::resolve(&self.path);
            }
        }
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

impl ConfigWatch {
    /// The watch on the config file at `path`, resolved now as a `[[watch]]`'s path is
    /// ([`canonicalize_lenient`]). Where the path has no resolution a watch can stand at, why is
    /// said at `warn`.
    ///
    /// A watch starts from the file it finds, which the daemon read a moment before: an edit made
    /// between the two waits for the file's next change, a SIGHUP or `specter reload`.
    pub(crate) fn resolve(path: &Path) -> Self {
        match canonicalize_lenient(path) {
            Ok(resolved) => Self::Wanted(Arc::new(SubAttachRequest {
                name: CompactString::const_new(CONFIG_WATCH),
                target: SubAttachTarget::Path(resolved),
                // One level deep: a directory put at the file's name is listed, and not walked.
                scan: SubtreeScan::builder().max_depth(Some(NonZeroU32::MIN)).build(),
                max_settle: CONFIG_MAX_SETTLE,
                // Its metadata too: a `chmod` that lets a locked-out file back in is heard, and reads
                // it again, the refused run having kept its edit out of the baseline. A mode is no
                // part of a read, so a `chmod` alone runs nothing.
                events: ClassSet::CONTENT | ClassSet::METADATA,
                parameters: SubParameters {
                    settle: CONFIG_SETTLE,
                    // No command: the driver performs the run, a reload (`EngineDriver::forward`).
                    spawn: SpawnSpec::new(Arc::default(), EffectScope::SubtreeRoot),
                },
            })),
            Err(refusal) => {
                let why = match refusal {
                    PathError::Inaccessible { at, source } => {
                        format!("inaccessible at {}: {source}", at.display())
                    }
                    PathError::NonUtf8 { resolved } => {
                        format!("resolves to {}, which is not UTF-8", resolved.display())
                    }
                };
                tracing::warn!(
                    path = %path.display(),
                    %why,
                    "config file not watched; reload it with SIGHUP or specter reload",
                );
                Self::Unresolved(why)
            }
        }
    }
}

/// The text of the regular file at `path`, from its first byte.
fn read_file(path: &Path) -> io::Result<String> {
    // An open of a FIFO waits for a writer, on the thread that answers everything: what is no regular
    // file is refused before it is opened.
    regular(fs::metadata(path)?)?;
    let mut file = File::open(path)?;
    // The handle's own stat: the name may have come to hold another file since the stat above, and
    // what is read is a regular file's.
    regular(file.metadata()?)?;
    // A handle can share its offset with a descriptor an earlier read left at the end — an open of
    // a name under /dev/fd duplicates its descriptor on macOS — so the read starts at the first byte.
    file.rewind()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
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
    use super::{CONFIG_WATCH, ConfigWatch, Loader};
    use crate::testkit::{config_from_watches, fresh_loader};
    use specter_config::{ConfigError, LogConfig, canonicalize_lenient};
    use std::fs::{self, File};
    use std::io::{self, Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::symlink;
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

    /// A loader that wants its file's own watch hands it beside the file's blocks, at the path the
    /// last take resolved: here a link, retargeted between the start and a take.
    #[test]
    fn the_files_own_watch_is_wanted_at_the_path_each_take_resolves() {
        let temp_dir = TempDir::new().unwrap();
        let (one, two) = (temp_dir.path().join("one.toml"), temp_dir.path().join("two.toml"));
        for target in [&one, &two] {
            fs::write(target, ONE_WATCH).unwrap();
        }
        let config_path = temp_dir.path().join("specter.toml");
        symlink(&one, &config_path).unwrap();
        let config = Loader::read(&config_path).expect("the file is read");
        let mut loader = Loader::new(
            config_path.clone(),
            config.clone(),
            LogConfig::default(),
            ConfigWatch::resolve(&config_path),
        );
        let watched = |loader: &Loader| {
            let wanted = loader.wanted();
            assert!(
                wanted.iter().map(|request| request.name.as_str()).eq([CONFIG_WATCH, "x"]),
                "{wanted:?}"
            );
            wanted.get(CONFIG_WATCH).expect("the file's own watch").target.path().clone()
        };
        assert_eq!(watched(&loader), canonicalize_lenient(&one).unwrap(), "at the start's target");

        fs::remove_file(&config_path).unwrap();
        symlink(&two, &config_path).unwrap();
        loader.take(config, LogConfig::default());

        assert_eq!(watched(&loader), canonicalize_lenient(&two).unwrap(), "at the take's");
    }

    /// A path no watch can stand at is said why and wanted nowhere, and a take resolves it again:
    /// here a file where the path needs a directory, a directory by the take.
    #[test]
    fn an_unresolved_path_is_said_why_and_a_take_resolves_it_again() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("etc");
        fs::write(&dir, "").unwrap();
        let config_path = dir.join("specter.toml");
        let refusal = fs::canonicalize(&config_path).unwrap_err();
        let config = config_from_watches(&[]);
        let mut loader = Loader::new(
            config_path.clone(),
            config.clone(),
            LogConfig::default(),
            ConfigWatch::resolve(&config_path),
        );

        let ConfigWatch::Unresolved(why) = loader.config_watch() else {
            panic!("a file stands where the path needs a directory: {:?}", loader.config_watch());
        };
        assert_eq!(*why, format!("inaccessible at {}: {refusal}", config_path.display()));
        assert!(loader.wanted().get(CONFIG_WATCH).is_none(), "no watch is wanted");

        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        loader.take(config, LogConfig::default());

        let wanted = loader.wanted();
        let file = wanted.get(CONFIG_WATCH).expect("the take resolves the path");
        assert_eq!(*file.target.path(), canonicalize_lenient(&config_path).unwrap());
    }

    #[test]
    fn a_take_lets_go_of_each_override_whose_block_left_the_file() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("kept", "/w", true),
            ("held", "/w", true),
            ("gone", "/w", true),
        ]));
        for name in ["kept", "held", "gone"] {
            loader.disable(name.into());
        }

        loader.take(
            config_from_watches(&[("kept", "/w", true), ("held", "/w", false)]),
            LogConfig::default(),
        );

        assert!(
            loader.disabled_runtime().iter().eq(["held", "kept"]),
            "the file holds off `held` and keeps `kept`, and has no block of `gone`: {:?}",
            loader.disabled_runtime(),
        );
    }

    /// A read takes the config the file says.
    #[test]
    fn a_read_takes_the_files_config() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        fs::write(&config_path, ONE_WATCH).unwrap();

        let config = Loader::read(&config_path).expect("the file is read");

        assert!(config.watches().iter().map(|request| request.name.as_str()).eq(["x"]));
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

        let config = Loader::read(Path::new(&format!("/dev/fd/{}", held.as_raw_fd())))
            .expect("the file is read");

        assert!(config.watches().iter().map(|request| request.name.as_str()).eq(["x"]));
    }
}
