//! `Loader` — the config file the operator named, read here, and what the daemon last took of it:
//! the file's config, where the disk said each of its paths leads, and the file's own watch, with
//! the blocks `specter disable` holds off, and so by whose word a block is off; and what the reloads
//! of it came to.

mod path;

use crate::escape::escaped;
use crate::ipc::protocol::DisabledSource;
use path::PathRefusal;
use specter_config::{Config, WatchBlock};
use specter_core::{
    AttachPath, ClassSet, ConfigRefusal, EffectScope, ReloadTrigger, SettleSpec, SpawnSpec,
    SubtreeScan, WantedWatch, WatchName, WatchParameters, WatchRequest, WatchSet, WatchTarget,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _, Seek as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// The name the config file's own watch answers to, which no `[[watch]]` takes and no match has
/// ([`WatchName::reserved`]).
pub(crate) const CONFIG_WATCH: &str = "@config";

/// What the config file's own watch's bursts are timed by, fixed, and not the operator's to tune.
/// An editor's save is over well inside its settle: a write, a rename and its flush within some 30
/// ms, a write in place within a few. Its ceiling is a `[[watch]]`'s default: a file written without
/// a pause for an hour is read once, part-way, and any shorter writer is waited out.
const CONFIG_SETTLE: SettleSpec =
    SettleSpec { settle: Duration::from_millis(100), max_settle: Duration::from_hours(1) };

#[derive(Debug)]
pub(crate) struct Loader {
    /// The config file's path as the operator gave it: every read follows it as written.
    path: PathBuf,
    /// What the file last taken says, each path as it writes it.
    current_config: Config,
    /// Where the path of each block `current_config` enables leads, by the path as written, as the
    /// start or the last take asked the disk ([`resolve_paths`]).
    anchors: BTreeMap<AttachPath, AttachPath>,
    /// The file's own watch, as the start or the last take resolved its path.
    config_watch: ConfigWatch,
    /// The names `specter disable` holds off, each a `[[watch]]` of `current_config`:
    /// [`Self::disable`] is handed one of its blocks', and [`Self::take`] lets go of each name the
    /// file it takes lacks.
    disabled_runtime: BTreeSet<WatchName>,
    reloads: Reloads,
}

/// The config file's own watch, as the start or the last take left it.
#[derive(Debug)]
pub(crate) enum ConfigWatch {
    /// `--no-config-watch`: no take asks for one.
    Off,
    /// Wanted where the file's path last led.
    Wanted(WantedWatch),
    /// Why the disk refused the file's path, in words; the next take looks it up again. Unlike a
    /// `[[watch]]`, the file's own is not left where its path last led: the daemon may read another
    /// file by now, and `status` would call it watched.
    Unresolved(String),
}

/// What the reloads since the start came to: [`Loader::take`] and [`Loader::refuse`] write it, one
/// for each end a reload has.
#[derive(Debug, Default)]
pub(crate) struct Reloads {
    /// How many took the file, an unchanged one too.
    pub(crate) taken: u64,
    /// The last that took it.
    pub(crate) last_taken: Option<LastReload>,
    /// The last of all, where it refused the file: the daemon runs on the config it held.
    pub(crate) refused: Option<LastRefusal>,
}

/// When a reload took the file, and what asked for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LastReload {
    pub(crate) at: SystemTime,
    pub(crate) via: ReloadTrigger,
}

/// When a reload refused the file, and the file.
#[derive(Debug)]
pub(crate) struct LastRefusal {
    pub(crate) at: SystemTime,
    pub(crate) file: RefusedFile,
}

/// The config file at `path`, as a read refused it: for each of `refusals`, one at least, in the
/// file's order.
#[derive(Debug)]
pub(crate) struct RefusedFile {
    path: PathBuf,
    pub(crate) refusals: Vec<ConfigRefusal>,
}

impl fmt::Display for RefusedFile {
    /// A line a refusal, as a compiler writes one, which a terminal or an editor opens the file at.
    /// Each is [`escaped`] by itself, for the newline between two is this text's own.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        let mut joiner = "";
        for ConfigRefusal { line, why } in &self.refusals {
            let refusal = fmt::from_fn(|f| match line {
                Some(line) => write!(f, "{path}:{line}: {why}"),
                None => write!(f, "{path}: {why}"),
            });
            write!(f, "{joiner}{}", escaped(refusal))?;
            joiner = "\n";
        }
        Ok(())
    }
}

impl Loader {
    /// Read the config file at `path`, as the start and each reload do: refused whole — unreadable
    /// or no regular file, not TOML, or invalid — or its config.
    pub(crate) fn read(path: &Path) -> Result<Config, RefusedFile> {
        let refused = |refusals| RefusedFile { path: path.to_owned(), refusals };
        let unread = |error: io::Error| vec![ConfigRefusal { line: None, why: error.to_string() }];
        read_file(path).map_err(unread).and_then(|text| text.parse()).map_err(refused)
    }

    /// The loader of the file the daemon starts on, at `path`: its config, whose paths are looked
    /// up now, and the file's own watch; no name held off.
    #[must_use]
    pub(crate) fn new(path: PathBuf, current_config: Config, config_watch: ConfigWatch) -> Self {
        let anchors = resolve_paths(&current_config, &BTreeMap::new());
        Self {
            path,
            current_config,
            anchors,
            config_watch,
            disabled_runtime: BTreeSet::new(),
            reloads: Reloads::default(),
        }
    }

    /// The config file's path, as the operator gave it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// What the file last taken says.
    pub(crate) const fn current_config(&self) -> &Config {
        &self.current_config
    }

    /// The config file's own watch.
    pub(crate) const fn config_watch(&self) -> &ConfigWatch {
        &self.config_watch
    }

    /// What the reloads since the start came to.
    pub(crate) const fn reloads(&self) -> &Reloads {
        &self.reloads
    }

    /// By whose word `block`, one of the config's, is off; `None` where it is on. `disable`'s where
    /// the file holds it off as well: `enable` takes that word back, and leaves the file's.
    pub(crate) fn disabled_source(&self, block: &WatchBlock) -> Option<DisabledSource> {
        if self.disabled_runtime.contains(&block.request.name) {
            Some(DisabledSource::Runtime)
        } else {
            (!block.enabled).then_some(DisabledSource::Toml)
        }
    }

    /// The watches the daemon wants: each block that is on, whole, beside where its path leads, and
    /// the file's own watch where one is wanted.
    #[must_use]
    pub(crate) fn wanted(&self) -> WatchSet {
        let config_watch = match &self.config_watch {
            ConfigWatch::Wanted(watch) => Some(watch),
            ConfigWatch::Off | ConfigWatch::Unresolved(_) => None,
        };
        self.current_config
            .blocks()
            .values()
            .filter(|block| self.disabled_source(block).is_none())
            .map(|WatchBlock { request, .. }| WantedWatch {
                request: Arc::clone(request),
                anchor: self.anchors[request.target.written_path()].clone(),
            })
            .chain(config_watch.cloned())
            .collect()
    }

    /// Take the file a reload read at `at`, as `via` asked. An override whose block the file lacks
    /// is let go: a block of the name the file declares later is declared anew, not revived. One
    /// whose block the file holds off (`enabled = false`) stays, held off twice.
    ///
    /// Each path is looked up again, the watches' and the file's own: a link retargeted on the way
    /// is followed here, and nowhere else.
    pub(crate) fn take(&mut self, config: Config, via: ReloadTrigger, at: SystemTime) {
        self.disabled_runtime.retain(|name| config.blocks().contains_key(name));
        self.anchors = resolve_paths(&config, &self.anchors);
        self.current_config = config;
        match self.config_watch {
            ConfigWatch::Off => {}
            ConfigWatch::Wanted(_) | ConfigWatch::Unresolved(_) => {
                self.config_watch = ConfigWatch::resolve(&self.path);
            }
        }
        self.reloads = Reloads {
            taken: self.reloads.taken + 1,
            last_taken: Some(LastReload { at, via }),
            refused: None,
        };
    }

    /// Refuse the file a reload read at `at`: kept until one is taken, and lent back.
    pub(crate) fn refuse(&mut self, file: RefusedFile, at: SystemTime) -> &RefusedFile {
        &self.reloads.refused.insert(LastRefusal { at, file }).file
    }

    /// Hold off the block `name`, one of the config's, whatever the file says of it.
    pub(crate) fn disable(&mut self, name: WatchName) {
        self.disabled_runtime.insert(name);
    }

    /// Take [`Self::disable`]'s word on `name` back: the file's stands alone.
    pub(crate) fn enable(&mut self, name: &str) {
        self.disabled_runtime.remove(name);
    }
}

/// Where the path of each block `config` enables leads, by the path as written, asked of the disk
/// now ([`path::resolve`]). One the disk refuses leads where it did in `last`, or, new to it, as
/// far as it was resolved; and why is said at `warn`, a line a watch.
///
/// By the file's word alone: a block `disable` holds off is looked up as any other, for `enable`
/// asks the disk nothing ([`Loader::wanted`]).
fn resolve_paths(
    config: &Config, last: &BTreeMap<AttachPath, AttachPath>,
) -> BTreeMap<AttachPath, AttachPath> {
    config
        .enabled()
        .map(|request| {
            let written = request.target.written_path();
            let anchor = match path::resolve(written.as_path()) {
                Ok(anchor) => anchor,
                Err(PathRefusal { at, source, anchor }) => {
                    // The disk said nothing of where the path leads now, and a refusal met for a
                    // moment takes no watch down. `last` is by the path as written, and not by the
                    // watch's name: one renamed in the file stays where it stood, and one whose path
                    // was edited moves.
                    let anchor = last.get(written).or(anchor.as_ref()).unwrap_or(written).clone();
                    tracing::warn!(
                        watch = %request.name,
                        path = %at.display(),
                        error = %source,
                        anchor = %anchor.as_str(),
                        "watched path could not be looked up; specter reload looks again",
                    );
                    anchor
                }
            };
            (written.clone(), anchor)
        })
        .collect()
}

impl ConfigWatch {
    /// The watch on the config file at `path`, looked up now as a `[[watch]]`'s path is
    /// ([`path::resolve`]). Where the disk refuses it, why is said at `warn`.
    ///
    /// A watch starts from the file it finds, which the daemon read a moment before: an edit made
    /// between the two waits for the file's next change, a SIGHUP or `specter reload`.
    pub(crate) fn resolve(path: &Path) -> Self {
        match path::resolve(path) {
            Ok(anchor) => Self::Wanted(WantedWatch {
                request: Arc::new(config_request(anchor.clone())),
                anchor,
            }),
            Err(PathRefusal { at, source, .. }) => {
                let why = format!("{}: {source}", at.display());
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

/// What the config file's own watch is asked to be. It writes `anchor`, where the file's path leads,
/// for its path: the operator's may be a relative one.
fn config_request(anchor: AttachPath) -> WatchRequest {
    WatchRequest {
        name: WatchName::reserved(CONFIG_WATCH),
        target: WatchTarget::Path(anchor),
        // One level deep: a directory put at the file's name is listed, and not walked.
        scan: SubtreeScan { max_depth: Some(NonZeroU32::MIN), ..SubtreeScan::default() },
        // Its metadata too: a `chmod` that lets a locked-out file back in is heard, and reads it
        // again, the refused run having kept its edit out of the baseline. A mode is no part of a
        // read, so a `chmod` alone runs nothing.
        events: ClassSet::CONTENT | ClassSet::METADATA,
        parameters: WatchParameters {
            settle: CONFIG_SETTLE,
            // No command: the driver performs the run, a reload (`EngineDriver::forward`).
            spawn: SpawnSpec { actions: Arc::default(), scope: EffectScope::SubtreeRoot },
        },
    }
}

/// The text of the regular file at `path`, from its first byte.
fn read_file(path: &Path) -> io::Result<String> {
    // An open of a FIFO waits for a writer, on the thread that answers everything: what is no regular
    // file is refused before it is opened.
    refuse_irregular(&fs::metadata(path)?)?;
    let mut file = File::open(path)?;
    // The handle's own stat: the name may have come to hold another file since the stat above, and
    // what is read is a regular file's.
    refuse_irregular(&file.metadata()?)?;
    // A handle can share its offset with a descriptor an earlier read left at the end — an open of
    // a name under /dev/fd duplicates its descriptor on macOS — so the read starts at the first byte.
    file.rewind()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

/// Refuse `metadata` where it is no regular file's.
fn refuse_irregular(metadata: &Metadata) -> io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))
    }
}

#[cfg(test)]
mod tests {
    use super::{CONFIG_WATCH, ConfigWatch, Loader};
    use crate::ipc::protocol::DisabledSource;
    use crate::testkit::{MockLog, config_from_watches, fresh_loader};
    use specter_config::Config;
    use specter_core::testkit::watch_name;
    use specter_core::{PatternSpec, ReloadTrigger, WantedWatch, WatchTarget};
    use specter_sensor::testkit::ModeGuard;
    use std::fs::{self, File};
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;
    use tempfile::TempDir;
    use tracing::Level;

    /// A config of one watch, `x`.
    const ONE_WATCH: &str =
        "[[watch]]\nname = \"x\"\npath = \"/\"\nactions = [{ exec = [\"echo\"] }]\n";

    /// `loader`'s word on each block of its config, by name.
    fn sources(loader: &Loader) -> Vec<(&str, Option<DisabledSource>)> {
        let blocks = loader.current_config().blocks();
        blocks.iter().map(|(name, block)| (&**name, loader.disabled_source(block))).collect()
    }

    /// A block is on, or off by the word of `disable`, of the file, or of both, told then as
    /// `disable`'s; and a watch is wanted of each that is on.
    #[test]
    fn a_block_is_wanted_where_neither_the_file_nor_disable_holds_it_off() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("a", "/w", true),
            ("held", "/w", false),
            ("later", "/w", true),
            ("logs", "/srv/*", true),
            ("twice", "/w", false),
        ]));
        for name in ["later", "twice"] {
            loader.disable(watch_name(name));
        }

        let (runtime, toml) = (Some(DisabledSource::Runtime), Some(DisabledSource::Toml));
        assert_eq!(
            sources(&loader),
            [("a", None), ("held", toml), ("later", runtime), ("logs", None), ("twice", runtime)],
        );
        let wanted = loader.wanted();
        assert!(wanted.iter().map(|watch| &*watch.request.name).eq(["a", "logs"]), "{wanted:?}");
        for WantedWatch { request, .. } in wanted.iter() {
            let block = &loader.current_config().blocks()[&*request.name];
            assert!(
                Arc::ptr_eq(request, &block.request),
                "a step hands the file's own: {request:?}"
            );
        }
    }

    /// `loader` takes `config`, whatever asks for it and whenever.
    fn take(loader: &mut Loader, config: Config) {
        loader.take(config, ReloadTrigger::Sighup, UNIX_EPOCH);
    }

    /// Each watch the loader wants, and where it stands below `root`.
    fn anchors(loader: &Loader, root: &Path) -> Vec<String> {
        loader
            .wanted()
            .iter()
            .map(|WantedWatch { request, anchor }| {
                let below = anchor.as_path().strip_prefix(root).expect("below the root");
                format!("{} at {}", request.name, below.display())
            })
            .collect()
    }

    /// What the disk refuses moves no watch. One that runs through a link in a directory closed for
    /// a while stays where its path last led, at each take, and under another name in the file; its
    /// path edited, it waits as far on as that one was resolved. The directory opened, the next take
    /// has each path lead where it does.
    #[test]
    fn a_path_the_disk_refuses_leads_where_it_last_did() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        for dir in ["vol/real", "vol/next", "lib"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        for (target, link) in [("../vol/real", "lib/cur"), ("../vol/next", "lib/other")] {
            symlink(target, root.join(link)).unwrap();
        }
        let config = |a: (&str, &str), b: (&str, &str)| {
            let at = |path: &str| root.join(path).to_str().expect("UTF-8").to_owned();
            config_from_watches(&[(a.0, &at(a.1), true), (b.0, &at(b.1), true)])
        };
        let written = config(("a", "lib/cur"), ("b", "lib/cur/*"));
        let edited = config(("a", "lib/other"), ("renamed", "lib/cur/*"));

        let mut loader = fresh_loader(written.clone());
        assert_eq!(anchors(&loader, &root), ["a at vol/real", "b at vol/real"]);

        let closed = ModeGuard::set(&root.join("lib"), 0o000);
        take(&mut loader, written);
        assert_eq!(anchors(&loader, &root), ["a at vol/real", "b at vol/real"]);
        take(&mut loader, edited.clone());
        assert_eq!(anchors(&loader, &root), ["a at lib/other", "renamed at vol/real"]);

        drop(closed);
        take(&mut loader, edited);
        assert_eq!(anchors(&loader, &root), ["a at vol/next", "renamed at vol/real"]);
    }

    /// What a link names, gone as a file is taken, moves neither a watch nor the file's own: a disk
    /// unplugged for a while, a config saved by delete and create.
    #[test]
    fn a_path_through_a_link_to_what_is_gone_leads_where_it_did() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        fs::create_dir_all(root.join("vol/real")).unwrap();
        fs::write(root.join("vol/specter.toml"), "").unwrap();
        let (cur, config_path) = (root.join("cur"), root.join("specter.toml"));
        symlink("vol/real", &cur).unwrap();
        symlink("vol/specter.toml", &config_path).unwrap();
        let config = config_from_watches(&[("a", cur.to_str().unwrap(), true)]);
        let own = ConfigWatch::resolve(&config_path);
        let mut loader = Loader::new(config_path, config.clone(), own);
        let stood = anchors(&loader, &root);
        assert_eq!(stood, ["@config at vol/specter.toml", "a at vol/real"]);

        fs::remove_dir_all(root.join("vol")).unwrap();
        take(&mut loader, config);

        assert_eq!(anchors(&loader, &root), stood);
    }

    /// What the disk refuses of a path is said at `warn` as the file is taken, a line a watch, and
    /// a path not there yet is said by nobody. A path and a pattern below it, refused alike, wait
    /// at one place.
    #[test]
    fn a_path_the_disk_refuses_is_said_and_an_absent_one_is_not() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        fs::write(root.join("file"), "").unwrap();
        let at = |path: &str| root.join(path).to_str().unwrap().to_owned();
        let config = config_from_watches(&[
            ("a", &at("file/x"), true),
            ("b", &at("file/x/*"), true),
            ("c", &at("missing/x"), true),
        ]);

        let log = MockLog::default();
        let loader = tracing::subscriber::with_default(log.clone(), || {
            let mut loader = fresh_loader(config.clone());
            take(&mut loader, config);
            loader
        });

        let refused = "watched path could not be looked up; specter reload looks again";
        let refused = (Level::WARN, refused.to_owned());
        assert_eq!(log.take_lines(), vec![refused; 4], "`a` and `b`, at the start and at the take");
        assert_eq!(anchors(&loader, &root), ["a at file/x", "b at file/x", "c at missing/x"]);
    }

    /// A pattern's prefix leads where a static path does, so the two over one tree through a link
    /// anchor at one slot. It is a path, never read as a pattern: a directory it leads to that is
    /// named `weird[x]` cuts nothing off the anchor, and the pattern stays the one written.
    #[test]
    fn a_pattern_and_a_path_through_one_link_anchor_at_one_slot() {
        let temp_dir = TempDir::new().unwrap();
        let weird = fs::canonicalize(temp_dir.path()).unwrap().join("weird[x]");
        fs::create_dir(&weird).unwrap();
        let link = temp_dir.path().join("link");
        symlink(&weird, &link).unwrap();
        let link = link.to_str().unwrap();
        let loader = fresh_loader(config_from_watches(&[
            ("dynamic", &format!("{link}/*.log"), true),
            ("static", link, true),
        ]));

        let wanted = loader.wanted();
        let [dynamic, fixed] =
            ["dynamic", "static"].map(|name| wanted.get(name).expect("the file enables both"));
        assert_eq!(fixed.anchor.as_path(), weird);
        assert_eq!(dynamic.anchor, fixed.anchor);
        let written = PatternSpec::parse(&format!("{link}/*.log")).expect("a pattern");
        assert_eq!(dynamic.request.target, WatchTarget::Pattern(written));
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
        let mut loader =
            Loader::new(config_path.clone(), config.clone(), ConfigWatch::resolve(&config_path));
        let watched = |loader: &Loader| {
            let wanted = loader.wanted();
            assert!(
                wanted.iter().map(|watch| &*watch.request.name).eq([CONFIG_WATCH, "x"]),
                "{wanted:?}"
            );
            let own = wanted.get(CONFIG_WATCH).expect("the file's own watch");
            own.anchor.as_path().to_owned()
        };
        assert_eq!(watched(&loader), fs::canonicalize(&one).unwrap(), "at the start's target");

        fs::remove_file(&config_path).unwrap();
        symlink(&two, &config_path).unwrap();
        take(&mut loader, config);

        assert_eq!(watched(&loader), fs::canonicalize(&two).unwrap(), "at the take's");
    }

    /// The file's own path refused, here by a file where its directory stood, ends the file's watch,
    /// and why is said at each take; the first take the disk answers has one again.
    #[test]
    fn the_files_own_path_refused_ends_its_watch_until_a_take_resolves_it() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        let (dir, config_path) = (root.join("etc"), root.join("etc/specter.toml"));
        fs::create_dir(&dir).unwrap();
        fs::write(&config_path, "").unwrap();
        let config = config_from_watches(&[]);
        let mut loader =
            Loader::new(config_path.clone(), config.clone(), ConfigWatch::resolve(&config_path));
        assert!(loader.wanted().get(CONFIG_WATCH).is_some(), "{:?}", loader.config_watch());

        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, "").unwrap();
        let refusal = fs::canonicalize(&config_path).unwrap_err();
        let log = MockLog::default();
        tracing::subscriber::with_default(log.clone(), || {
            for _ in 0..2 {
                take(&mut loader, config.clone());
            }
        });

        let ConfigWatch::Unresolved(why) = loader.config_watch() else {
            panic!("a file stands where the path needs a directory: {:?}", loader.config_watch());
        };
        assert_eq!(*why, format!("{}: {refusal}", config_path.display()));
        assert!(loader.wanted().get(CONFIG_WATCH).is_none(), "no watch is wanted");
        let line = "config file not watched; reload it with SIGHUP or specter reload".to_owned();
        assert_eq!(log.take_lines(), vec![(Level::WARN, line); 2], "said at each take");

        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        take(&mut loader, config);

        let wanted = loader.wanted();
        let file = wanted.get(CONFIG_WATCH).expect("the take resolves the path");
        assert_eq!(file.anchor.as_path(), config_path);
    }

    /// A take lets go of the override whose block has left the file, and the block declared again
    /// is on. It keeps every other, one the file held off meanwhile among them.
    #[test]
    fn a_take_lets_go_of_each_override_whose_block_left_the_file() {
        let declared = config_from_watches(&[
            ("gone", "/w", true),
            ("held", "/w", true),
            ("kept", "/w", true),
        ]);
        let mut loader = fresh_loader(declared.clone());
        for name in ["gone", "held", "kept"] {
            loader.disable(watch_name(name));
        }

        take(&mut loader, config_from_watches(&[("held", "/w", false), ("kept", "/w", true)]));
        take(&mut loader, declared);

        let runtime = Some(DisabledSource::Runtime);
        assert_eq!(sources(&loader), [("gone", None), ("held", runtime), ("kept", runtime)]);
    }

    /// A read takes the config the file says.
    #[test]
    fn a_read_takes_the_files_config() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        fs::write(&config_path, ONE_WATCH).unwrap();

        let config = Loader::read(&config_path).expect("the file is read");

        assert!(config.blocks().keys().eq(["x"]));
    }

    /// A file refused is told by its path, a line a mistake: each at the line it is written on, or
    /// at none where the file could not be read, one that is not there or a directory, which an open
    /// takes. A control character that a mistake quotes is written as its escape, so none splits
    /// its line.
    #[test]
    fn a_file_refused_is_told_by_its_path_a_line_a_mistake() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("specter.toml");
        let refused =
            |path: &Path| Loader::read(path).expect_err("the file is refused").to_string();

        let absent = fs::read(&config_path).unwrap_err();
        assert_eq!(refused(&config_path), format!("{}: {absent}", config_path.display()));
        let dir = temp_dir.path();
        assert_eq!(refused(dir), format!("{}: not a regular file", dir.display()));

        let text = ONE_WATCH.replace("\"/\"", "\"srv\"") + "[log]\n\"a\\u001b[31m\\nb\" = 1\n";
        fs::write(&config_path, text).unwrap();
        let file = config_path.display();
        assert_eq!(
            refused(&config_path),
            format!(
                "{file}:3: path `srv` must be absolute\n\
                 {file}:6: unknown key `a\\x1b[31m\\x0ab`: log takes `level`, `path`"
            ),
        );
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

        assert!(config.blocks().keys().eq(["x"]));
    }
}
