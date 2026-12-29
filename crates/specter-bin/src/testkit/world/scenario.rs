//! What a world is made of, and what happens to it: a tree, the watches on it, and its changes, each
//! at its instant. Every path is relative to the world's root.

use super::answer::Answer;
use compact_str::CompactString;
use serde::Serialize;
use specter_core::{ClassSet, Effect, EffectOutcome, EffectScope, EffectTarget, Termination};
use specter_sensor::testkit::kernel;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// A world, and the instants at which it changes. [`Scenario::run`] steps it and answers what the
/// daemon did; an instant is a millisecond after the world's origin (`super`'s *The clock*).
#[derive(Debug, Clone)]
pub struct Scenario {
    pub(super) tree: Vec<Op>,
    pub(super) watches: Vec<Watch>,
    pub(super) commands: Vec<(Option<CompactString>, u32, Command)>,
    pub(super) schedule: Schedule,
    pub(super) until: u64,
    pub(super) under: Option<PathBuf>,
}

/// What happens to a world, and when.
#[derive(Debug, Clone, Default)]
pub(super) struct Schedule {
    pub(super) changes: Vec<Change>,
    pub(super) attaches: Vec<(At, Watch)>,
    /// Each watch to detach, by its name.
    pub(super) detaches: Vec<(At, CompactString)>,
    pub(super) overflows: Vec<At>,
    pub(super) looks: Vec<At>,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            tree: Vec::new(),
            watches: Vec::new(),
            commands: Vec::new(),
            schedule: Schedule::default(),
            until: 14_000,
            under: None,
        }
    }
}

impl Scenario {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The tree holds `op`'s result before any watch attaches.
    #[must_use]
    pub fn with(mut self, op: Op) -> Self {
        self.tree.push(op);
        self
    }

    /// The config holds `watch` from the start.
    #[must_use]
    pub fn watch(mut self, watch: Watch) -> Self {
        self.watches.push(watch);
        self
    }

    /// At `at` the config gains `watch`, and is reloaded: after what falls due at the instant, and
    /// after its detaches.
    #[must_use]
    pub fn attach(mut self, at: impl Into<At>, watch: Watch) -> Self {
        self.schedule.attaches.push((at.into(), watch));
        self
    }

    /// At `at` the config loses the watch named `name`, and is reloaded: after what falls due at
    /// the instant.
    #[must_use]
    pub fn detach(mut self, at: impl Into<At>, name: &str) -> Self {
        self.schedule.detaches.push((at.into(), name.into()));
        self
    }

    /// `op` at `at`, before the instant's drain: its notes are stepped in its own instant.
    #[must_use]
    pub fn at(mut self, at: impl Into<At>, op: Op) -> Self {
        self.schedule.changes.push(Change { at: at.into(), placed: Placed::BeforeDrain, op });
        self
    }

    /// `op` at `at`, after the instant's drain: its notes are stepped an instant later, and every
    /// walk read and step of its instant meets the tree it leaves.
    #[must_use]
    pub fn after_drain(mut self, at: impl Into<At>, op: Op) -> Self {
        self.schedule.changes.push(Change { at: at.into(), placed: Placed::AfterDrain, op });
        self
    }

    /// `op` at `from`, then every `step` ms through `to`.
    #[must_use]
    pub fn every(self, from: u64, to: u64, step: u64, op: &Op) -> Self {
        (from..=to)
            .step_by(usize::try_from(step).expect("a step fits a usize"))
            .fold(self, |s, t| s.at(t, op.clone()))
    }

    /// Each of `ops` in turn, the first at `from` and the next `step` ms after the one before.
    #[must_use]
    pub fn each(self, from: u64, step: u64, ops: impl IntoIterator<Item = Op>) -> Self {
        ops.into_iter()
            .zip((from..).step_by(usize::try_from(step).expect("a step fits a usize")))
            .fold(self, |s, (op, t)| s.at(t, op))
    }

    /// At `at` the watcher's queue overflows: the notes that instant's drain reads are lost, and
    /// one overflow is stepped in their place, as inotify delivers `IN_Q_OVERFLOW` for what it
    /// dropped.
    #[must_use]
    pub fn overflow(mut self, at: impl Into<At>) -> Self {
        self.schedule.overflows.push(at.into());
        self
    }

    /// At `at` an operator has each watch look down its path again, where the driver's reload does:
    /// after the instant's attaches.
    #[must_use]
    pub fn look_again(mut self, at: impl Into<At>) -> Self {
        self.schedule.looks.push(at.into());
        self
    }

    /// How the commands of the first watch's `nth` run (1-based) run: as [`Command::default`] where
    /// none is given.
    #[must_use]
    pub fn command(mut self, nth: u32, command: Command) -> Self {
        self.commands.push((None, nth, command));
        self
    }

    /// How the commands of the `nth` run of the watch shown as `name` run.
    #[must_use]
    pub fn command_of(mut self, name: &str, nth: u32, command: Command) -> Self {
        self.commands.push((Some(name.into()), nth, command));
        self
    }

    /// The last instant stepped; the answer's end states are read after it.
    #[must_use]
    pub const fn until(mut self, until: u64) -> Self {
        self.until = until;
        self
    }

    /// Make the world's root under `dir` rather than the system's temporary directory.
    #[must_use]
    pub fn under(mut self, dir: impl AsRef<Path>) -> Self {
        self.under = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Step the world through the scenario and answer what the daemon did.
    #[must_use]
    pub fn run(self) -> Answer {
        super::World::run(self)
    }
}

/// A `[[watch]]` of a config, by the keys it sets, its path relative to a test's tree.
///
/// Of a key it leaves out, whoever writes the config may give a default ([`Self::block`]); else the
/// config has its own.
#[derive(Debug, Clone)]
pub struct Watch {
    name: CompactString,
    path: CompactString,
    /// Each other key's value, in TOML: of one set twice, the later.
    keys: BTreeMap<&'static str, String>,
}

impl Watch {
    /// A watch at `path`, named for it: a dynamic one where `path` holds a glob, as in any config.
    #[must_use]
    pub fn at(path: &str) -> Self {
        Self { name: path.into(), path: path.into(), keys: BTreeMap::new() }
    }

    #[must_use]
    pub fn named(mut self, name: &str) -> Self {
        self.name = name.into();
        self
    }

    #[must_use]
    pub fn settle(self, millis: u64) -> Self {
        self.set("settle", &format!("{millis}ms"))
    }

    #[must_use]
    pub fn max_settle(self, millis: u64) -> Self {
        self.set("max_settle", &format!("{millis}ms"))
    }

    #[must_use]
    pub fn events(self, events: ClassSet) -> Self {
        self.set("events", &events)
    }

    /// A command a file.
    #[must_use]
    pub fn per_file(self) -> Self {
        self.set("scope", &EffectScope::PerStableFile)
    }

    #[must_use]
    pub fn exclude(self, globs: &[&str]) -> Self {
        self.set("exclude", &globs)
    }

    /// The watch runs `actions`, the key's value as the file writes it.
    #[must_use]
    pub fn actions(mut self, actions: &str) -> Self {
        self.keys.insert("actions", actions.to_owned());
        self
    }

    fn set(mut self, key: &'static str, value: &impl Serialize) -> Self {
        self.keys.insert(key, toml(value));
        self
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The block a config has for it, its path below `root`: each key it sets, and each of
    /// `defaults`, a key beside its value in TOML, that it does not.
    #[must_use]
    pub fn block(&self, root: &Path, defaults: &[(&str, &str)]) -> String {
        let (name, path) = (toml(&self.name), toml(&root.join(&*self.path)));
        let mut block = format!("[[watch]]\nname = {name}\npath = {path}\n");
        let set = self.keys.iter().map(|(&key, value)| (key, value.as_str()));
        let left = defaults.iter().copied().filter(|&(key, _)| !self.keys.contains_key(key));
        for (key, value) in set.chain(left) {
            let _ = writeln!(block, "{key} = {value}");
        }
        block
    }
}

/// `value`, a text or a list of texts, in TOML, which writes either as JSON does.
fn toml(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("a text or a list of texts serializes")
}

/// When a change or an input is due.
#[derive(Debug, Clone)]
pub enum At {
    /// Milliseconds after the origin.
    Origin(u64),
    /// `after` ms past the instant the `nth` run (1-based) of `name` was fired; the first watch's
    /// where `name` is `None`.
    Fire { name: Option<CompactString>, nth: u32, after: u64 },
    /// `after` ms past the instant that run's last completion was stepped.
    Exit { name: Option<CompactString>, nth: u32, after: u64 },
    /// `after` ms past the instant the first walk to list `path` read it: of any watch where `name`
    /// is `None`, else of the watch named `name`.
    Read { name: Option<CompactString>, path: CompactString, after: u64 },
}

impl From<u64> for At {
    fn from(millis: u64) -> Self {
        Self::Origin(millis)
    }
}

impl At {
    #[must_use]
    pub const fn fire(nth: u32, after: u64) -> Self {
        Self::Fire { name: None, nth, after }
    }

    #[must_use]
    pub fn fire_of(name: &str, nth: u32, after: u64) -> Self {
        Self::Fire { name: Some(name.into()), nth, after }
    }

    #[must_use]
    pub const fn exit(nth: u32, after: u64) -> Self {
        Self::Exit { name: None, nth, after }
    }

    #[must_use]
    pub fn read(path: &str, after: u64) -> Self {
        Self::Read { name: None, path: path.into(), after }
    }

    #[must_use]
    pub fn read_by(name: &str, path: &str, after: u64) -> Self {
        Self::Read { name: Some(name.into()), path: path.into(), after }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Change {
    pub(super) at: At,
    pub(super) placed: Placed,
    pub(super) op: Op,
}

/// Where in its instant a change is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Placed {
    BeforeDrain,
    AfterDrain,
}

/// An operation on the world's tree.
#[derive(Debug, Clone)]
pub enum Op {
    /// Create or truncate `path`, then write `bytes` bytes in one call.
    Write {
        path: CompactString,
        bytes: usize,
    },
    Append {
        path: CompactString,
        bytes: usize,
    },
    /// Open `path` with `O_TRUNC` and write nothing.
    Truncate {
        path: CompactString,
    },
    Mkdir {
        path: CompactString,
    },
    Rename {
        from: CompactString,
        to: CompactString,
    },
    Remove {
        path: CompactString,
    },
    /// Remove a directory and everything under it.
    RemoveAll {
        path: CompactString,
    },
    Chmod {
        path: CompactString,
        mode: u32,
    },
    /// Set both of `path`'s stamps to now.
    Touch {
        path: CompactString,
    },
    /// Give `from`'s object the second name `to`.
    Link {
        from: CompactString,
        to: CompactString,
    },
    /// Make `path` a symbolic link whose text is `target`, as written: a relative one resolves from
    /// `path`'s directory, never from the root.
    Symlink {
        target: CompactString,
        path: CompactString,
    },
    Fifo {
        path: CompactString,
    },
    /// Write `bytes` bytes into a FIFO and read them back out.
    Traffic {
        fifo: CompactString,
        bytes: usize,
    },
    /// Map `path` read-only, read through it, and let it go.
    MapRead {
        path: CompactString,
    },
    /// Map `path` shared and writable, write its first byte through the mapping, sync the mapping,
    /// let it go, and sync the file.
    MapWrite {
        path: CompactString,
    },
}

impl Op {
    #[must_use]
    pub fn write(path: impl Into<CompactString>, bytes: usize) -> Self {
        Self::Write { path: path.into(), bytes }
    }

    #[must_use]
    pub fn append(path: impl Into<CompactString>, bytes: usize) -> Self {
        Self::Append { path: path.into(), bytes }
    }

    #[must_use]
    pub fn truncate(path: impl Into<CompactString>) -> Self {
        Self::Truncate { path: path.into() }
    }

    #[must_use]
    pub fn mkdir(path: impl Into<CompactString>) -> Self {
        Self::Mkdir { path: path.into() }
    }

    #[must_use]
    pub fn rename(from: impl Into<CompactString>, to: impl Into<CompactString>) -> Self {
        Self::Rename { from: from.into(), to: to.into() }
    }

    #[must_use]
    pub fn remove(path: impl Into<CompactString>) -> Self {
        Self::Remove { path: path.into() }
    }

    #[must_use]
    pub fn remove_all(path: impl Into<CompactString>) -> Self {
        Self::RemoveAll { path: path.into() }
    }

    #[must_use]
    pub fn chmod(path: impl Into<CompactString>, mode: u32) -> Self {
        Self::Chmod { path: path.into(), mode }
    }

    #[must_use]
    pub fn touch(path: impl Into<CompactString>) -> Self {
        Self::Touch { path: path.into() }
    }

    #[must_use]
    pub fn link(from: impl Into<CompactString>, to: impl Into<CompactString>) -> Self {
        Self::Link { from: from.into(), to: to.into() }
    }

    #[must_use]
    pub fn symlink(target: impl Into<CompactString>, path: impl Into<CompactString>) -> Self {
        Self::Symlink { target: target.into(), path: path.into() }
    }

    #[must_use]
    pub fn fifo(path: impl Into<CompactString>) -> Self {
        Self::Fifo { path: path.into() }
    }

    #[must_use]
    pub fn traffic(fifo: impl Into<CompactString>, bytes: usize) -> Self {
        Self::Traffic { fifo: fifo.into(), bytes }
    }

    #[must_use]
    pub fn map_read(path: impl Into<CompactString>) -> Self {
        Self::MapRead { path: path.into() }
    }

    #[must_use]
    pub fn map_write(path: impl Into<CompactString>) -> Self {
        Self::MapWrite { path: path.into() }
    }

    /// Make this operation on the tree at `root`, every path relative to it.
    pub fn apply(&self, root: &Path) -> io::Result<()> {
        let rooted = |relative: &CompactString| root.join(relative.as_str());
        match self {
            Self::Write { path, bytes } => fs::write(rooted(path), vec![b'w'; *bytes]),
            Self::Append { path, bytes } => OpenOptions::new()
                .append(true)
                .create(true)
                .open(rooted(path))
                .and_then(|mut file| file.write_all(&vec![b'a'; *bytes])),
            Self::Truncate { path } => {
                OpenOptions::new().write(true).truncate(true).open(rooted(path)).map(drop)
            }
            Self::Mkdir { path } => fs::create_dir(rooted(path)),
            Self::Rename { from, to } => fs::rename(rooted(from), rooted(to)),
            Self::Remove { path } => fs::remove_file(rooted(path)),
            Self::RemoveAll { path } => fs::remove_dir_all(rooted(path)),
            Self::Chmod { path, mode } => {
                fs::set_permissions(rooted(path), fs::Permissions::from_mode(*mode))
            }
            Self::Touch { path } => File::open(rooted(path)).and_then(|file| {
                let now = SystemTime::now();
                file.set_times(FileTimes::new().set_accessed(now).set_modified(now))
            }),
            Self::Link { from, to } => fs::hard_link(rooted(from), rooted(to)),
            Self::Symlink { target, path } => symlink(target.as_str(), rooted(path)),
            Self::Fifo { path } => kernel::make_fifo(&rooted(path)),
            Self::Traffic { fifo, bytes } => {
                OpenOptions::new().read(true).write(true).open(rooted(fifo)).and_then(|mut file| {
                    file.write_all(&vec![b't'; *bytes])?;
                    file.read_exact(&mut vec![0; *bytes])
                })
            }
            Self::MapRead { path } => kernel::map_read(&rooted(path)),
            Self::MapWrite { path } => kernel::map_write(&rooted(path)),
        }
    }
}

/// How a run's commands run, one an Effect: none is spawned.
///
/// Each runs `lasts` ms from its own start and exits `Ok`, or `Failed` where the scenario fails it;
/// one that would run past the deadline its watch's exec sets, a hung one always, is stopped there,
/// as the daemon stops it, and ends `Failed` `dies` ms later.
#[derive(Debug, Clone, Copy)]
pub struct Command {
    lasts: u64,
    fails: Option<Which>,
    hangs: Option<Which>,
    dies: u64,
}

/// Which of a run's commands a [`Command`] says a thing of: every one, or the one a per-file run
/// hands it for this file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    All,
    For(&'static str),
}

impl Which {
    fn holds(self, effect: &Effect) -> bool {
        match self {
            Self::All => true,
            Self::For(file) => {
                matches!(
                    &effect.target,
                    EffectTarget::PerFile { relative, .. } if relative.as_str() == file
                )
            }
        }
    }
}

/// When a command ends, counted from its start, and how.
pub(super) struct Exit {
    pub(super) after: u64,
    pub(super) outcome: EffectOutcome,
}

impl Default for Command {
    /// 300 ms, and `Ok`; stopped, it dies at once.
    fn default() -> Self {
        Self { lasts: 300, fails: None, hangs: None, dies: 0 }
    }
}

impl Command {
    #[must_use]
    pub fn lasting(lasts: u64) -> Self {
        Self { lasts, ..Self::default() }
    }

    #[must_use]
    pub const fn failed(mut self) -> Self {
        self.fails = Some(Which::All);
        self
    }

    /// Fails the Effect a per-file run hands it for `file` alone.
    #[must_use]
    pub const fn failed_for(mut self, file: &'static str) -> Self {
        self.fails = Some(Which::For(file));
        self
    }

    /// Never ends of itself: it is stopped at its deadline.
    #[must_use]
    pub const fn hung(mut self) -> Self {
        self.hangs = Some(Which::All);
        self
    }

    /// Hangs on the Effect a per-file run hands it for `file` alone.
    #[must_use]
    pub const fn hung_for(mut self, file: &'static str) -> Self {
        self.hangs = Some(Which::For(file));
        self
    }

    /// Stopped, dies after `dies` ms, as a command that cleans up on its SIGTERM: under the grace
    /// the daemon gives it before its SIGKILL.
    #[must_use]
    pub const fn dying(mut self, dies: u64) -> Self {
        self.dies = dies;
        self
    }

    /// How `effect`'s command ends where its deadline is `deadline` ms after its start: stopped there
    /// where it would run past it, a stop failing it whatever it exits with; otherwise as the
    /// scenario says, a failure an exit status of 1.
    pub(super) fn exit(self, effect: &Effect, deadline: u64) -> Exit {
        if self.hangs.is_some_and(|hangs| hangs.holds(effect)) || self.lasts > deadline {
            let outcome = EffectOutcome::Failed(Termination::Stopped);
            return Exit { after: deadline + self.dies, outcome };
        }
        let outcome = if self.fails.is_some_and(|fails| fails.holds(effect)) {
            EffectOutcome::Failed(Termination::Exit { code: 1 })
        } else {
            EffectOutcome::Ok
        };
        Exit { after: self.lasts, outcome }
    }
}

impl fmt::Display for Command {
    /// As the trace says it at its fire.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.hangs {
            Some(Which::All) => f.write_str("hung"),
            Some(Which::For(file)) => write!(f, "for {} ms, {file} hung", self.lasts),
            None => write!(f, "for {} ms", self.lasts),
        }
    }
}
