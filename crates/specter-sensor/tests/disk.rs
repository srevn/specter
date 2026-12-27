//! The platform's own watcher and walker beside the disk a test states
//! ([`specter_core::testkit::DiskWatcher`]), over a directory made as it is: the same edits, asks,
//! let-gos, looks, reads and drains put to both are answered alike. What an engine test shows over
//! a stated disk is what a daemon does as far as this holds.
//!
//! An act is left out where the stated disk models nothing of it, or where the two kernels part:
//! each condition that leaves one out says which.

use crossbeam::channel::{Receiver, unbounded};
use proptest::prelude::*;
use proptest::sample::select;
use specter_core::testkit::{
    DiskWatcher, anchor_file_request, entry_path, key, non_zero, root_path, subtree_walk,
};
use specter_core::{
    ChildEntry, ClassSet, DirChild, DirSnapshot, EntryKind, EntryPath, EntryStat, FsEvent,
    FsIdentity, LeafEntry, NonEmptyPathSet, ProbeCorrelation, ProbeOutcome, ProbeRead,
    ProbeRequest, ProbeResponse, ProofAuthority, ProofObligation, ResourceId, Stamp, SubtreeWalk,
    WatchId, WatchOutcome, Watcher, WatcherEvent, splice,
};
use specter_sensor::testkit::{EngineIn, ModeGuard, kernel};
use specter_sensor::{
    DefaultWatcher, Descriptors, FsWatcher, Prober, WorkerProber, default_watcher,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tempfile::TempDir;

/// The paths an act names: `/`, which none edits, and seven below it.
const PATHS: [&str; 8] = ["/", "/a", "/b", "/a/a", "/a/b", "/b/a", "/a/a/a", "/a/a/b"];

/// What both sides begin with, each path a file.
const TREE: [&str; 3] = ["/a/a/a", "/a/b", "/b"];

const MASKS: [ClassSet; 5] = [
    ClassSet::EMPTY,
    ClassSet::STRUCTURE,
    ClassSet::CONTENT,
    ClassSet::METADATA,
    ClassSet::DEFAULT_PER_FILE,
];

/// Whether the platform's watcher is inotify's. What is left out under it alone, the stated disk
/// answers as kqueue does.
const ON_INOTIFY: bool = cfg!(target_os = "linux");

/// What is put to both sides, at the paths it names. An edit the file system refuses there, or that
/// does not state what a path holds, is made on neither.
#[derive(Clone, Debug)]
enum Act {
    Create(&'static str, EntryKind),
    Append(&'static str),
    /// A file given another mode; a directory closed, or a closed one opened.
    Chmod(&'static str),
    /// A file written and given another mode, told in one drain.
    Rewrite(&'static str),
    Remove(&'static str),
    /// Another file renamed over a file; a directory removed, and another made at its name.
    Replace(&'static str),
    Rename(&'static str, &'static str),
    /// The last rename undone.
    RenameBack,
    Ask(&'static str, ClassSet),
    LetGo(&'static str),
    /// The first path's tree walked for those of the others that lie in it, or whole for none.
    Walk(&'static str, Vec<&'static str>),
    Drain,
}

fn any_path() -> impl Strategy<Value = &'static str> {
    select(&PATHS[..])
}

fn any_ask() -> impl Strategy<Value = Act> {
    (any_path(), select(&MASKS[..])).prop_map(|(path, events)| Act::Ask(path, events))
}

fn any_act() -> impl Strategy<Value = Act> {
    let edited = || select(&PATHS[1..]);
    let kind = prop_oneof![
        5 => Just(EntryKind::File),
        5 => Just(EntryKind::Dir),
        1 => Just(EntryKind::Symlink),
        1 => Just(EntryKind::Special),
    ];
    prop_oneof![
        12 => (edited(), kind).prop_map(|(path, kind)| Act::Create(path, kind)),
        8 => edited().prop_map(Act::Append),
        4 => edited().prop_map(Act::Chmod),
        4 => edited().prop_map(Act::Rewrite),
        5 => edited().prop_map(Act::Remove),
        5 => edited().prop_map(Act::Replace),
        24 => (edited(), edited()).prop_map(|(from, to)| Act::Rename(from, to)),
        12 => Just(Act::RenameBack),
        20 => any_ask(),
        1 => any_path().prop_map(Act::LetGo),
        5 => (select(&["/", "/a"][..]), prop::collection::vec(any_path(), 0..3))
            .prop_map(|(anchor, paths)| Act::Walk(anchor, paths)),
        10 => Just(Act::Drain),
    ]
}

/// The slot `path` is asked for by: its place among those an act names.
fn slot(path: &str) -> ResourceId {
    let place = PATHS.iter().position(|named| *named == path).expect("a path an act names");
    key(place as u64 + 1)
}

/// What a drain hands over, by path: each side has an order of its own.
fn by_path(events: Vec<WatcherEvent>) -> Vec<(&'static str, FsEvent)> {
    let told = |event| match event {
        WatcherEvent::Fs { resource, event } => {
            let path = PATHS.into_iter().find(|path| slot(path) == resource);
            (path.expect("a slot asked for"), event)
        }
        WatcherEvent::Overflow => panic!("the watcher overflowed"),
    };
    let mut told: Vec<_> = events.into_iter().map(told).collect();
    told.sort_by_key(|&(path, _)| path);
    told
}

/// One side, by where its `/` lies and by what it has shown: its objects, each by the number it was
/// first shown under, for the identities a side gives are its own; and its last view of each anchor's
/// tree, which the next walk there stands on.
struct Side {
    root: PathBuf,
    objects: BTreeMap<FsIdentity, usize>,
    views: BTreeMap<Arc<Path>, Arc<DirSnapshot>>,
}

impl Side {
    const fn new(root: PathBuf) -> Self {
        Self { root, objects: BTreeMap::new(), views: BTreeMap::new() }
    }

    /// Where `path` lies here.
    fn place(&self, path: &str) -> PathBuf {
        entry_path(&path[1..]).under(&self.root).into_owned()
    }

    fn object(&mut self, fs_id: FsIdentity) -> usize {
        let next = self.objects.len();
        *self.objects.entry(fs_id).or_insert(next)
    }

    fn bound(&mut self, outcome: WatchOutcome) -> String {
        match outcome {
            WatchOutcome::Kept(stat) => format!("kept on {}", self.stat(stat)),
            WatchOutcome::Placed(stat) => format!("placed on {}", self.stat(stat)),
            WatchOutcome::Vanished | WatchOutcome::Failed(_) => format!("{outcome:?}"),
        }
    }

    fn stat(&mut self, stat: EntryStat) -> String {
        match stat {
            EntryStat::Dir(dir) => format!("directory #{}", self.object(dir.fs_id())),
            EntryStat::File { fs_id, stamp } => {
                format!("file #{} of {}", self.object(fs_id), stamp.size())
            }
        }
    }

    /// The walk of `anchor`'s tree for those of `paths` that lie in it, as the engine sends one:
    /// whole over no view, or for no path; else for their chains, rooted at the deepest directory
    /// on the way to them all that the view lists.
    fn walk_request(&self, anchor: &str, paths: &[&str]) -> ProbeRequest {
        let anchor_path = self.place(anchor);
        let paths = paths.iter().map(|path| self.place(path));
        let chains = paths.filter(|path| path.starts_with(&anchor_path)).map(Arc::from).collect();
        let view = self.views.get(&*anchor_path);
        let (at, prior, obligation) = match view.zip(NonEmptyPathSet::new(chains)) {
            Some((view, chains)) => {
                let (mut at, mut listing) = (EntryPath::BASE, view);
                let way = chains.lowest_common_ancestor().strip_prefix(&anchor_path);
                for name in way.expect("in its tree").iter().filter_map(OsStr::to_str) {
                    let Some(below) = listing.find_covered_dir(name) else { break };
                    (at, listing) = (at.child(name), below);
                }
                (at, Some(Arc::clone(listing)), ProofObligation::Chains(chains))
            }
            None => (EntryPath::BASE, view.cloned(), ProofObligation::Whole),
        };
        ProbeRequest {
            owner: WatchId::default(),
            correlation: ProbeCorrelation::default(),
            anchor_path: Arc::from(anchor_path),
            read: ProbeRead::Subtree(SubtreeWalk { root: at, prior, obligation, ..subtree_walk() }),
        }
    }

    /// The answer to `request`, taken into the view it was for: of a walk a line an entry, by its
    /// path below the anchor, then a line for each directory it could not read.
    fn read(&mut self, request: &ProbeRequest, outcome: ProbeOutcome) -> Vec<String> {
        let anchor = &request.anchor_path;
        match (&request.read, outcome) {
            (ProbeRead::Subtree(walk), ProbeOutcome::SubtreeProven { snapshot, authority }) => {
                let mut lines = Vec::new();
                self.list(&snapshot, &walk.root, &mut lines);
                if let ProofAuthority::Undischarged { denied } = authority {
                    let below = |dir: &Arc<Path>| dir.strip_prefix(anchor).map(Path::to_path_buf);
                    lines.extend(denied.iter().map(|dir| format!("unread: {:?}", below(dir))));
                }
                let view = match self.views.get(anchor) {
                    Some(view) => {
                        let grafted = splice(view, walk.root.segments(), snapshot);
                        grafted.expect("a walk roots where the view lists").0
                    }
                    None => snapshot,
                };
                self.views.insert(Arc::clone(anchor), view);
                lines
            }
            (ProbeRead::AnchorFile, ProbeOutcome::AnchorOk(leaf)) => vec![self.leaf(&leaf)],
            (_, outcome) => vec![format!("{outcome:?}")],
        }
    }

    fn list(&mut self, dir: &DirSnapshot, at: &EntryPath, lines: &mut Vec<String>) {
        lines.push(format!("/{at} #{}", self.object(dir.root_metadata().fs_id())));
        for (name, entry) in dir.entries() {
            let at = at.child(name);
            match entry {
                ChildEntry::Leaf(leaf) => lines.push(format!("/{at} {}", self.leaf(leaf))),
                ChildEntry::Dir(DirChild::Covered(listing)) => self.list(listing, &at, lines),
                ChildEntry::Dir(DirChild::Denied(fs_id)) => {
                    lines.push(format!("/{at} #{} denied", self.object(*fs_id)));
                }
                ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
                    lines.push(format!("/{at} #{} uncovered", self.object(*fs_id)));
                }
            }
        }
    }

    /// What a link or a FIFO is stamped is no part of what a stated one says.
    fn leaf(&mut self, leaf: &LeafEntry) -> String {
        let size = leaf.stamp().filter(|_| leaf.kind() == EntryKind::File).map(Stamp::size);
        format!("{:?} #{} of {size:?}", leaf.kind(), self.object(leaf.fs_id()))
    }
}

/// A disk stated and one made, each under a watcher and a walker of its own.
struct Twin {
    stated: DiskWatcher,
    watcher: DefaultWatcher,
    prober: WorkerProber,
    answers: Receiver<ProbeResponse>,
    /// The stated disk's side, then the made one's.
    sides: [Side; 2],
    /// The last rename made, by the name it left and the one it gave.
    renamed: Option<(&'static str, &'static str)>,
    /// The directories closed on both sides, each open again as its guard drops: before the scratch
    /// directory goes, which has to list them.
    closed: BTreeMap<&'static str, ModeGuard>,
    scratch: TempDir,
}

impl Twin {
    /// Both kernels hold no more than `share` watches, where it says any: on kqueue alone, whose
    /// share is the process's own. inotify's limit is the user's.
    fn new(share: Option<usize>) -> Self {
        let (sink, answers) = unbounded();
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let mut stated = DiskWatcher::new(TREE);
        let (mut watcher, descriptors) = default_watcher(0).expect("a watcher");
        if let Some((share, Descriptors { left, .. })) = share.zip(descriptors) {
            stated.disk_mut().limit_watches(share);
            watcher = default_watcher(left - share).expect("a watcher").0;
        }
        let twin = Self {
            stated,
            watcher,
            prober: WorkerProber::new(EngineIn(sink), non_zero(1)).expect("a worker"),
            answers,
            sides: [Side::new("/".into()), Side::new(scratch.path().join("disk"))],
            renamed: None,
            closed: BTreeMap::new(),
            scratch,
        };
        for file in TREE.map(|path| twin.made(path)) {
            fs::create_dir_all(file.parent().expect("a directory holds it")).expect("made");
            File::create(file).expect("made");
        }
        twin
    }

    /// Where `path` of the stated disk is made.
    fn made(&self, path: &str) -> PathBuf {
        self.sides[1].place(path)
    }

    /// What the disk made holds at `path`, where it lets a look through.
    fn kind(&self, path: &str) -> Option<EntryKind> {
        Some(fs::symlink_metadata(self.made(path)).ok()?.file_type().into())
    }

    /// Whether `path` is a closed directory, or holds one: `rm -rf` would take it in part, and the
    /// guards go by path.
    fn holds_closed(&self, path: &str) -> bool {
        self.closed.keys().any(|dir| Path::new(dir).starts_with(path))
    }

    /// `act` put to both sides, and what each answers compared.
    fn put(&mut self, act: &Act) {
        match *act {
            Act::Create(path, kind) => {
                let made = self.made(path);
                let disk = self.stated.disk_mut();
                let created = match kind {
                    EntryKind::File => File::create_new(made).map(|_| disk.create(path)),
                    EntryKind::Dir => {
                        fs::create_dir(made).map(|()| disk.create(&format!("{path}/")))
                    }
                    EntryKind::Symlink => symlink("nowhere", made).map(|()| disk.symlink(path)),
                    EntryKind::Special => kernel::make_fifo(&made).map(|()| disk.fifo(path)),
                };
                if created.is_ok() {
                    self.number_anew(path);
                }
            }
            Act::Append(path) => {
                if self.kind(path) == Some(EntryKind::File) {
                    self.append(path);
                }
            }
            Act::Chmod(path) => match self.kind(path) {
                Some(EntryKind::File) if self.is_seen_alike(path) => self.chmod(path),
                Some(EntryKind::Dir) if self.closed.remove(path).is_some() => {
                    self.stated.disk_mut().open(path);
                }
                Some(EntryKind::Dir) => {
                    self.closed.insert(path, ModeGuard::set(&self.made(path), 0o000));
                    self.stated.disk_mut().close(path);
                }
                _ => {}
            },
            Act::Rewrite(path) => {
                if self.kind(path) == Some(EntryKind::File) && self.is_seen_alike(path) {
                    self.append(path);
                    self.chmod(path);
                }
            }
            Act::Remove(path) => {
                if let Some(kind) = self.kind(path)
                    && !self.holds_closed(path)
                {
                    let made = self.made(path);
                    let gone = match kind {
                        EntryKind::Dir => fs::remove_dir_all(made),
                        _ => fs::remove_file(made),
                    };
                    gone.expect("goes");
                    self.stated.disk_mut().remove(path);
                }
            }
            Act::Replace(path) => {
                let made = self.made(path);
                match self.kind(path) {
                    Some(EntryKind::File) => {
                        let size = fs::metadata(&made).expect("stats").len();
                        let saved = made.with_extension("saved");
                        fs::write(&saved, "a".repeat(size.try_into().expect("small")))
                            .expect("saved");
                        fs::rename(saved, made).expect("replaces it");
                        self.stated.disk_mut().replace(path);
                    }
                    Some(EntryKind::Dir) if !self.holds_closed(path) => {
                        fs::remove_dir_all(&made).expect("goes");
                        fs::create_dir(made).expect("made again");
                        self.stated.disk_mut().remove(path);
                        self.stated.disk_mut().create(&format!("{path}/"));
                    }
                    _ => return,
                }
                self.number_anew(path);
            }
            Act::Rename(from, to) => self.rename(from, to),
            Act::RenameBack => {
                if let Some((from, to)) = self.renamed {
                    self.rename(to, from);
                }
            }
            Act::Ask(path, events) => self.ask(path, events),
            Act::LetGo(path) => {
                self.stated.unwatch(slot(path));
                self.watcher.unwatch(slot(path));
            }
            Act::Walk(anchor, ref paths) => self.walk(anchor, paths),
            Act::Drain => self.drain(),
        }
    }

    /// An object was made at `path`. A volume may give it the number of one that went, by which a
    /// walker takes a directory for the one its earlier listing is of (`prober/walk.rs
    /// probe_subtree`); a stated disk hands none on, so what either side has shown is forgotten then.
    fn number_anew(&mut self, path: &str) {
        let made = fs::symlink_metadata(self.made(path)).expect("just made");
        if self.sides[1].objects.contains_key(&FsIdentity::from_metadata(&made)) {
            for side in &mut self.sides {
                side.objects.clear();
                side.views.clear();
            }
        }
    }

    /// Each watch on the file at `path`: the name it was put on, and whether it last saw the file
    /// as it stands.
    ///
    /// A look tells what moved since the last, and the kernels look apart: kqueue by the descriptor,
    /// wherever the file's name went; inotify by the watch's own name, and at every record of the
    /// file, those that another slot asked for among them. So of a watch that has not seen the file
    /// as it stands, one of them may have told already what the other tells yet.
    fn watches_on(&self, path: &str) -> Vec<(&Path, bool)> {
        let read = anchor_file_request(WatchId::default(), Path::new(path), 0);
        let ProbeOutcome::AnchorOk(file) = self.stated.disk().probe(&read) else {
            return Vec::new();
        };
        let is_seen =
            |seen| matches!(seen, EntryStat::File { stamp, .. } if Some(stamp) == file.stamp());
        let on_it = self.stated.bound().filter(|(_, _, seen)| seen.fs_id() == file.fs_id());
        on_it.map(|(_, at, seen)| (at, is_seen(seen))).collect()
    }

    /// Whether a change of mode is told alike of the file at `path`, once what waits is drained:
    /// each watch on it has seen it as it stands ([`Self::watches_on`]), and, on inotify, is at its
    /// name, for a mode's record of a file its watch's name does not hold says there that the file
    /// was removed (`inotify/watcher.rs InotifyEntry::event`).
    fn is_seen_alike(&mut self, path: &str) -> bool {
        if self.watches_on(path).iter().any(|&(_, is_seen)| !is_seen) {
            self.drain();
        }
        let is_home = |at: &Path| at == Path::new(path);
        self.watches_on(path).iter().all(|&(at, is_seen)| is_seen && (!ON_INOTIFY || is_home(at)))
    }

    fn append(&mut self, path: &str) {
        let file = OpenOptions::new().append(true).open(self.made(path));
        let mut file = file.expect("opens");
        file.write_all(b"a").expect("appends");
        let size = file.metadata().expect("stats").len();
        self.stated.disk_mut().write(path, size);
    }

    /// The file at `path` given another mode, and told of at once: where its name goes, or its way
    /// closes, before the drain, inotify reads that into the record; and the stated disk tells no
    /// mode to a watch widened to `metadata` before it.
    fn chmod(&mut self, path: &str) {
        let made = self.made(path);
        let now = fs::metadata(&made).expect("stats").permissions().mode();
        fs::set_permissions(made, Permissions::from_mode(now ^ 0o010)).expect("takes its mode");
        self.stated.disk_mut().chmod(path);
        self.drain();
    }

    /// Not over a taken name, which a stated disk does not state; nor a file home to a watch that
    /// has not seen it as it stands ([`Self::watches_on`]).
    fn rename(&mut self, from: &'static str, to: &'static str) {
        if self.kind(to).is_some()
            || self.holds_closed(from)
            || self.watches_on(from).contains(&(Path::new(to), false))
        {
            return;
        }
        if fs::rename(self.made(from), self.made(to)).is_ok() {
            self.stated.disk_mut().rename(from, to);
            self.renamed = Some((from, to));
        }
    }

    /// `path`'s slot asked for `events`; not at a link or a FIFO, whose answer over a stated disk
    /// is a test's to set.
    ///
    /// inotify's one watch of an object hears what any add of it has asked for, whichever slot's,
    /// and whatever a slot gave up since (`inotify/watches.rs KernelWatch::heard`): a class asked
    /// for anew is told of what came before the ask, unless a drain has judged that. And a class it
    /// does not hear wants an add, which a closed directory refuses, where kqueue registers by the
    /// descriptor it holds (`Watches::standing`).
    fn ask(&mut self, path: &str, events: ClassSet) {
        if matches!(self.kind(path), Some(EntryKind::Symlink | EntryKind::Special)) {
            return;
        }
        if ON_INOTIFY && let Some(heard) = self.stated.watched(path) {
            let widened = events - heard;
            if widened.contains(ClassSet::STRUCTURE) && self.closed.contains_key(path) {
                return;
            }
            if !widened.is_empty() {
                self.drain();
            }
        }
        let [stated, made] = &mut self.sides;
        let on_stated = self.stated.watch(slot(path), &Arc::from(stated.place(path)), events);
        let on_made = self.watcher.watch(slot(path), &Arc::from(made.place(path)), events);
        assert_eq!(stated.bound(on_stated), made.bound(on_made), "{path} asked for {events:?}");
    }

    fn drain(&mut self) {
        let mut told = Vec::new();
        self.watcher.drain_ready(&mut told).expect("the watcher drains");
        assert_eq!(by_path(self.stated.drain()), by_path(told), "a drain");

        // inotify holds one watch an object, whatever slots hear by it.
        let slots = self.stated.bound().count();
        let objects: BTreeSet<_> = self.stated.bound().map(|(_, _, seen)| seen.fs_id()).collect();
        let held = if ON_INOTIFY { objects.len() } else { slots };
        assert_eq!(held, self.watcher.count().held, "the watches held after a drain");
    }

    /// Each side read as `request` has it, the two answers compared.
    fn read(&mut self, request: impl Fn(&Side) -> ProbeRequest) {
        let [on_stated, on_made] = self.sides.each_ref().map(request);
        self.prober.submit(on_made.clone());
        let by_walker = self.answers.recv().expect("the walker answers").outcome;
        let by_disk = self.stated.disk().probe(&on_stated);
        let [stated, made] = &mut self.sides;
        assert_eq!(
            stated.read(&on_stated, by_disk),
            made.read(&on_made, by_walker),
            "a read at {}",
            root_path(&on_stated).display()
        );
    }

    fn walk(&mut self, anchor: &str, paths: &[&str]) {
        self.read(|side| side.walk_request(anchor, paths));
        self.pass_an_instant();
    }

    /// What is left is told; the tree is walked for its root alone, which reads below it only where
    /// a stamp moved, and then whole; and each path is looked at, and read as a file anchor.
    fn finish(mut self) {
        self.drain();
        for paths in [&["/"][..], &[]] {
            self.walk("/", paths);
        }
        for path in PATHS {
            let made = self.watcher.look(&self.made(path));
            assert_eq!(self.stated.look(Path::new(path)), made, "a look at {path}");
            self.read(|side| anchor_file_request(WatchId::default(), &side.place(path), 0));
        }
    }

    /// Wait until the volume stamps a change otherwise than any before: one that stamps by the tick
    /// would give an entry made in this one the stamp its directory was walked under.
    fn pass_an_instant(&self) {
        let clock = self.scratch.path().join("clock");
        let stamp = || -> SystemTime {
            fs::write(&clock, "a").expect("written");
            fs::metadata(&clock).and_then(|clock| clock.modified()).expect("stats")
        };
        let now = stamp();
        while stamp() == now {}
    }
}

proptest! {
    /// Both sides answer alike, whatever is asked for over the tree they begin with, and whatever
    /// is put to them after; in one case of four where the kernel holds few watches.
    #[test]
    fn the_platform_answers_as_the_stated_disk(
        share in prop::option::weighted(0.25, 0..PATHS.len()),
        asks in prop::collection::vec(any_ask(), 0..12),
        acts in prop::collection::vec(any_act(), 1..120),
    ) {
        let mut twin = Twin::new(share);
        for act in asks.iter().chain(&acts) {
            twin.put(act);
        }
        twin.finish();
    }
}
