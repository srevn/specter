//! A disk a test states, under the watches a kernel holds on it ([`Disk`]), and the watcher that
//! answers from it ([`DiskWatcher`]).

use crate::testkit::anchor_ok;
use crate::{
    ChildEntry, ClassSet, Departure, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryStat,
    FsEvent, FsIdentity, LeafEntry, LookOutcome, PriorDir, ProbeFailure, ProbeOutcome, ProbeRead,
    ProbeRequest, ProofAuthority, ProofObligation, ResourceId, ScanPath, Stamp, SubtreeWalk,
    WatchFailure, WatchOutcome, Watcher, WatcherEvent,
};
use compact_str::CompactString;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a closed directory refuses the daemon with: `EACCES`, 13 on every supported kernel, written
/// as a number since core names no `libc`.
const EACCES: i32 = 13;

/// An ask refused by a directory closed to the daemon.
const CLOSED: WatchOutcome = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: EACCES });

/// What a test states the world is: every path it holds, each naming an object of its own, and the
/// watches a kernel holds on those objects.
///
/// A name keeps its object until an edit says another took it, and an edit moves the stamps a kernel
/// moves: an entry made, replaced or gone its directory's mtime, a write its file's. Every object
/// is on one device.
///
/// Its watcher makes it from paths ([`DiskWatcher::new`]): `"/w/"` a directory, `"/w/a"` a regular
/// file of no bytes, and a path's ancestors directories, each made in turn ([`Self::create`]). A
/// path that is not absolute, or one under a file, states no disk and panics. An edit that states
/// nothing panics, naming its path, and an edit makes no parent: each directory made is an edit of
/// its own, as each is a kernel's report of its own.
///
/// A directory may be closed to the daemon ([`Self::close`]); a test goes on editing what it holds,
/// as its owner does. A second link and a mount are not modelled.
///
/// An edit raises what a kernel raises, of each object it touches. A watch on the object hears of
/// it what it is registered for, from its bind on and wherever the object's name goes, and tells it
/// at the next drain ([`DiskWatcher::drain`]). An edit's words come in the order macOS and Linux
/// say them: a listing before the object renamed or replaced in it (xnu `bsd/vfs/kpi_vfs.c
/// post_rename`, Linux `include/linux/fsnotify.h fsnotify_move`), and after one removed from it
/// (`VNOP_REMOVE`, `d_delete_notify`), where FreeBSD says the listing first (`sys/kern/vfs_subr.c
/// vop_remove_post`).
#[derive(Debug)]
pub struct Disk {
    /// `/`, a directory, and through it every object the disk holds.
    root: Object,
    /// The inode the last object made took.
    inode: u64,
    /// The mtime the last edit gave what it moved.
    clock: SystemTime,
    /// The watches a kernel holds on the disk's objects, by the slot each was put for.
    watches: BTreeMap<ResourceId, WatchedObject>,
    /// What each watch heard since the last drain, in the order it was raised.
    notes: Vec<(ResourceId, FsEvent)>,
}

/// What a name on a disk names.
#[derive(Debug)]
enum Object {
    Dir(Dir),
    /// A regular file, a symbolic link or a special file.
    Leaf(LeafEntry),
}

/// A directory on a disk: its identity, its mtime, each object it holds by name, and whether it is
/// closed to the daemon.
#[derive(Debug)]
struct Dir {
    fs_id: FsIdentity,
    mtime: SystemTime,
    entries: BTreeMap<CompactString, Object>,
    closed: bool,
}

/// A slot's watch, on one object wherever its name goes: the name it was put on, the classes it is
/// registered for, and the object's stat, as it was bound or a drain last looked. An ask that keeps
/// it leaves that stat, for what it heard before is judged against what was seen before.
#[derive(Debug)]
struct WatchedObject {
    path: Arc<Path>,
    events: ClassSet,
    stat: EntryStat,
}

impl Disk {
    /// A disk holding `paths` and their ancestors ([`Disk`]).
    fn new<const N: usize>(paths: [&str; N]) -> Self {
        let root = Object::Dir(Dir::new(FsIdentity::synthetic(1, 0), UNIX_EPOCH));
        let mut disk =
            Self { root, inode: 1, clock: UNIX_EPOCH, watches: BTreeMap::new(), notes: Vec::new() };
        for path in paths {
            // Each directory on the way, as its path to the `/` that ends it, then a file's own.
            let dirs = path.match_indices('/').skip(1).map(|(end, _)| &path[..=end]);
            for stated in dirs.chain((!path.ends_with('/')).then_some(path)) {
                match disk.find(Path::new(stated)) {
                    None => disk.create(stated),
                    Some(object) => assert_eq!(
                        matches!(object, Object::Dir(_)),
                        stated.ends_with('/'),
                        "{path} states {stated} as another kind than the disk holds there"
                    ),
                }
            }
        }
        disk
    }

    /// A regular file of no bytes at `path`, or a directory where `path` ends in `/`.
    pub fn create(&mut self, path: &str) {
        let object = if path.ends_with('/') {
            Object::Dir(Dir::new(self.next_fs_id(), self.next_mtime()))
        } else {
            self.new_leaf(EntryKind::File, 0)
        };
        self.put(path, object);
    }

    /// A symbolic link at `path`, which nothing on the disk follows.
    pub fn symlink(&mut self, path: &str) {
        let link = self.new_leaf(EntryKind::Symlink, 0);
        self.put(path, link);
    }

    /// A FIFO at `path`: a special file, which no watch is put on.
    pub fn fifo(&mut self, path: &str) {
        let fifo = self.new_leaf(EntryKind::Special, 0);
        self.put(path, fifo);
    }

    /// The regular file at `path` written: its own object still, at `size` bytes, its mtime moved.
    pub fn write(&mut self, path: &str, size: u64) {
        let mtime = self.next_mtime();
        let file = self.file_mut(path);
        let fs_id = file.fs_id();
        *file = LeafEntry::synthetic(EntryKind::File, size, mtime, fs_id);
        self.raise(fs_id, FsEvent::Changed(ClassSet::CONTENT));
    }

    /// The regular file at `path` given another mode, which no read compares.
    pub fn chmod(&mut self, path: &str) {
        let fs_id = self.file_mut(path).fs_id();
        self.raise(fs_id, FsEvent::Changed(ClassSet::METADATA));
    }

    /// What `path` names gone, and everything under it, as `rm -rf` takes them: each entry of a
    /// directory before it.
    pub fn remove(&mut self, path: &str) {
        let (fs_id, entries) = match self.find(Path::new(path)) {
            Some(Object::Dir(dir)) => (dir.fs_id, dir.entries.keys().cloned().collect()),
            Some(Object::Leaf(leaf)) => (leaf.fs_id(), Vec::new()),
            None => panic!("{path} names nothing"),
        };
        for entry in entries {
            self.remove(&format!("{path}/{entry}"));
        }
        self.raise(fs_id, FsEvent::Gone(Departure::Removed));
        self.take(path);
    }

    /// The regular file at `path` replaced, as an atomic save replaces it: another file of its size
    /// under the name.
    pub fn replace(&mut self, path: &str) {
        let file = self.file_mut(path);
        let (fs_id, size) = (file.fs_id(), file.stamp().map_or(0, Stamp::size));
        let saved = self.new_leaf(EntryKind::File, size);
        self.take(path);
        self.put(path, saved);
        self.raise(fs_id, FsEvent::Gone(Departure::Removed));
    }

    /// The object at `from`, and everything under it, under the name `to`, which names nothing: its
    /// own object still. No kernel tells what lies under a directory that it was renamed.
    pub fn rename(&mut self, from: &str, to: &str) {
        let object = self.take(from);
        let fs_id = object.fs_id();
        self.put(to, object);
        self.raise(fs_id, FsEvent::Gone(Departure::Renamed));
    }

    /// The directory at `path` closed to the daemon, as `chmod 000` closes it to one that is not
    /// root: no walk lists it, no watch is put on it, and nothing below it is found by its path.
    /// What it holds and its mtime stand, and nothing is raised, for no directory's watch hears its
    /// attributes.
    pub fn close(&mut self, path: &str) {
        self.dir_mut(path).closed = true;
    }

    /// The directory at `path`, closed ([`Self::close`]), open again.
    pub fn open(&mut self, path: &str) {
        self.dir_mut(path).closed = false;
    }

    /// What a walk of the disk answers `request`, as the walker answers it: a subtree by its root's
    /// listing under the request's scan, each entry's place counted from the anchor, `Vanished` where
    /// the root is no directory, or, below the anchor, another than the walk's earlier listing is
    /// of; a file anchor by its leaf, `Vanished` where it is no regular file. A read whose way
    /// crosses a symbolic link is `Vanished`, where the walker follows the link.
    ///
    /// A directory the walk owes no read is its earlier listing, as the walker leaves it, so a test
    /// of what a read finds is a test of what it asked for. One closed to it is its earlier listing
    /// too, or its identity alone, denied, and the certificate names it, but where the earlier
    /// listing holds it denied already. A root below a closed directory, or closed with no earlier
    /// listing to stand in for it, is refused.
    #[must_use]
    pub fn probe(&self, request: &ProbeRequest) -> ProbeOutcome {
        match &request.read {
            ProbeRead::Subtree(walk) => {
                let root = walk.root.under(&request.anchor_path);
                let dir = match self.look_up(&root) {
                    Ok(Some(Object::Dir(dir))) => dir,
                    Ok(Some(Object::Leaf(_)) | None) => return ProbeOutcome::Vanished,
                    Err(failure) => return ProbeOutcome::Failed(failure),
                };
                let prior = PriorDir::root(walk.prior.as_ref(), dir.fs_id);
                if !walk.root.is_base() && prior.listing().is_none() {
                    return ProbeOutcome::Vanished;
                }
                let mut relative = ScanPath::default();
                for segment in walk.root.segments() {
                    relative.push(segment);
                }
                let mut denied = BTreeSet::new();
                match dir.answer(walk, &root, &mut relative, prior, &mut denied) {
                    Some(snapshot) => ProbeOutcome::SubtreeProven {
                        snapshot,
                        authority: ProofAuthority::certify(denied),
                    },
                    None => ProbeOutcome::Failed(ProbeFailure::Denied { errno: EACCES }),
                }
            }
            ProbeRead::AnchorFile => match self.look_up(&request.anchor_path) {
                Ok(Some(Object::Leaf(leaf))) if leaf.kind() == EntryKind::File => {
                    anchor_ok(leaf.clone())
                }
                Ok(Some(Object::Leaf(_) | Object::Dir(_)) | None) => ProbeOutcome::Vanished,
                Err(failure) => ProbeOutcome::Failed(failure),
            },
        }
    }

    /// `event` raised of the object `on`, and heard by each watch on it that is registered for it.
    fn raise(&mut self, on: FsIdentity, event: FsEvent) {
        for (&slot, watch) in &self.watches {
            if watch.stat.fs_id() == on && watch.hears(event) {
                self.notes.push((slot, event));
            }
        }
    }

    /// What a kernel answers an ask for `resource`'s watch at `path`.
    fn bind(&self, resource: ResourceId, path: &Path) -> WatchOutcome {
        let object = match self.look_up(path) {
            Ok(Some(object)) => object,
            Ok(None) => return WatchOutcome::Vanished,
            Err(_) => return CLOSED,
        };
        let Some(stat) = object.stat() else {
            panic!(
                "a watch asked at {}, a {:?}: the disk binds no watch there, so the test sets its \
                 answer (answer_next)",
                path.display(),
                object.kind(),
            )
        };
        match self.watches.get(&resource) {
            // With no open of its object, which a closed directory refuses.
            Some(watch) if watch.stat.fs_id() == stat.fs_id() => WatchOutcome::Kept(stat),
            _ if matches!(object, Object::Dir(dir) if dir.closed) => CLOSED,
            _ => WatchOutcome::Placed(stat),
        }
    }

    /// `resource`'s watch put on another object: the one it held goes.
    fn place(&mut self, resource: ResourceId, watch: WatchedObject) {
        self.unwatch(resource);
        self.watches.insert(resource, watch);
    }

    /// `resource`'s watch let go of, where it holds one, and what it heard with it.
    fn unwatch(&mut self, resource: ResourceId) {
        self.watches.remove(&resource);
        self.notes.retain(|&(slot, _)| slot != resource);
    }

    /// What the watches heard since the last drain, one event at most a slot, the slots as they were
    /// first heard ([`WatchedObject::judge`]). A watch whose event ends it goes
    /// ([`FsEvent::ends_watch`]).
    fn drain(&mut self) -> Vec<WatcherEvent> {
        let mut events = Vec::new();
        while let Some(&(resource, _)) = self.notes.first() {
            let notes = self.notes.extract_if(.., |(slot, _)| *slot == resource);
            let heard: Vec<FsEvent> = notes.map(|(_, event)| event).collect();
            let named = self.named(resource);
            let watch = self.watches.get_mut(&resource).expect("a slot that heard holds a watch");
            let Some(event) = watch.judge(&heard, named) else { continue };
            if event.ends_watch() {
                self.unwatch(resource);
            }
            events.push(WatcherEvent::Fs { resource, event });
        }
        events
    }

    /// The stat of what `resource`'s watch is on, where the name it was put on holds that still: a
    /// look the way there refuses finds nothing.
    fn named(&self, resource: ResourceId) -> Option<EntryStat> {
        let watch = self.watches.get(&resource)?;
        let named = self.look_up(&watch.path).ok()??.stat()?;
        (named.fs_id() == watch.stat.fs_id()).then_some(named)
    }

    /// What the daemon's lookup of `path` finds ([`Self::find`]), refused where the way to it crosses
    /// a directory closed to it.
    fn look_up(&self, path: &Path) -> Result<Option<&Object>, ProbeFailure> {
        let is_closed = |dir: &Path| matches!(self.find(dir), Some(Object::Dir(dir)) if dir.closed);
        if path.ancestors().skip(1).any(is_closed) {
            Err(ProbeFailure::Denied { errno: EACCES })
        } else {
            Ok(self.find(path))
        }
    }

    /// What `path` names; `None` where nothing is there, or the way to it crosses a leaf.
    fn find(&self, path: &Path) -> Option<&Object> {
        names(path.to_str()?)?.try_fold(&self.root, |object, name| match object {
            Object::Dir(dir) => dir.entries.get(name),
            Object::Leaf(_) => None,
        })
    }

    /// The directory at `path`. Panics where `path` names none.
    fn dir_mut(&mut self, path: &str) -> &mut Dir {
        let (parent, name) = self.parent_mut(path);
        match parent.entries.get_mut(name) {
            Some(Object::Dir(dir)) => dir,
            Some(Object::Leaf(_)) | None => panic!("{path} names no directory"),
        }
    }

    /// The regular file at `path`. Panics where `path` names none.
    fn file_mut(&mut self, path: &str) -> &mut LeafEntry {
        let (parent, name) = self.parent_mut(path);
        match parent.entries.get_mut(name) {
            Some(Object::Leaf(file)) if file.kind() == EntryKind::File => file,
            Some(_) | None => panic!("{path} names no regular file"),
        }
    }

    /// `object` put under `path`, which names nothing: its directory's listing moves.
    fn put(&mut self, path: &str, object: Object) {
        let mtime = self.next_mtime();
        let (dir, name) = self.parent_mut(path);
        let Entry::Vacant(vacant) = dir.entries.entry(name.into()) else {
            panic!("{path} names an object already");
        };
        vacant.insert(object);
        dir.mtime = mtime;
        let listing = dir.fs_id;
        self.raise(listing, FsEvent::Changed(ClassSet::STRUCTURE));
    }

    /// What `path` names taken from under it: its directory's listing moves.
    fn take(&mut self, path: &str) -> Object {
        let mtime = self.next_mtime();
        let (dir, name) = self.parent_mut(path);
        let object = dir.entries.remove(name).unwrap_or_else(|| panic!("{path} names nothing"));
        dir.mtime = mtime;
        let listing = dir.fs_id;
        self.raise(listing, FsEvent::Changed(ClassSet::STRUCTURE));
        object
    }

    /// The directory that holds `path`'s name, and the name. Panics where none does: `path` is not
    /// absolute or is `/`, or its parent is absent or a file.
    fn parent_mut<'p>(&mut self, path: &'p str) -> (&mut Dir, &'p str) {
        let names: Vec<&str> =
            names(path).unwrap_or_else(|| panic!("{path} is not absolute")).collect();
        let Some((name, above)) = names.split_last() else {
            panic!("{path} is `/`, which no directory holds");
        };
        let parent = above.iter().try_fold(&mut self.root, |object, name| match object {
            Object::Dir(dir) => dir.entries.get_mut(*name),
            Object::Leaf(_) => None,
        });
        let Some(Object::Dir(dir)) = parent else {
            panic!("{path}: its parent is no directory of the disk");
        };
        (dir, name)
    }

    /// A leaf of `kind`, at `size` bytes, no name's yet.
    fn new_leaf(&mut self, kind: EntryKind, size: u64) -> Object {
        let (fs_id, mtime) = (self.next_fs_id(), self.next_mtime());
        Object::Leaf(LeafEntry::synthetic(kind, size, mtime, fs_id))
    }

    /// An identity no object of the disk has held.
    const fn next_fs_id(&mut self) -> FsIdentity {
        self.inode += 1;
        FsIdentity::synthetic(self.inode, 0)
    }

    /// The mtime an edit gives what it moves: a second past the last edit's.
    fn next_mtime(&mut self) -> SystemTime {
        self.clock += Duration::from_secs(1);
        self.clock
    }
}

impl Object {
    /// What a walk's `lstat` says the object is.
    const fn kind(&self) -> EntryKind {
        match self {
            Self::Dir(_) => EntryKind::Dir,
            Self::Leaf(leaf) => leaf.kind(),
        }
    }

    const fn fs_id(&self) -> FsIdentity {
        match self {
            Self::Dir(dir) => dir.fs_id,
            Self::Leaf(leaf) => leaf.fs_id(),
        }
    }

    /// What a bind's stat says of the object: `None` of one no watch is put on.
    const fn stat(&self) -> Option<EntryStat> {
        match self {
            Self::Dir(dir) => Some(EntryStat::Dir(dir.metadata())),
            Self::Leaf(leaf) => match (leaf.kind(), leaf.stamp()) {
                (EntryKind::File, Some(stamp)) => {
                    Some(EntryStat::File { fs_id: leaf.fs_id(), stamp })
                }
                _ => None,
            },
        }
    }
}

impl Dir {
    /// A directory of identity `fs_id` that holds nothing, open to the daemon.
    const fn new(fs_id: FsIdentity, mtime: SystemTime) -> Self {
        Self { fs_id, mtime, entries: BTreeMap::new(), closed: false }
    }

    /// What one `lstat` of the directory reads.
    const fn metadata(&self) -> DirMetadata {
        DirMetadata::synthetic(self.mtime, self.fs_id)
    }

    /// What `walk` lists of the directory at `path`, `relative` its place below the anchor and
    /// `prior` its earlier self: its earlier listing, where no chain runs through it and its stamp
    /// stands. Else it is read: an entry the scan leaves out is not listed, and a directory the walk
    /// does not descend below is held by its identity alone. A disk is one device, so no mount stops
    /// a walk.
    ///
    /// Closed, it is its earlier listing still, or `None` where it has none, and `denied` takes its
    /// path, but where `prior` is that very denial: the walker names it to the walk that first meets
    /// it so, and to none after.
    fn answer(
        &self, walk: &SubtreeWalk, path: &Path, relative: &mut ScanPath, prior: PriorDir<'_>,
        denied: &mut BTreeSet<Arc<Path>>,
    ) -> Option<Arc<DirSnapshot>> {
        if let ProofObligation::Chains(chains) = &walk.obligation
            && !chains.any_at_or_under(path)
            && let Some(listing) = prior.listing()
            && listing.root_metadata() == self.metadata()
        {
            return Some(Arc::clone(listing));
        }
        if self.closed {
            if !matches!(prior, PriorDir::Denied) {
                denied.insert(Arc::from(path));
            }
            return prior.listing().map(Arc::clone);
        }
        let scan = &walk.scan_config;
        let mut entries = BTreeMap::new();
        for (name, object) in &self.entries {
            relative.push(name);
            if scan.accepts_structural(relative)
                && scan.accepts_kinded(relative, matches!(object, Object::Dir(_)))
            {
                let entry = match object {
                    Object::Leaf(leaf) => ChildEntry::Leaf(leaf.clone()),
                    Object::Dir(child) if scan.descends_into(relative.depth(), true) => {
                        let prior = prior.child(name, child.fs_id);
                        let listing = child.answer(walk, &path.join(name), relative, prior, denied);
                        ChildEntry::Dir(
                            listing.map_or(DirChild::Denied(child.fs_id), DirChild::Covered),
                        )
                    }
                    Object::Dir(child) => ChildEntry::Dir(DirChild::Uncovered(child.fs_id)),
                };
                entries.insert(name.clone(), entry);
            }
            relative.pop();
        }
        Some(Arc::new(DirSnapshot::new(self.metadata(), entries)))
    }
}

impl WatchedObject {
    /// Whether it is registered for `event`: a change in a class of its own, and every departure.
    const fn hears(&self, event: FsEvent) -> bool {
        match event {
            FsEvent::Changed(classes) => self.events.intersects(classes),
            FsEvent::Gone(_) => true,
        }
    }

    /// The one event a drain makes of `heard`, all it heard since the last, `named` being its
    /// object's stat where its name holds it: that the object left, by the last word of that, where
    /// the name does not hold it; else the classes it changed in, of those it is registered for.
    ///
    /// An object that left and is home again is looked at anew: a directory's listing, or a file's
    /// links. And a look at a file finds what moved of its bytes since the last, whatever was heard.
    fn judge(&mut self, heard: &[FsEvent], named: Option<EntryStat>) -> Option<FsEvent> {
        if named.is_none()
            && let Some(&left) = heard.iter().rfind(|event| matches!(event, FsEvent::Gone(_)))
        {
            return Some(left);
        }
        let mut classes = heard.iter().fold(ClassSet::EMPTY, |classes, event| {
            classes
                | match (event, self.stat) {
                    (FsEvent::Changed(changed), _) => *changed,
                    (FsEvent::Gone(_), EntryStat::Dir(_)) => ClassSet::STRUCTURE,
                    (FsEvent::Gone(_), EntryStat::File { .. }) => ClassSet::METADATA,
                }
        });
        if let Some(stat @ EntryStat::File { .. }) = named
            && mem::replace(&mut self.stat, stat) != stat
        {
            classes |= ClassSet::CONTENT;
        }
        FsEvent::changed(classes & self.events)
    }
}

/// The names that lead from `/` to `path`; `None` where `path` is not absolute.
fn names(path: &str) -> Option<impl Iterator<Item = &str>> {
    Some(path.strip_prefix('/')?.split('/').filter(|name| !name.is_empty()))
}

/// A watcher over a stated disk: it answers an ask as a kernel answers a bind and a look as an
/// `lstat` does, and hands over, at a drain, what the disk's edits raised.
///
/// An ask takes the answer set for its path, once ([`Self::answer_next`]), or the refusal its path
/// is under ([`Self::refuse`]). Else nothing at the path is [`WatchOutcome::Vanished`], and what is
/// there is bound with its stat, a directory's or a regular file's: kept where the slot's watch
/// stands on that identity, placed where the slot holds none or one on another. A directory closed
/// to the daemon refuses each ask below it, and an ask at itself that would place a watch
/// ([`Disk::close`]). A kept or placed watch holds the slot; a vanished or failed one leaves it as
/// it was, and a let-go drops it, or an event that ends it ([`Self::drain`]). A look takes the answer
/// set for its path, once ([`Self::find_next`]), or the failure its path is under ([`Self::deny`]),
/// where a test states what no disk holds, a name made between a look and the bind after it; and is
/// refused below a closed directory.
///
/// The kernels part in places. As kqueue has it, a slot hears here what it asked for alone, where
/// an inotify watch is its object's and each slot hears by it what any has asked for; and a closed
/// directory the slot's watch stands on is kept whatever is asked, where inotify opens it again for
/// a class the watch did not hear, and is refused. As inotify has it, a drain looks at a file by
/// its watch's name, where kqueue looks by the descriptor, wherever the file went.
///
/// Not modelled:
/// - a leaf that is no regular file, and a limit on watches: an ask there is the test's to answer;
/// - the look a kernel has a drain take at a file watched for `content` alone as its mode changes:
///   it finds a write that an earlier mask left unheard, and the mode is told where the watch is
///   widened to `metadata` before the drain;
/// - a removed directory that a process sits in, of which inotify says nothing until it leaves;
/// - the adds inotify makes again past an overflow, which a closed directory refuses.
#[derive(Debug)]
pub struct DiskWatcher {
    disk: Disk,
    answers: BTreeMap<PathBuf, WatchOutcome>,
    refused: BTreeMap<PathBuf, WatchFailure>,
    found: BTreeMap<PathBuf, LookOutcome>,
    denied: BTreeMap<PathBuf, ProbeFailure>,
    asks: Vec<Arc<Path>>,
    looks: Vec<PathBuf>,
}

impl DiskWatcher {
    /// A watcher over a disk holding `paths` ([`Disk`]).
    #[must_use]
    pub fn new<const N: usize>(paths: [&str; N]) -> Self {
        Self {
            disk: Disk::new(paths),
            answers: BTreeMap::new(),
            refused: BTreeMap::new(),
            found: BTreeMap::new(),
            denied: BTreeMap::new(),
            asks: Vec::new(),
            looks: Vec::new(),
        }
    }

    /// The disk it answers from.
    #[must_use]
    pub const fn disk(&self) -> &Disk {
        &self.disk
    }

    /// The disk, to edit.
    pub const fn disk_mut(&mut self) -> &mut Disk {
        &mut self.disk
    }

    /// What the watches heard since the last drain, one event at most a slot, the slots as they were
    /// first heard: each judged against the disk as it stands now, and its watch let go of where
    /// the event ends it ([`FsEvent::ends_watch`]).
    #[must_use = "an event drained and never stepped is told to no watch"]
    pub fn drain(&mut self) -> Vec<WatcherEvent> {
        self.disk.drain()
    }

    /// The kernel's queue overflowed: what the watches heard since the last drain is lost, and no
    /// watch with it. A drain tells it after its events.
    #[must_use = "an overflow never stepped is told to no watch"]
    pub fn overflow(&mut self) -> WatcherEvent {
        self.disk.notes.clear();
        WatcherEvent::Overflow
    }

    /// `event` raised by the watch held at `path`, which goes where the event ends it
    /// ([`FsEvent::ends_watch`]): the test's to step, beside what else one drain hands over. Panics
    /// where no watch is held there, or where it reports no such change: one in a class it is
    /// registered for and its object's kind has, a directory's `structure`, a file's `content` and
    /// `metadata`. A departure is always reported.
    #[must_use = "an event raised and never stepped is told to no watch"]
    pub fn raise(&mut self, path: impl AsRef<Path>, event: FsEvent) -> WatcherEvent {
        let path = path.as_ref();
        let Some((resource, watch)) = self.held_at(path) else {
            panic!("no watch is held at {}: no kernel reports there", path.display());
        };
        if let FsEvent::Changed(classes) = event {
            let kind = match watch.stat {
                EntryStat::Dir(_) => ClassSet::STRUCTURE,
                EntryStat::File { .. } => ClassSet::CONTENT | ClassSet::METADATA,
            };
            let reported = kind & watch.events;
            assert!(
                reported.contains(classes),
                "the watch at {} reports {reported:?}, never {classes:?}",
                path.display()
            );
        }
        if event.ends_watch() {
            self.unwatch(resource);
        }
        WatcherEvent::Fs { resource, event }
    }

    /// The next ask at `path` answers `outcome`, whatever the disk holds there.
    ///
    /// An answer no ask takes trips as the watcher drops, and one set where an answer waits already
    /// trips at once: a refusal that never happened is a setup the test's claim rests on.
    pub fn answer_next(&mut self, path: impl Into<PathBuf>, outcome: WatchOutcome) {
        match self.answers.entry(path.into()) {
            Entry::Vacant(vacant) => {
                vacant.insert(outcome);
            }
            Entry::Occupied(waiting) => panic!(
                "an answer waits at {} already, no ask having taken it: {:?}",
                waiting.key().display(),
                waiting.get()
            ),
        }
    }

    /// Every ask at `path` fails with `failure` from now on, whatever the disk holds there, until
    /// the path accepts again ([`Self::accept`]): a refusal that lasts, as a directory the daemon
    /// may not read refuses each ask. An answer set for the next ask there comes first.
    pub fn refuse(&mut self, path: impl Into<PathBuf>, failure: WatchFailure) {
        self.refused.insert(path.into(), failure);
    }

    /// The asks at `path` are answered from the disk again. Panics where none was refused there.
    pub fn accept(&mut self, path: impl AsRef<Path>) {
        let path = path.as_ref();
        assert!(self.refused.remove(path).is_some(), "{} refuses no ask", path.display());
    }

    /// The next look at `path` finds `outcome`, whatever the disk holds there: what the name held
    /// an instant before the disk came to hold what it does.
    ///
    /// An answer no look takes trips as the watcher drops, and one set where an answer waits already
    /// trips at once, as an ask's does ([`Self::answer_next`]).
    pub fn find_next(&mut self, path: impl Into<PathBuf>, outcome: LookOutcome) {
        match self.found.entry(path.into()) {
            Entry::Vacant(vacant) => {
                vacant.insert(outcome);
            }
            Entry::Occupied(waiting) => panic!(
                "an answer waits at {} already, no look having taken it: {:?}",
                waiting.key().display(),
                waiting.get()
            ),
        }
    }

    /// Every look at `path` fails with `failure` from now on, whatever the disk holds there: a name
    /// under a directory the daemon may not search.
    pub fn deny(&mut self, path: impl Into<PathBuf>, failure: ProbeFailure) {
        self.denied.insert(path.into(), failure);
    }

    /// Each path asked for a watch, in order.
    #[must_use]
    pub fn asks(&self) -> Vec<&Path> {
        self.asks.iter().map(AsRef::as_ref).collect()
    }

    /// Each path looked at, in order.
    #[must_use]
    pub fn looks(&self) -> Vec<&Path> {
        self.looks.iter().map(AsRef::as_ref).collect()
    }

    /// What the watch held at `path` is registered for; `None` where none is held there.
    #[must_use]
    pub fn watched(&self, path: impl AsRef<Path>) -> Option<ClassSet> {
        self.held_at(path.as_ref()).map(|(_, watch)| watch.events)
    }

    /// Each path a watch is held at, beside its object's stat, as it was bound or a drain last
    /// looked.
    pub fn bound(&self) -> impl Iterator<Item = (&Path, EntryStat)> {
        self.disk.watches.values().map(|watch| (watch.path.as_ref(), watch.stat))
    }

    /// Each path a watch is held at, in path order.
    #[must_use]
    pub fn held(&self) -> Vec<&Path> {
        let mut held: Vec<&Path> = self.bound().map(|(path, _)| path).collect();
        held.sort_unstable();
        held
    }

    /// The slot whose watch is held at `path`, and what that watch holds.
    fn held_at(&self, path: &Path) -> Option<(ResourceId, &WatchedObject)> {
        let mut watches = self.disk.watches.iter().map(|(&resource, watch)| (resource, watch));
        watches.find(|(_, watch)| *watch.path == *path)
    }
}

impl Watcher for DiskWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.asks.push(Arc::clone(path));
        let outcome = match (self.answers.remove(&**path), self.refused.get(&**path)) {
            (Some(outcome), _) => outcome,
            (None, Some(&failure)) => WatchOutcome::Failed(failure),
            (None, None) => self.disk.bind(resource, path),
        };
        match outcome {
            WatchOutcome::Kept(_) => {
                let watch = self.disk.watches.get_mut(&resource);
                watch.expect("a slot kept holds a watch").events = events;
            }
            WatchOutcome::Placed(stat) => {
                self.disk.place(resource, WatchedObject { path: Arc::clone(path), events, stat });
            }
            WatchOutcome::Vanished | WatchOutcome::Failed(_) => {}
        }
        outcome
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.disk.unwatch(resource);
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        self.looks.push(path.into());
        match (self.found.remove(path), self.denied.get(path), self.disk.look_up(path)) {
            (Some(outcome), ..) => outcome,
            (None, Some(&failure), _) | (None, None, Err(failure)) => LookOutcome::Failed(failure),
            (None, None, Ok(None)) => LookOutcome::Vanished,
            (None, None, Ok(Some(object))) => LookOutcome::Found(object.kind()),
        }
    }
}

/// Silent where the thread unwinds already: a second panic would abort and mask the first.
impl Drop for DiskWatcher {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.answers.is_empty(), "an answer no ask took: {:?}", self.answers);
            assert!(self.found.is_empty(), "an answer no look took: {:?}", self.found);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Disk, DiskWatcher, Object};
    use crate::testkit::key;
    use crate::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome, Watcher, WatcherEvent};
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    const STRUCTURE: FsEvent = FsEvent::Changed(ClassSet::STRUCTURE);
    const REMOVED: FsEvent = FsEvent::Gone(Departure::Removed);
    const RENAMED: FsEvent = FsEvent::Gone(Departure::Renamed);

    /// An answer set where one waits would leave the first to no ask, and the drop to no word of it.
    #[test]
    #[should_panic(expected = "an answer waits at /w already")]
    fn an_answer_set_where_one_waits_trips() {
        let mut watcher = DiskWatcher::new([]);
        watcher.answer_next("/w", WatchOutcome::Vanished);
        watcher.answer_next("/w", WatchOutcome::Vanished);
    }

    /// An answer set for an ask that never comes trips: the setup a test's claim rests on never
    /// happened.
    #[test]
    #[should_panic(expected = "an answer no ask took")]
    fn an_answer_no_ask_took_trips() {
        let mut watcher = DiskWatcher::new([]);
        watcher.answer_next("/w", WatchOutcome::Vanished);
    }

    /// A rename moves its object, and everything under it, to the new name: each is the object it
    /// was, so a directory renamed away and back is the one a read took before.
    #[test]
    fn a_rename_keeps_the_objects_it_moves() {
        let mut disk = Disk::new(["/w/d/f"]);
        let identity = |disk: &Disk, path: &str| match disk.find(Path::new(path)) {
            Some(Object::Dir(dir)) => dir.fs_id,
            Some(Object::Leaf(leaf)) => leaf.fs_id(),
            None => panic!("{path} names nothing"),
        };
        let read = [identity(&disk, "/w/d"), identity(&disk, "/w/d/f")];

        disk.rename("/w/d", "/w/e");

        assert_eq!([identity(&disk, "/w/e"), identity(&disk, "/w/e/f")], read);
    }

    /// What a drain tells of `edit`, each event by its slot's path, over a disk whose every path is
    /// watched for every class.
    fn told(edit: impl FnOnce(&mut Disk)) -> Vec<(&'static str, FsEvent)> {
        let paths = ["/w", "/w/a", "/w/d", "/w/d/f", "/w/e"];
        let slots: BTreeMap<ResourceId, &str> = (1..).map(key).zip(paths).collect();
        let mut watcher = DiskWatcher::new(["/w/a", "/w/d/f", "/w/e/"]);
        for (&slot, path) in &slots {
            watcher.watch(slot, &Arc::from(Path::new(path)), ClassSet::DEFAULT_PER_FILE);
        }
        edit(watcher.disk_mut());
        let events = watcher.drain().into_iter().map(|event| match event {
            WatcherEvent::Fs { resource, event } => (slots[&resource], event),
            WatcherEvent::Overflow => panic!("nothing overflowed"),
        });
        events.collect()
    }

    /// A drain tells its slots as they were first heard, whatever their numbers: the words of one
    /// edit in the order a kernel says them, and those of two edits one after the other.
    #[test]
    fn a_drain_tells_its_slots_as_they_were_first_heard() {
        assert_eq!(told(|disk| disk.replace("/w/a")), [("/w", STRUCTURE), ("/w/a", REMOVED)]);
        assert_eq!(
            told(|disk| disk.rename("/w/a", "/w/e/a")),
            [("/w", STRUCTURE), ("/w/e", STRUCTURE), ("/w/a", RENAMED)]
        );
        assert_eq!(
            told(|disk| disk.remove("/w/d")),
            [("/w/d/f", REMOVED), ("/w/d", REMOVED), ("/w", STRUCTURE)]
        );
        let two = told(|disk| {
            disk.create("/w/e/made");
            disk.create("/w/made");
        });
        assert_eq!(two, [("/w/e", STRUCTURE), ("/w", STRUCTURE)]);
    }

    /// An object renamed away and back within a drain is looked at anew: a directory is told of its
    /// listing, and a file of its links, beside what it did since. A look its way refuses by then
    /// finds nothing there, and the object is told gone.
    #[test]
    fn an_object_home_again_is_looked_at_anew() {
        let there_and_back = |disk: &mut Disk, path: &str| {
            disk.rename(path, "/w/away");
            disk.rename("/w/away", path);
        };
        let dir = told(|disk| there_and_back(disk, "/w/d"));
        assert_eq!(dir, [("/w", STRUCTURE), ("/w/d", STRUCTURE)]);
        let file = told(|disk| {
            there_and_back(disk, "/w/a");
            disk.write("/w/a", 1);
        });
        let moved = FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA);
        assert_eq!(file, [("/w", STRUCTURE), ("/w/a", moved)]);
        let closed = told(|disk| {
            there_and_back(disk, "/w/a");
            disk.close("/w");
        });
        assert_eq!(closed, [("/w", STRUCTURE), ("/w/a", RENAMED)]);
    }

    /// A look at a file finds what moved of its bytes since the last, once, and an ask that keeps
    /// its watch is no look: a file written while its watch heard no content is told of that with
    /// the mode a drain looks at it for, though asked for its content in between.
    #[test]
    fn a_look_at_a_file_finds_what_moved_since_the_last() {
        let mut watcher = DiskWatcher::new(["/f"]);
        let (slot, path) = (key(1), Arc::from(Path::new("/f")));
        watcher.watch(slot, &path, ClassSet::METADATA);
        watcher.disk_mut().write("/f", 1);
        let both = ClassSet::CONTENT | ClassSet::METADATA;
        let kept = watcher.watch(slot, &path, both);
        assert!(matches!(kept, WatchOutcome::Kept(_)), "{kept:?}");

        for classes in [both, ClassSet::METADATA] {
            watcher.disk_mut().chmod("/f");
            let event = FsEvent::Changed(classes);
            assert_eq!(watcher.drain(), [WatcherEvent::Fs { resource: slot, event }]);
        }
    }

    /// An overflow loses what the watches heard, and none of them: a removed file's stands, its word
    /// lost, and what is done after is told.
    #[test]
    fn an_overflow_loses_what_was_heard_and_no_watch() {
        let mut watcher = DiskWatcher::new(["/w/a"]);
        for (number, path) in [(1, "/w"), (2, "/w/a")] {
            watcher.watch(key(number), &Arc::from(Path::new(path)), ClassSet::STRUCTURE);
        }
        watcher.disk_mut().remove("/w/a");

        assert_eq!(watcher.overflow(), WatcherEvent::Overflow);

        assert_eq!(watcher.held(), ["/w", "/w/a"]);
        watcher.disk_mut().create("/w/b");
        assert_eq!(watcher.drain(), [WatcherEvent::Fs { resource: key(1), event: STRUCTURE }]);
    }
}
