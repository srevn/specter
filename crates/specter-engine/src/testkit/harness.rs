//! A watcher over one stated disk ([`DiskWatcher`]): it answers a step's watch asks as a kernel
//! answers a bind.

use specter_core::{
    ChildEntry, ClassSet, DirChild, DirSnapshot, EntryKind, EntryStat, FsIdentity, LeafEntry,
    ResourceId, WatchOutcome, Watcher, listing_at,
};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A watcher that answers each ask from a stated disk, as a kernel answers a bind.
///
/// An ask takes the answer set for its path, once ([`Self::answer_next`]). Else nothing at the path
/// is [`WatchOutcome::Vanished`], and what is there is bound with its stat, a directory's listing's
/// root metadata or a regular file's identity and stamp: kept where the slot's watch stands on that
/// identity, placed where the slot holds none or one on another. A kept or placed watch holds the
/// slot; a vanished or failed one leaves it as it was, and a let-go drops it.
///
/// A leaf that is no regular file, a pressure limit and a second link are not modelled: an ask there
/// is answered by the test. No route of the engine asks a watch on a symlink or a special file — a
/// descent that finds one waits without asking, and a listing's is never asked — and a disk holds
/// no second link ([`Self::new`]).
#[derive(Debug)]
pub struct DiskWatcher {
    disk: Disk,
    held: BTreeMap<ResourceId, WatchedObject>,
    answers: BTreeMap<PathBuf, WatchOutcome>,
    asks: Vec<Arc<Path>>,
}

/// What a slot's watch holds of the object it is on: the name it was put on, the classes it is
/// registered for, and the stat it was bound with.
#[derive(Debug)]
struct WatchedObject {
    path: Arc<Path>,
    events: ClassSet,
    stat: EntryStat,
}

impl DiskWatcher {
    /// A watcher over `disk`, a tree rooted at `/`.
    ///
    /// Panics where a directory holds no listing, an entry is at inode 0 or two entries share an
    /// identity. A walk's view holds the first, the builders give a listing whose identity no test
    /// stated the second, and the third is a second link: none states an object, which the watcher
    /// tells from another by its identity alone.
    #[must_use]
    pub fn new(disk: Arc<DirSnapshot>) -> Self {
        Self {
            disk: Disk::new(disk),
            held: BTreeMap::new(),
            answers: BTreeMap::new(),
            asks: Vec::new(),
        }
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

    /// Each path asked for a watch, in order.
    #[must_use]
    pub fn asks(&self) -> Vec<&Path> {
        self.asks.iter().map(AsRef::as_ref).collect()
    }

    /// What the watch held at `path` is registered for; `None` where none is held there.
    #[must_use]
    pub fn watched(&self, path: impl AsRef<Path>) -> Option<ClassSet> {
        self.held_at(path.as_ref()).map(|(_, object)| object.events)
    }

    /// Each path a watch is held at, in path order.
    #[must_use]
    pub fn held(&self) -> Vec<&Path> {
        let mut held: Vec<&Path> = self.held.values().map(|object| object.path.as_ref()).collect();
        held.sort_unstable();
        held
    }

    /// The slot whose watch is held at `path`, and what that watch holds.
    fn held_at(&self, path: &Path) -> Option<(ResourceId, &WatchedObject)> {
        self.held
            .iter()
            .find(|(_, object)| *object.path == *path)
            .map(|(&resource, object)| (resource, object))
    }

    /// What the disk answers an ask for `resource`'s watch at `path`.
    fn bind(&self, resource: ResourceId, path: &Path) -> WatchOutcome {
        let stat = match self.disk.find(path) {
            None => return WatchOutcome::Vanished,
            Some(DiskEntry::Dir(listing)) => EntryStat::Dir(listing.root_metadata()),
            Some(DiskEntry::Leaf(leaf)) => match (leaf.kind(), leaf.stamp()) {
                (EntryKind::File, Some(stamp)) => EntryStat::File { fs_id: leaf.fs_id(), stamp },
                (kind, _) => panic!(
                    "a watch asked at {}, a {kind:?}: the disk binds no watch there, so the test \
                     sets its answer (answer_next)",
                    path.display()
                ),
            },
        };
        match self.held.get(&resource) {
            Some(object) if object.stat.fs_id() == stat.fs_id() => WatchOutcome::Kept(stat),
            Some(_) | None => WatchOutcome::Placed(stat),
        }
    }
}

impl Watcher for DiskWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.asks.push(Arc::clone(path));
        let outcome = self.answers.remove(&**path).unwrap_or_else(|| self.bind(resource, path));
        if let WatchOutcome::Kept(stat) | WatchOutcome::Placed(stat) = outcome {
            self.held.insert(resource, WatchedObject { path: Arc::clone(path), events, stat });
        }
        outcome
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.held.remove(&resource);
    }
}

/// Silent where the thread unwinds already: a second panic would abort and mask the first.
impl Drop for DiskWatcher {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.answers.is_empty(), "an answer no ask took: {:?}", self.answers);
        }
    }
}

/// What a test states the world is: a tree rooted at `/`, each directory listed and each entry at
/// an identity of its own.
#[derive(Debug)]
struct Disk(Arc<DirSnapshot>);

/// What a path names on a disk: a directory, by its listing, or a leaf.
enum DiskEntry<'d> {
    Dir(&'d Arc<DirSnapshot>),
    Leaf(&'d LeafEntry),
}

impl Disk {
    /// `tree` as a disk, refused where it is none ([`DiskWatcher::new`]).
    fn new(tree: Arc<DirSnapshot>) -> Self {
        admit_listing(&tree, &mut PathBuf::from("/"), &mut BTreeMap::new());
        Self(tree)
    }

    /// What `path` names; `None` where nothing is there, or the way to it crosses a leaf.
    fn find(&self, path: &Path) -> Option<DiskEntry<'_>> {
        let names: Vec<&str> =
            path.strip_prefix("/").ok()?.iter().map(OsStr::to_str).collect::<Option<_>>()?;
        let Some((name, above)) = names.split_last() else {
            return Some(DiskEntry::Dir(&self.0));
        };
        listing_at(&self.0, above)?.entries().get(*name).map(DiskEntry::from)
    }
}

/// An entry of a disk's listing: every directory is listed ([`Disk::new`]).
impl<'d> From<&'d ChildEntry> for DiskEntry<'d> {
    fn from(entry: &'d ChildEntry) -> Self {
        match entry {
            ChildEntry::Dir(DirChild::Covered(listing)) => Self::Dir(listing),
            ChildEntry::Leaf(leaf) => Self::Leaf(leaf),
            ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) => {
                unreachable!("a stated disk lists each directory it holds")
            }
        }
    }
}

/// `listing`, the directory at `path`, and every entry under it, admitted to a disk ([`Disk::new`]):
/// `admitted` holds each identity stated so far, beside its path.
fn admit_listing(
    listing: &DirSnapshot, path: &mut PathBuf, admitted: &mut BTreeMap<FsIdentity, PathBuf>,
) {
    admit_identity(listing.root_metadata().fs_id(), path, admitted);
    for (name, entry) in listing.entries() {
        path.push(name.as_str());
        match entry {
            ChildEntry::Dir(DirChild::Covered(child)) => admit_listing(child, path, admitted),
            ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) => {
                panic!(
                    "a stated disk lists each directory it holds: {} has no listing",
                    path.display()
                )
            }
            ChildEntry::Leaf(leaf) => admit_identity(leaf.fs_id(), path, admitted),
        }
        path.pop();
    }
}

/// `fs_id`, stated at `path`, admitted to a disk beside the identities in `admitted`.
fn admit_identity(fs_id: FsIdentity, path: &Path, admitted: &mut BTreeMap<FsIdentity, PathBuf>) {
    assert_ne!(
        fs_id.inode(),
        0,
        "a stated disk states each identity: {} is at inode 0",
        path.display()
    );
    if let Some(first) = admitted.insert(fs_id, path.to_path_buf()) {
        panic!(
            "a stated disk holds an identity once: {} and {} are both at {fs_id:?}",
            first.display(),
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::DiskWatcher;
    use specter_core::testkit::{covered, dir_snapshot, dir_snapshot_nested_at, leaf};
    use specter_core::{EntryKind, WatchOutcome};

    /// A listing the builders give the zero identity states none: a directory replaced under its
    /// name by another such would be kept, where the daemon places it.
    #[test]
    #[should_panic(expected = "/w is at inode 0")]
    fn a_disk_that_states_no_identity_is_refused() {
        let _ = DiskWatcher::new(dir_snapshot_nested_at(1, &[("w", covered(dir_snapshot(&[])))]));
    }

    /// Two names at one identity are a second link, which the two kernels answer apart.
    #[test]
    #[should_panic(expected = "/a and /b are both at")]
    fn a_disk_that_states_one_identity_twice_is_refused() {
        let disk = dir_snapshot_nested_at(
            1,
            &[("a", leaf(EntryKind::File, 2)), ("b", leaf(EntryKind::File, 2))],
        );
        let _ = DiskWatcher::new(disk);
    }

    /// An answer set for an ask that never comes trips: the setup a test's claim rests on never
    /// happened.
    #[test]
    #[should_panic(expected = "an answer no ask took")]
    fn an_answer_no_ask_took_trips() {
        let mut watcher = DiskWatcher::new(dir_snapshot_nested_at(1, &[]));
        watcher.answer_next("/w", WatchOutcome::Vanished);
    }
}
