//! The engine over one stated disk, driven through its edge ([`Harness`]), and the watcher it lends
//! a step's round ([`DiskWatcher`]), which answers each watch ask as a kernel answers a bind.

use crate::{Engine, Input, ProbeOp, StepOutput, Watch};
use specter_core::testkit::{anchor_ok, proven, segment_observed};
use specter_core::{
    ChildEntry, ClassSet, DirChild, DirSnapshot, EntryKind, EntryStat, FsEvent, FsIdentity,
    LeafEntry, ProbeOutcome, ProbeRequest, ProbeResponse, ProfileId, ResourceId, ScanConfig,
    ScanPath, StateLabel, SubAttachRequest, WatchFailure, WatchOutcome, Watcher, listing_at,
};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The engine over one stated disk, driven through its edge and read through its door.
///
/// Each step's watch asks are answered by a [`DiskWatcher`] over the disk, its reads are held in
/// flight until a test answers them, and its timers are stepped as the clock passes them: it is the
/// sensor's and the prober's doubles over one disk. A bind is answered inside the step's round, as
/// the sensor's is; a read is answered, and a command ends, only where a test says so. It holds no
/// scheduler: a test steps what it means to step.
#[derive(Debug)]
pub struct Harness {
    engine: Engine,
    watcher: DiskWatcher,
    /// The read each Profile has in flight, keyed as the prober keys it.
    reads: BTreeMap<ProfileId, ProbeRequest>,
    now: Instant,
}

impl Harness {
    /// The engine over `disk`, refused as [`DiskWatcher::new`] says, its clock at the instant it is
    /// made.
    #[must_use]
    pub fn new(disk: Arc<DirSnapshot>) -> Self {
        Self {
            engine: Engine::new(),
            watcher: DiskWatcher::new(disk),
            reads: BTreeMap::new(),
            now: Instant::now(),
        }
    }

    /// Every later answer read from `disk`, refused as [`DiskWatcher::new`] says. The identity at a
    /// name is the statement: the same identity is the same object, changed, and another object under
    /// the name takes another identity.
    pub fn set_disk(&mut self, disk: Arc<DirSnapshot>) {
        self.watcher.disk = Disk::new(disk);
    }

    /// The instant every act steps the engine at.
    #[must_use]
    pub const fn now(&self) -> Instant {
        self.now
    }

    /// One step at the clock: its watch asks answered from the disk, each read it sends held in
    /// flight in place of its owner's last, and each it cancels let go. A response a test steps by
    /// hand is the engine's to gate, and leaves the read in flight here: [`Self::answer`] answers
    /// one.
    pub fn step(&mut self, input: Input) -> StepOutput {
        let mut out = self.engine.step(input, self.now);
        self.engine.answer_watches(&mut self.watcher, self.now, &mut out);
        for op in out.probe_ops().iter() {
            match op {
                ProbeOp::Probe { request } => {
                    self.reads.insert(request.owner(), request.clone());
                }
                ProbeOp::Cancel { owner } => {
                    self.reads.remove(owner);
                }
            }
        }
        out
    }

    /// `request` attached, and its descent read from the disk a segment at a time: it stops where
    /// the anchor is found, its Seed's read in flight, where the disk lacks a segment, or at a
    /// refusal. Panics where the request does not attach, naming the step's lines.
    pub fn attach(&mut self, request: SubAttachRequest) {
        let name = request.name.clone();
        let out = self.step(Input::AttachSub(request));
        let Some(watch) = self.engine.watch(&name) else {
            panic!("{name} did not attach: {:?}", out.diagnostics);
        };
        let owner = watch.profile();
        while let Some(ProbeRequest::Descent { .. }) = self.reads.get(&owner) {
            self.read(&name);
        }
    }

    /// `event`, as the kernel reports it of the watch held at `path`. Panics where no watch is held
    /// there, or where it reports no such change: one in a class it is registered for and its
    /// object's kind has, a directory's `structure`, a file's `content` and `metadata`. A departure
    /// is always reported.
    pub fn inject(&mut self, path: impl AsRef<Path>, event: FsEvent) -> StepOutput {
        let path = path.as_ref();
        let Some((resource, object)) = self.watcher.held_at(path) else {
            panic!("no watch is held at {}: no kernel reports there", path.display());
        };
        if let FsEvent::Changed(classes) = event {
            let kind = match object.stat {
                EntryStat::Dir(_) => ClassSet::STRUCTURE,
                EntryStat::File { .. } => ClassSet::CONTENT | ClassSet::METADATA,
            };
            let reported = kind & object.events;
            assert!(
                reported.contains(classes),
                "the watch at {} reports {reported:?}, never {classes:?}",
                path.display()
            );
        }
        self.step(Input::FsEvent { resource, event })
    }

    /// The watch's read in flight, answered from the disk as the walker answers it: a descent's
    /// segment by its kind, `Vanished` where the prefix is no directory; a subtree by the target's
    /// listing under the request's scan, each entry's place counted from the anchor, `Vanished` where
    /// the target is no directory; a file anchor by its leaf, `Vanished` where it is no regular file.
    ///
    /// Every directory in scope is read afresh, as a walk under no obligation and over no prior reads
    /// it: the walker's skip of a directory whose stamp has not moved is the sensor's to test. A
    /// disk holds no directory a walk cannot read, so the read is authoritative. Panics where the
    /// watch has no read in flight.
    pub fn read(&mut self, watch: &str) -> StepOutput {
        let owner = self.watch(watch).profile();
        let Some(read) = self.reads.get(&owner) else {
            panic!("{watch} has no read in flight");
        };
        let outcome = self.watcher.disk.run_probe(read);
        self.answer(watch, outcome)
    }

    /// The watch's read in flight, answered `outcome`, which states a second disk where it parts
    /// from the first: the engine's answer to that is a line. Panics where the watch has no read in
    /// flight.
    pub fn answer(&mut self, watch: &str, outcome: ProbeOutcome) -> StepOutput {
        let owner = self.watch(watch).profile();
        let Some(read) = self.reads.remove(&owner) else {
            panic!("{watch} has no read in flight");
        };
        let correlation = read.correlation();
        self.step(Input::ProbeResponse(ProbeResponse { owner, correlation, outcome }))
    }

    /// The watch's burst driven to its end over the disk: its read in flight answered from the disk,
    /// and the clock moved to the next deadline where it rests, until it neither rests nor reads.
    /// Hands back the concluding read's step, which a run's Effects are read off.
    ///
    /// The clock is every watch's: another's timer that falls due on the way is stepped, its read
    /// left in flight. Panics on a watch that holds no burst, naming its label, and past three reads:
    /// over a disk that stands still a burst concludes within a look, its close, and the close again
    /// for what the first showed for the first time, so a fourth is the engine's fault.
    pub fn conclude(&mut self, watch: &str) -> StepOutput {
        let label = self.watch(watch).label();
        assert!(
            matches!(label, StateLabel::Batching | StateLabel::Verifying),
            "{watch} holds no burst: {label:?}"
        );
        for _ in 0..3 {
            while !self.watch(watch).is_probing() {
                let deadline = self.engine.next_deadline().expect("a resting burst holds a timer");
                self.advance(deadline.saturating_duration_since(self.now));
            }
            let out = self.read(watch);
            if !matches!(self.watch(watch).label(), StateLabel::Batching | StateLabel::Verifying) {
                return out;
            }
        }
        panic!("{watch}'s burst did not conclude in three reads of a disk that stands still");
    }

    /// The clock moved on by `by`, each timer that falls due on the way stepped as a driver that
    /// wakes on time steps it: at its deadline, or at the clock where it was armed at an instant
    /// already past.
    pub fn advance(&mut self, by: Duration) {
        let until = self.now + by;
        while let Some(due) = self.engine.pop_expired(until) {
            self.now = self.now.max(due.deadline);
            self.step(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id });
        }
        self.now = until;
    }

    /// The next ask at `path` fails with `failure` ([`DiskWatcher::answer_next`]). It answers nothing
    /// now: the ask is the test's to cause, by an attach, a widening, a read's commit or an overflow.
    pub fn refuse_next(&mut self, path: impl Into<PathBuf>, failure: WatchFailure) {
        self.watcher.answer_next(path, WatchOutcome::Failed(failure));
    }

    /// The door: the watch `name` names. Panics where none does.
    #[must_use]
    pub fn watch(&self, name: &str) -> Watch<'_> {
        self.engine.watch(name).unwrap_or_else(|| panic!("no watch is named {name}"))
    }
}

/// An engine dropped with a read in flight trips its probe slot: every read is cancelled first.
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.engine.cancel_all_probes();
    }
}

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

    /// What a walk of the disk answers `request` ([`Harness::read`]).
    fn run_probe(&self, request: &ProbeRequest) -> ProbeOutcome {
        match request {
            ProbeRequest::Descent { target_path, segment, .. } => match self.find(target_path) {
                Some(DiskEntry::Dir(prefix)) => {
                    segment_observed(prefix.entries().get(segment.as_str()).map(ChildEntry::kind))
                }
                Some(DiskEntry::Leaf(_)) | None => ProbeOutcome::Vanished,
            },
            ProbeRequest::Subtree { target_path, anchor_path, scan_config, .. } => {
                match self.find(target_path) {
                    Some(DiskEntry::Dir(listing)) => {
                        let mut relative = ScanPath::default();
                        let below = target_path.strip_prefix(anchor_path);
                        for name in below.expect("a walk roots at or under its anchor") {
                            relative.push(name.to_str().expect("a disk's names are UTF-8"));
                        }
                        let device = listing.root_metadata().fs_id().device();
                        proven(scoped(listing, scan_config, &mut relative, device))
                    }
                    Some(DiskEntry::Leaf(_)) | None => ProbeOutcome::Vanished,
                }
            }
            ProbeRequest::AnchorFile { target_path, .. } => match self.find(target_path) {
                Some(DiskEntry::Leaf(leaf)) if leaf.kind() == EntryKind::File => {
                    anchor_ok(leaf.clone())
                }
                Some(DiskEntry::Leaf(_) | DiskEntry::Dir(_)) | None => ProbeOutcome::Vanished,
            },
        }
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

/// What a walk lists of `listing` under `scan`, `relative` its place below the anchor and `device`
/// the device of the walk's root: an entry the scan leaves out is not listed, and a directory the
/// walk does not descend below is held by its identity alone.
fn scoped(
    listing: &DirSnapshot, scan: &ScanConfig, relative: &mut ScanPath, device: u64,
) -> Arc<DirSnapshot> {
    let mut entries = BTreeMap::new();
    for (name, entry) in listing.entries() {
        relative.push(name);
        if scan.accepts_structural(relative) {
            let listed = match DiskEntry::from(entry) {
                DiskEntry::Leaf(_) => scan.accepts_kinded(relative, false).then(|| entry.clone()),
                DiskEntry::Dir(child) => scan.accepts_kinded(relative, true).then(|| {
                    let fs_id = child.root_metadata().fs_id();
                    ChildEntry::Dir(
                        if scan.descends_into(relative.depth(), fs_id.device() == device) {
                            DirChild::Covered(scoped(child, scan, relative, device))
                        } else {
                            DirChild::Uncovered(fs_id)
                        },
                    )
                }),
            };
            if let Some(listed) = listed {
                entries.insert(name.clone(), listed);
            }
        }
        relative.pop();
    }
    Arc::new(DirSnapshot::new(listing.root_metadata(), entries))
}

#[cfg(test)]
mod tests {
    use super::{DiskWatcher, Harness};
    use crate::testkit::{DEFAULT_EVENTS, anchor_request};
    use specter_core::testkit::{
        covered, covered_at, dir_snapshot, dir_snapshot_nested_at, file, leaf,
    };
    use specter_core::{
        ClassSet, EntryKind, FsEvent, SubAttachAnchor, SubAttachRequest, WatchOutcome,
    };
    use std::path::PathBuf;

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

    /// An answer set where one waits would leave the first to no ask, and the drop to no word of it.
    #[test]
    #[should_panic(expected = "an answer waits at /w already")]
    fn an_answer_set_where_one_waits_trips() {
        let mut watcher = DiskWatcher::new(dir_snapshot_nested_at(1, &[]));
        watcher.answer_next("/w", WatchOutcome::Vanished);
        watcher.answer_next("/w", WatchOutcome::Vanished);
    }

    /// An answer set for an ask that never comes trips: the setup a test's claim rests on never
    /// happened.
    #[test]
    #[should_panic(expected = "an answer no ask took")]
    fn an_answer_no_ask_took_trips() {
        let mut watcher = DiskWatcher::new(dir_snapshot_nested_at(1, &[]));
        watcher.answer_next("/w", WatchOutcome::Vanished);
    }

    /// `w` on `/w`, at rest over its file `a`: hearing its listing and its file's content.
    fn watching() -> Harness {
        let mut harness =
            Harness::new(dir_snapshot_nested_at(1, &[("w", covered_at(2, &[("a", file(3, 0))]))]));
        let anchor = SubAttachAnchor::Path(PathBuf::from("/w"));
        harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("w", anchor) });
        harness.read("w");
        harness
    }

    /// A directory's watch reports its listing alone: a write to a file under it is said at the file.
    #[test]
    #[should_panic(
        expected = "the watch at /w reports ClassSet(STRUCTURE), never ClassSet(CONTENT)"
    )]
    fn a_change_a_directory_never_reports_is_refused() {
        watching().inject("/w", FsEvent::Changed(ClassSet::CONTENT));
    }

    /// A watch reports what it is registered for alone.
    #[test]
    #[should_panic(
        expected = "the watch at /w/a reports ClassSet(CONTENT), never ClassSet(METADATA)"
    )]
    fn a_change_outside_a_watchs_registration_is_refused() {
        watching().inject("/w/a", FsEvent::Changed(ClassSet::METADATA));
    }
}
