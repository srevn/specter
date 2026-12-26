//! The engine over a disk a test edits, driven through its edge ([`Harness`], [`Disk`]), and the
//! watcher it lends a step's round ([`DiskWatcher`]), which answers a watch ask as a kernel binds.

use crate::testkit::assert_invariants;
use crate::{Engine, Input, ProbeOp, StepOutput, WatchAccount};
use compact_str::CompactString;
use specter_core::testkit::anchor_ok;
use specter_core::{
    ChildEntry, ClassSet, DirChild, DirMetadata, DirSnapshot, Effect, EffectCompletion,
    EffectOutcome, EntryKind, EntryStat, FsEvent, FsIdentity, LeafEntry, LookOutcome, PriorDir,
    ProbeFailure, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse, ProofAuthority,
    ProofObligation, ResourceId, ScanPath, Stamp, StateLabel, SubtreeWalk, WatchFailure, WatchId,
    WatchOutcome, WatchRequest, WatchSet, Watcher, WatcherEvent,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// What a closed directory refuses the daemon with: `EACCES`, 13 on every supported kernel, written
/// as a number since the engine keeps no `libc`.
const EACCES: i32 = 13;

/// The engine over one stated disk, driven through its edge and read through its door.
///
/// Each step's watch asks and looks are answered by a [`DiskWatcher`] over the disk, its reads and
/// its Effects are held in flight until a test answers them, and what falls due is stepped as
/// [`Self::advance`] moves the clock past it: it is the sensor's, the prober's and the actuator's
/// doubles over one disk. A bind and a look are answered inside the step's round, as the sensor's
/// are; a read is answered, and a command ends, only where a test says so. It holds no scheduler: a
/// test steps what it means to step.
///
/// An edit of the disk is no event: a test says a change as the disk takes it ([`Self::disk_mut`])
/// and as a kernel reports it ([`Self::inject`]), and an event with no change as the second alone.
#[derive(Debug)]
pub struct Harness {
    engine: Engine,
    watcher: DiskWatcher,
    /// The read each watch has in flight, keyed as the prober keys it.
    reads: BTreeMap<WatchId, ProbeRequest>,
    /// The Effects whose commands have not ended, in the order the steps ran them.
    effects: Vec<Effect>,
    /// The watches last stepped as wanted: what [`Self::attach`] and [`Self::detach`] each step one
    /// request off.
    wanted: WatchSet,
    now: Instant,
}

impl Harness {
    /// The engine over a disk holding `paths` ([`Disk`]), its clock at the instant it is made.
    #[must_use]
    pub fn new<const N: usize>(paths: [&str; N]) -> Self {
        Self {
            engine: Engine::new(),
            watcher: DiskWatcher::new(paths),
            reads: BTreeMap::new(),
            effects: Vec::new(),
            wanted: WatchSet::default(),
            now: Instant::now(),
        }
    }

    /// The disk every answer is read from.
    #[must_use]
    pub const fn disk(&self) -> &Disk {
        &self.watcher.disk
    }

    /// The disk, to edit.
    pub const fn disk_mut(&mut self) -> &mut Disk {
        &mut self.watcher.disk
    }

    /// The engine, for a reader that takes one: the binary's projections, [`Engine::watches`].
    #[must_use]
    pub const fn engine(&self) -> &Engine {
        &self.engine
    }

    /// The engine as the acts left it, for a test that steps it itself.
    #[must_use]
    pub fn into_engine(self) -> Engine {
        self.engine
    }

    /// The watcher each step's asks are put to: what the kernel was asked, and what it holds.
    #[must_use]
    pub const fn watcher(&self) -> &DiskWatcher {
        &self.watcher
    }

    /// The watcher, to set what it answers.
    pub const fn watcher_mut(&mut self) -> &mut DiskWatcher {
        &mut self.watcher
    }

    /// The instant every act steps the engine at.
    #[must_use]
    pub const fn now(&self) -> Instant {
        self.now
    }

    /// One step at the clock: the read a response answers — its owner's, at its correlation — or
    /// the Effect a completion ends taken out of flight, the step's watch asks and looks answered
    /// from the disk, what every step leaves true asserted ([`assert_invariants`]), each read it
    /// sends held in flight in place of its owner's last, each it cancels let go, and each Effect
    /// it runs held after those before it. An answer to nothing in flight takes nothing out: the
    /// engine says so. A set of watches it steps is the one [`Self::attach`] and [`Self::detach`]
    /// step off from then on.
    ///
    /// Panics where the reads the engine then waits for, or the runs it awaits, are not those in
    /// flight: a burst that waits for what no one answers waits for good, and what nothing waits
    /// for is done for nothing. And where a watch is handed a run while a command of its last is in
    /// flight: the actuator tells a run by its watch, and gives its commands one diff file.
    pub fn step(&mut self, input: Input) -> StepOutput {
        match &input {
            Input::Watches(wanted) => self.wanted = wanted.clone(),
            // Taken out before the step: a read its answer sends for the owner is held in its place.
            Input::ProbeResponse(response) => {
                if let Entry::Occupied(read) = self.reads.entry(response.owner)
                    && read.get().correlation == response.correlation
                {
                    read.remove();
                }
            }
            Input::EffectComplete(completion) => {
                self.effects.retain(|effect| effect.correlation != completion.correlation);
            }
            Input::WatcherEvents(_) | Input::Due | Input::ArmAbsorb { .. } | Input::LookAgain => {}
        }
        let out = self.engine.step(input, self.now, &mut self.watcher);
        assert_invariants(&self.engine);
        for (owner, op) in &out.probe_ops {
            match op {
                ProbeOp::Probe { request } => {
                    self.reads.insert(*owner, request.clone());
                }
                ProbeOp::Cancel { .. } => {
                    self.reads.remove(owner);
                }
            }
        }
        for effect in &out.effects {
            assert!(
                self.effects.iter().all(|in_flight| in_flight.watch != effect.watch),
                "{} is handed a run while a command of its last is in flight",
                effect.watch_name,
            );
        }
        self.effects.extend(out.effects.iter().cloned());
        let Engine { watches, .. } = &self.engine;
        assert_eq!(
            watches
                .iter()
                .filter_map(|(id, watch)| Some((id, watch.state.held()?.walk()?.correlation)))
                .collect::<Vec<_>>(),
            self.reads.iter().map(|(&id, read)| (id, read.correlation)).collect::<Vec<_>>(),
            "the reads the engine waits for are not those in flight",
        );
        assert_eq!(
            watches
                .iter()
                .filter_map(|(id, watch)| watch.state.held()?.awaits_run().then_some(id))
                .chain(watches.orphan_runs().map(|run| run.watch.id))
                .collect::<BTreeSet<_>>(),
            self.effects.iter().map(|effect| effect.watch).collect(),
            "the runs the engine awaits are not those in flight",
        );
        out
    }

    /// The watches wanted with `request` more, stepped, and nothing read: its watch attaches, and
    /// looks down its path in the step. Where its anchor is there its Seed's read waits in flight
    /// for the test, and where the disk lacks a name, or a refusal stops it, it rests. Panics where
    /// a watch of its name is wanted already: an edit of a watch states the set it means
    /// ([`watches`]).
    pub fn attach(&mut self, request: WatchRequest) -> StepOutput {
        let name = &request.name;
        assert!(self.wanted.get(name).is_none(), "a watch named {name} is wanted already");
        let wanted = self.wanted.iter().cloned().chain([Arc::new(request)]).collect();
        self.step(Input::Watches(wanted))
    }

    /// The watches wanted less the watch `watch`, stepped. Panics where none of them is named
    /// `watch`.
    pub fn detach(&mut self, watch: &str) -> StepOutput {
        assert!(self.wanted.get(watch).is_some(), "no watch named {watch} is wanted");
        let wanted =
            self.wanted.iter().filter(|request| &*request.name != watch).cloned().collect();
        self.step(Input::Watches(wanted))
    }

    /// `event`, as the kernel reports it of the watch held at `path` ([`Self::raise`]), stepped as
    /// a drain of its own.
    pub fn inject(&mut self, path: impl AsRef<Path>, event: FsEvent) -> StepOutput {
        let raised = self.raise(path, event);
        self.step(Input::WatcherEvents(vec![raised]))
    }

    /// An overflow, as the kernel reports one: of no path, where [`Self::inject`] tells of one.
    pub fn overflow(&mut self) -> StepOutput {
        self.step(Input::WatcherEvents(vec![WatcherEvent::Overflow]))
    }

    /// `event` raised by the watch held at `path`, which goes where the event ends it
    /// ([`FsEvent::ends_watch`]): the test's to step, beside what else one drain hands over. Panics
    /// where no watch is held there, or where it reports no such change: one in a class it is
    /// registered for and its object's kind has, a directory's `structure`, a file's `content` and
    /// `metadata`. A departure is always reported.
    #[must_use = "an event raised and never stepped is told to no watch"]
    pub fn raise(&mut self, path: impl AsRef<Path>, event: FsEvent) -> WatcherEvent {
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
        if event.ends_watch() {
            self.watcher.unwatch(resource);
        }
        WatcherEvent::Fs { resource, event }
    }

    /// The watch's read in flight. Panics where none is.
    #[must_use]
    pub fn request(&self, watch: &str) -> &ProbeRequest {
        let owner = self.watch(watch).id();
        self.reads.get(&owner).unwrap_or_else(|| panic!("{watch} has no read in flight"))
    }

    /// The watch's read in flight, answered from the disk ([`Disk::probe`]). Panics where the watch
    /// has no read in flight.
    pub fn read(&mut self, watch: &str) -> StepOutput {
        let outcome = self.watcher.disk.probe(self.request(watch));
        self.answer(watch, outcome)
    }

    /// The watch's read in flight, answered `outcome`, which states a second disk where it parts
    /// from the first: the engine's answer to that is a line. Panics where the watch has no read in
    /// flight.
    pub fn answer(&mut self, watch: &str, outcome: ProbeOutcome) -> StepOutput {
        let response = probe_response(self.request(watch), outcome);
        self.step(response)
    }

    /// The run under the name `watch`, its watch's or one kept past it, ended: each of its commands
    /// in flight, in their order, as `outcome`. Hands back the last one's step. Panics where none
    /// is in flight.
    pub fn end_run(&mut self, watch: &str, outcome: EffectOutcome) -> StepOutput {
        let mut last = None;
        while let Some(effect) = self.effects.iter().find(|effect| &*effect.watch_name == watch) {
            let end = EffectCompletion::new(effect, outcome);
            last = Some(self.step(Input::EffectComplete(end)));
        }
        last.unwrap_or_else(|| panic!("{watch} has no run in flight"))
    }

    /// The watch's burst driven to its end over the disk: its read in flight answered from the disk,
    /// and where it rests the clock moved on to its next read ([`Self::advance_to_read`]), until it
    /// neither rests nor reads. Hands back the concluding read's step, which a run's Effects are
    /// read off.
    ///
    /// Panics on a watch that holds no burst, naming its label, and past three reads: over a disk
    /// that stands still a burst concludes within a look, its close, and the close again for what
    /// the first showed for the first time, so a fourth is the engine's fault.
    pub fn conclude(&mut self, watch: &str) -> StepOutput {
        for _ in 0..3 {
            self.advance_to_read(watch);
            let out = self.read(watch);
            if !matches!(self.watch(watch).label(), StateLabel::Batching | StateLabel::Verifying) {
                return out;
            }
        }
        panic!("{watch}'s burst did not conclude in three reads of a disk that stands still");
    }

    /// The clock moved on to the instant the watch's burst sends its next read at, what falls due
    /// on the way stepped ([`Self::advance`]); not at all where its read is in flight. The clock is
    /// every watch's: another's burst taken on the way leaves its read in flight. Panics on a watch
    /// that holds no burst, naming its label.
    pub fn advance_to_read(&mut self, watch: &str) {
        let label = self.watch(watch).label();
        assert!(
            matches!(label, StateLabel::Batching | StateLabel::Verifying),
            "{watch} holds no burst: {label:?}"
        );
        while !self.watch(watch).is_probing() {
            let due = self.engine.next_due().expect("a resting burst is due");
            self.advance(due.saturating_duration_since(self.now));
        }
    }

    /// The clock moved on by `by`, what falls due on the way stepped as a driver that wakes on time
    /// steps it: one [`Input::Due`] at each instant something falls due at, or at the clock where
    /// that has passed, an instant already past or left behind by a [`Self::delay`].
    pub fn advance(&mut self, by: Duration) {
        let until = self.now + by;
        while let Some(at) = self.engine.next_due().filter(|&at| at <= until) {
            self.now = self.now.max(at);
            self.step(Input::Due);
        }
        self.now = until;
    }

    /// The clock moved on by `by`, and nothing stepped: a driver that wakes late. What fell due on
    /// the way is stepped by the next [`Self::advance`], at the clock, after whatever the test steps
    /// first.
    pub fn delay(&mut self, by: Duration) {
        self.now += by;
    }

    /// The next ask at `path` fails with `failure` ([`DiskWatcher::answer_next`]). It answers nothing
    /// now: the ask is the test's to cause, by an attach, a widening, a read's commit or an overflow.
    pub fn refuse_next(&mut self, path: impl Into<PathBuf>, failure: WatchFailure) {
        self.watcher.answer_next(path, WatchOutcome::Failed(failure));
    }

    /// The door: the watch `name` names. Panics where none does.
    #[must_use]
    pub fn watch(&self, name: &str) -> WatchAccount<'_> {
        self.engine.watch(name).unwrap_or_else(|| panic!("no watch is named {name}"))
    }
}

/// The prober's answer to `request`, which the test holds, where [`Harness::answer`] answers the
/// read a watch's name finds in flight.
#[must_use]
pub const fn probe_response(request: &ProbeRequest, outcome: ProbeOutcome) -> Input {
    let response =
        ProbeResponse { owner: request.owner, correlation: request.correlation, outcome };
    Input::ProbeResponse(response)
}

/// The watches `requests` say, as the input that hands them whole: a set a test states, where
/// [`Harness::attach`] and [`Harness::detach`] step one request off the last.
#[must_use]
pub fn watches(requests: impl IntoIterator<Item = WatchRequest>) -> Input {
    Input::Watches(requests.into_iter().map(Arc::new).collect())
}

/// A watcher that answers each ask from a stated disk, as a kernel answers a bind, and each look as
/// an `lstat` does: by the kind the disk holds at the name, or nothing there.
///
/// An ask takes the answer set for its path, once ([`Self::answer_next`]), or the refusal its path
/// is under ([`Self::refuse`]). Else a directory closed to the daemon refuses it, there or on the
/// way ([`Disk::close`]); nothing at the path is [`WatchOutcome::Vanished`]; and what is there is
/// bound with its stat, a directory's or a regular file's: kept where the slot's watch stands on
/// that identity, placed where the slot holds none or one on another. A kept or placed watch holds
/// the slot; a vanished or failed one leaves it as it was, and a let-go drops it, or an event that
/// ends it ([`Harness::raise`]). A look takes the answer set for its path, once
/// ([`Self::find_next`]), or the failure its path is under ([`Self::deny`]), where a test states
/// what no disk holds, a name made between a look and the bind after it; and is refused below a
/// closed directory.
///
/// A leaf that is no regular file and a pressure limit are not modelled: an ask there is answered
/// by the test. No route of the engine asks a watch on a symlink or a special file — a watch whose
/// look finds one at its anchor's name waits without asking, and a listing's is never asked.
#[derive(Debug)]
pub struct DiskWatcher {
    disk: Disk,
    held: BTreeMap<ResourceId, WatchedObject>,
    answers: BTreeMap<PathBuf, WatchOutcome>,
    refused: BTreeMap<PathBuf, WatchFailure>,
    found: BTreeMap<PathBuf, LookOutcome>,
    denied: BTreeMap<PathBuf, ProbeFailure>,
    asks: Vec<Arc<Path>>,
    looks: Vec<PathBuf>,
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
    /// A watcher over a disk holding `paths` ([`Disk`]).
    #[must_use]
    pub fn new<const N: usize>(paths: [&str; N]) -> Self {
        Self {
            disk: Disk::new(paths),
            held: BTreeMap::new(),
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

    /// The disk, to edit: by a watcher that wraps this one, as a writer under the round does.
    pub const fn disk_mut(&mut self) -> &mut Disk {
        &mut self.disk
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
        self.held_at(path.as_ref()).map(|(_, object)| object.events)
    }

    /// Each path a watch is held at, beside the stat it was bound with.
    pub fn bound(&self) -> impl Iterator<Item = (&Path, EntryStat)> {
        self.held.values().map(|object| (object.path.as_ref(), object.stat))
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
        let stat = match self.disk.look_up(path) {
            Ok(None) => return WatchOutcome::Vanished,
            Ok(Some(Object::Dir(dir))) if !dir.closed => EntryStat::Dir(dir.metadata()),
            Ok(Some(Object::Dir(_))) | Err(_) => {
                return WatchOutcome::Failed(WatchFailure::Unwatchable { errno: EACCES });
            }
            Ok(Some(Object::Leaf(leaf))) => match (leaf.kind(), leaf.stamp()) {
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
        let outcome = match (self.answers.remove(&**path), self.refused.get(&**path)) {
            (Some(outcome), _) => outcome,
            (None, Some(&failure)) => WatchOutcome::Failed(failure),
            (None, None) => self.bind(resource, path),
        };
        if let WatchOutcome::Kept(stat) | WatchOutcome::Placed(stat) = outcome {
            self.held.insert(resource, WatchedObject { path: Arc::clone(path), events, stat });
        }
        outcome
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.held.remove(&resource);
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

/// What a test states the world is: every path it holds, each naming an object of its own.
///
/// A name keeps its object until an edit says another took it, and an edit moves the stamps a kernel
/// moves: an entry made, replaced or gone its directory's mtime, a write its file's. Every object
/// is on one device.
///
/// Its harness or its watcher makes it from paths ([`Harness::new`], [`DiskWatcher::new`]): `"/w/"`
/// a directory, `"/w/a"` a regular file of no bytes, and a path's ancestors directories, each made
/// in turn ([`Self::create`]). A path that is not absolute, or one under a file, states no disk and
/// panics. An edit that states nothing panics, naming its path, and an edit makes no parent: each
/// directory made is an edit of its own, as each is a kernel's report of its own.
///
/// A directory may be closed to the daemon ([`Self::close`]); a test goes on editing what it holds,
/// as its owner does. A second link and a mount are not modelled.
#[derive(Debug)]
pub struct Disk {
    /// `/`, a directory, and through it every object the disk holds.
    root: Object,
    /// The inode the last object made took.
    inode: u64,
    /// The mtime the last edit gave what it moved.
    clock: SystemTime,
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

impl Disk {
    /// A disk holding `paths` and their ancestors ([`Disk`]).
    fn new<const N: usize>(paths: [&str; N]) -> Self {
        let root = Object::Dir(Dir::new(FsIdentity::synthetic(1, 0), UNIX_EPOCH));
        let mut disk = Self { root, inode: 1, clock: UNIX_EPOCH };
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
        let (fs_id, mtime) = (self.next_fs_id(), self.next_mtime());
        let object = if path.ends_with('/') {
            Object::Dir(Dir::new(fs_id, mtime))
        } else {
            Object::Leaf(LeafEntry::synthetic(EntryKind::File, 0, mtime, fs_id))
        };
        let (dir, name) = self.parent_mut(path);
        let Entry::Vacant(vacant) = dir.entries.entry(name.into()) else {
            panic!("{path} names an object already");
        };
        vacant.insert(object);
        dir.mtime = mtime;
    }

    /// The regular file at `path` written: its own object still, at `size` bytes, its mtime moved.
    pub fn write(&mut self, path: &str, size: u64) {
        let mtime = self.next_mtime();
        let (dir, name) = self.parent_mut(path);
        match dir.entries.get_mut(name) {
            Some(Object::Leaf(file)) if file.kind() == EntryKind::File => {
                *file = LeafEntry::synthetic(EntryKind::File, size, mtime, file.fs_id());
            }
            Some(_) | None => panic!("{path} names no regular file"),
        }
    }

    /// What `path` names gone, and everything under it.
    pub fn remove(&mut self, path: &str) {
        let mtime = self.next_mtime();
        let (dir, name) = self.parent_mut(path);
        assert!(dir.entries.remove(name).is_some(), "{path} names nothing");
        dir.mtime = mtime;
    }

    /// The regular file at `path` replaced, as an atomic save replaces it: another file of its size
    /// under the name.
    pub fn replace(&mut self, path: &str) {
        let (fs_id, mtime) = (self.next_fs_id(), self.next_mtime());
        let (dir, name) = self.parent_mut(path);
        match dir.entries.get_mut(name) {
            Some(Object::Leaf(file)) if file.kind() == EntryKind::File => {
                let size = file.stamp().map_or(0, Stamp::size);
                *file = LeafEntry::synthetic(EntryKind::File, size, mtime, fs_id);
            }
            Some(_) | None => panic!("{path} names no regular file"),
        }
        dir.mtime = mtime;
    }

    /// The object at `from`, and everything under it, under the name `to`, which names nothing: its
    /// own object still, the mtimes of the directory it left and of the one it entered moved.
    pub fn rename(&mut self, from: &str, to: &str) {
        let mtime = self.next_mtime();
        let (dir, name) = self.parent_mut(from);
        let object = dir.entries.remove(name).unwrap_or_else(|| panic!("{from} names nothing"));
        dir.mtime = mtime;
        let (dir, name) = self.parent_mut(to);
        let Entry::Vacant(vacant) = dir.entries.entry(name.into()) else {
            panic!("{to} names an object already");
        };
        vacant.insert(object);
        dir.mtime = mtime;
    }

    /// The directory at `path` closed to the daemon, as `chmod 000` closes it to one that is not
    /// root: no walk lists it, no watch is put on it, and nothing below it is found by its path.
    /// What it holds and its mtime stand.
    pub fn close(&mut self, path: &str) {
        self.dir_mut(path).closed = true;
    }

    /// The directory at `path`, closed ([`Self::close`]), open again.
    pub fn open(&mut self, path: &str) {
        self.dir_mut(path).closed = false;
    }

    /// A symbolic link at `path`, which nothing on the disk follows.
    pub fn symlink(&mut self, path: &str) {
        let (fs_id, mtime) = (self.next_fs_id(), self.next_mtime());
        let (dir, name) = self.parent_mut(path);
        let Entry::Vacant(vacant) = dir.entries.entry(name.into()) else {
            panic!("{path} names an object already");
        };
        vacant.insert(Object::Leaf(LeafEntry::synthetic(EntryKind::Symlink, 0, mtime, fs_id)));
        dir.mtime = mtime;
    }

    /// A FIFO at `path`: a special file, which no watch is put on.
    pub fn fifo(&mut self, path: &str) {
        let (fs_id, mtime) = (self.next_fs_id(), self.next_mtime());
        let (dir, name) = self.parent_mut(path);
        let Entry::Vacant(vacant) = dir.entries.entry(name.into()) else {
            panic!("{path} names an object already");
        };
        vacant.insert(Object::Leaf(LeafEntry::synthetic(EntryKind::Special, 0, mtime, fs_id)));
        dir.mtime = mtime;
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

/// The names that lead from `/` to `path`; `None` where `path` is not absolute.
fn names(path: &str) -> Option<impl Iterator<Item = &str>> {
    Some(path.strip_prefix('/')?.split('/').filter(|name| !name.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::{Disk, DiskWatcher, Harness, Object};
    use crate::testkit::{DEFAULT_EVENTS, anchor_request};
    use crate::{Input, TreeSnapshot};
    use specter_core::testkit::entry_path;
    use specter_core::{
        ChildEntry, ClassSet, Departure, FsEvent, Stamp, WatchOutcome, WatchRequest,
    };
    use std::path::Path;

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

    /// A read shows what it was sent for: of two files written, the one in a directory no chain runs
    /// through, whose stamp the write leaves, reads as it was. Shown both, a test would pass over a
    /// read that asked for too little.
    #[test]
    fn a_read_shows_what_it_was_sent_for() {
        let mut harness = Harness::new(["/w/heard", "/w/d/unheard"]);
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") });
        harness.read("w");
        harness.disk_mut().write("/w/heard", 1);
        harness.disk_mut().write("/w/d/unheard", 1);
        harness.inject("/w/heard", FsEvent::Changed(ClassSet::CONTENT));

        harness.conclude("w");

        let Some(TreeSnapshot::Dir(view)) = harness.watch("w").view() else { panic!("a listing") };
        let sizes = ["heard", "d/unheard"].map(|file| match view.entry_at(&entry_path(file)) {
            Some((_, ChildEntry::Leaf(leaf))) => leaf.stamp().map(Stamp::size),
            other => panic!("{file} is no file of the view: {other:?}"),
        });
        assert_eq!(sizes, [Some(1), Some(0)]);
    }

    /// `w` on `/w`, at rest over its file `a`: hearing its listing and its file's content.
    fn watching() -> Harness {
        let mut harness = Harness::new(["/w/a"]);
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") });
        harness.read("w");
        harness
    }

    /// A read lost out of flight, which the engine waits for still, trips at the next step.
    #[test]
    #[should_panic(expected = "the reads the engine waits for are not those in flight")]
    fn a_read_the_engine_waits_for_that_is_not_in_flight_trips() {
        let mut harness = Harness::new(["/w/"]);
        harness.attach(anchor_request("w", "/w"));
        harness.reads.clear();
        harness.step(Input::Due);
    }

    /// A run lost out of flight, which the engine awaits still, trips at the next step.
    #[test]
    #[should_panic(expected = "the runs the engine awaits are not those in flight")]
    fn a_run_the_engine_awaits_that_is_not_in_flight_trips() {
        let mut harness = watching();
        harness.disk_mut().write("/w/a", 1);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.conclude("w");
        harness.effects.clear();
        harness.step(Input::Due);
    }

    /// A read answered is no longer in flight: asked for, it is refused, where a read the engine no
    /// longer gates would be handed back.
    #[test]
    #[should_panic(expected = "w has no read in flight")]
    fn an_answered_read_is_no_longer_in_flight() {
        let _ = watching().request("w");
    }

    /// A removal is the last its watch reports, until its slot is asked for again.
    #[test]
    #[should_panic(expected = "no watch is held at /w/a")]
    fn a_change_past_a_watchs_end_is_refused() {
        let mut harness = watching();
        harness.inject("/w/a", FsEvent::Gone(Departure::Removed));
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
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
