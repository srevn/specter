//! The engine over a disk a test edits, driven through its edge ([`Harness`]).

use crate::testkit::assert_invariants;
use crate::{Engine, Input, ProbeOp, StepOutput, WatchAccount};
use specter_core::testkit::{Disk, DiskWatcher};
use specter_core::{
    Effect, EffectCompletion, EffectOutcome, FsEvent, ProbeOutcome, ProbeRequest, ProbeResponse,
    StateLabel, WatchFailure, WatchId, WatchOutcome, WatchRequest, WatchSet, WatcherEvent,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The engine over one stated disk, driven through its edge and read through its door.
///
/// Each step's watch asks and looks are answered by a [`DiskWatcher`] over the disk, its reads and
/// its Effects are held in flight until a test answers them, and what falls due is stepped as
/// [`Self::advance`] moves the clock past it: it is the sensor's, the prober's and the actuator's
/// doubles over one disk. A bind and a look are answered inside the step's round, as the sensor's
/// are; a read is answered, and a command ends, only where a test says so. It holds no scheduler: a
/// test steps what it means to step.
///
/// An edit of the disk is told as a kernel tells it: at once ([`Self::edit`]), or by a later drain
/// ([`Self::disk_mut`], [`Self::drain`]).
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
        self.watcher.disk()
    }

    /// The disk, to edit: what that raises waits for the next drain, and is told to no watch where
    /// none comes.
    pub const fn disk_mut(&mut self) -> &mut Disk {
        self.watcher.disk_mut()
    }

    /// The disk edited by `edit`, and what the watches heard of it told in one drain
    /// ([`Self::drain`]), with whatever waited for one.
    pub fn edit(&mut self, edit: impl FnOnce(&mut Disk)) -> StepOutput {
        edit(self.disk_mut());
        self.drain()
    }

    /// What the watches heard since the last drain, stepped as one input ([`DiskWatcher::drain`]).
    /// Panics where that is nothing: a test that goes on past an edit no watch hears claims nothing
    /// of the event it was written for.
    pub fn drain(&mut self) -> StepOutput {
        let events = self.watcher.drain();
        assert!(!events.is_empty(), "no watch heard anything since the last drain");
        self.step(Input::WatcherEvents(events))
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

    /// An overflow, told in place of what the watches heard since the last drain
    /// ([`DiskWatcher::overflow`]).
    pub fn overflow(&mut self) -> StepOutput {
        let overflow = self.watcher.overflow();
        self.step(Input::WatcherEvents(vec![overflow]))
    }

    /// `event` raised by the watch held at `path` ([`DiskWatcher::raise`]): the test's to step,
    /// beside what else one drain hands over.
    #[must_use = "an event raised and never stepped is told to no watch"]
    pub fn raise(&mut self, path: impl AsRef<Path>, event: FsEvent) -> WatcherEvent {
        self.watcher.raise(path, event)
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
        let outcome = self.disk().probe(self.request(watch));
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

#[cfg(test)]
mod tests {
    use super::Harness;
    use crate::testkit::{DEFAULT_EVENTS, anchor_request};
    use crate::{Input, TreeSnapshot};
    use specter_core::testkit::entry_path;
    use specter_core::{ChildEntry, ClassSet, Departure, FsEvent, Stamp, WatchRequest};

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
