//! The stepped world: the engine over the platform's real watcher and a real walker, on a real
//! directory, one simulated millisecond at a time in the driver's order.
//!
//! A [`Scenario`] says what the world holds and what happens to it; its [`Answer`] is what the daemon
//! did, and the oracle's tests pin it.
//!
//! # What it mirrors, and what it does not
//!
//! An instant steps its inputs in the driver's tick order (`World::instant`), the watcher drained
//! once in it, as once a tick (`World::drain`), and each input lent the world's watcher, as the
//! driver lends its own (`Engine::step`). Its watches are handed as the daemon's are, a set whole:
//! the scenario's first watches at once, then each later attach or detach the set one request apart,
//! each a reload of its own. A forward is observed whole: a rest it passes through is no arrival,
//! since nothing outside the forward could see it. A command is not spawned. Each Effect is a
//! command, and a watch's commands run one at a time in the order the step emitted them, as the
//! actuator runs a watch's plans. Permits are not modelled: watches run beside each other, as the
//! actuator's do while it has a permit free. A command's completion is stepped when the scenario
//! says it ends, or, where it would run past the deadline its watch's exec sets, as it dies of its
//! stop there ([`Command`]). A watch fires only once its last command has ended: a fire that meets
//! its watch's command still running panics. An overflow is the scenario's ([`Scenario::overflow`]),
//! and the notes it loses have passed through the watcher first: what the watcher takes from a note
//! for itself, an inotify descriptor's release, is never lost with it. The watcher's pace is not
//! modelled: a note is stepped in the instant it was raised, or, raised after its drain, in the next.
//! A walk emitted at t is read by the walker at t + 1 and answered at t + 2; one cancelled or
//! displaced before its read is never read, and one read before its cancel is answered, for the
//! engine's response gate to drop.
//!
//! # The clock
//!
//! The origin is the start, the step that hands the scenario's first watches: a watch looks down
//! its path inside that step, so no instant counts the depth at which the root was made, and the
//! trace says a step's looks at the root and under it alone. An instant with nothing due is skipped.
//! That is sound because nothing but the scenario changes the root, and a note queued after an
//! instant's drain makes the next instant due, as it wakes the driver's next tick
//! (`World::is_woken`).
//!
//! # Stamps and descriptors
//!
//! A simulated millisecond is tens of microseconds of real time, so changes made at different
//! instants are made twice the volume's stamp granule apart: a read between them sees a stamp move
//! on every volume, as on one that stamps finely. The world holds a watch on each entry its masks
//! ask for, and builds the platform's watcher as the daemon does: where a watch is a descriptor,
//! the open-file limit is raised, and the watcher keeps to what the world's one walk leaves of it.
//! A watch refused and a walk failed for want of a resource both panic: an answer taken short is
//! wrong in silence.

mod answer;
mod scenario;

pub use answer::Answer;
pub use scenario::{At, Command, Op, Scenario, Watch};

use answer::{End, Event, RunTarget, Side};
use compact_str::CompactString;
use crossbeam::channel::{Receiver, unbounded};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use scenario::{Change, Exit, Placed, Target};
use specter_core::testkit::{exec, root_path, subtree_walk, wanted_watch, watch_name};
use specter_core::{
    Action, AttachPath, ClassSet, Diagnostic, DirSnapshot, Effect, EffectCompletion, EffectOutcome,
    EffectScope, EffectTarget, ExecAction, Line, LookOutcome, PatternSpec, ProbeCorrelation,
    ProbeFailure, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse, ProofAuthority,
    ProofObligation, ResourceId, SettleSpec, SpawnSpec, StateLabel, SubtreeWalk, Termination,
    WatchFailure, WatchId, WatchName, WatchOutcome, WatchParameters, WatchRefusal, WatchRequest,
    WatchSet, WatchTarget, WatcherEvent,
};
use specter_engine::testkit::{assert_invariants, moment};
use specter_engine::{Baseline, Engine, Input, ProbeOp, StepOutput, TreeSnapshot};
use specter_sensor::testkit::EngineIn;
use specter_sensor::{DefaultWatcher, FsWatcher, Prober, Watcher, WorkerProber};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long the world waits for the walker before it calls the walker stuck.
const WALK_PATIENCE: Duration = Duration::from_secs(60);

struct World {
    clock: Clock,
    engine: Engine,
    watcher: DefaultWatcher,
    /// The path each slot's watch was last asked at ([`Asks`]), by which the trace names an event's
    /// slot.
    paths: BTreeMap<ResourceId, Arc<Path>>,
    walker: Walker,
    /// Walks the engine emitted that the walker has not read, in the order they were emitted.
    unread: Vec<Walk>,
    unanswered: Vec<Read>,
    /// The walks emitted, which the trace numbers.
    numbered: usize,
    completions: Vec<Completion>,
    /// How the commands of each watch's `k`-th run run, by the name the answer shows it under.
    commands: BTreeMap<(CompactString, u32), Command>,
    marks: Marks,
    /// The names the scenario declares its watches under, in its order: the first is the one an `At`
    /// that names none means.
    names: Vec<CompactString>,
    /// The watches last stepped as wanted: what each later attach and detach steps one request off.
    wanted: WatchSet,
    /// Each watch a `watch_attached` line named, in the order the answer lists the watches of one
    /// step in: the scenario's, a watch at the place its name is first declared, and a match after
    /// them all, as it arrived.
    tracked: Vec<Tracked>,
    events: Vec<(u64, Event)>,
    trace: Vec<String>,
    granule: Duration,
    /// The last change: its instant, and when it was made.
    changed: Option<(u64, Instant)>,
    /// Last, so the tree goes once the watcher and the walker have let it go.
    root: Root,
}

/// The world's clock: whole milliseconds, each a real instant counted from its start, the origin.
struct Clock {
    start: Instant,
    now: u64,
}

impl Clock {
    fn at(&self, millis: u64) -> Instant {
        self.start + Duration::from_millis(millis)
    }

    /// The millisecond holding `deadline`, rounded up.
    fn millis(&self, deadline: Instant) -> u64 {
        let since = deadline.saturating_duration_since(self.start);
        let whole = u64::try_from(since.as_millis()).expect("a world lasts fewer than 2^64 ms");
        whole + u64::from(!since.subsec_nanos().is_multiple_of(1_000_000))
    }
}

/// The real walker, waited on: one walk at a time, read when the world hands it over.
struct Walker {
    prober: WorkerProber,
    answers: Receiver<ProbeResponse>,
}

impl Walker {
    fn new() -> Self {
        let (sink, answers) = unbounded();
        let prober = WorkerProber::new(EngineIn(sink), NonZeroUsize::MIN)
            .expect("the walker's worker starts");
        Self { prober, answers }
    }

    fn walk(&mut self, request: ProbeRequest) -> ProbeResponse {
        let correlation = request.correlation;
        self.prober.submit(request);
        let response = self.answers.recv_timeout(WALK_PATIENCE).expect("the walker answers");
        assert_eq!(response.correlation, correlation, "the walker answers the walk it was handed");
        if let ProbeOutcome::Failed(ProbeFailure::Pressure { errno }) = response.outcome {
            panic!("a walk wanted a resource (errno {errno}): the world ran short");
        }
        response
    }
}

/// The world's watcher as a step is lent it: each slot's path is kept as its watch is asked, before
/// the platform's watcher takes the ask, and the trace says a slot by it; each name looked at is
/// kept, for the trace to say the step's looks.
struct Asks<'w> {
    watcher: &'w mut DefaultWatcher,
    paths: &'w mut BTreeMap<ResourceId, Arc<Path>>,
    looks: Vec<PathBuf>,
}

impl Watcher for Asks<'_> {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.paths.insert(resource, Arc::clone(path));
        self.watcher.watch(resource, path, events)
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.watcher.unwatch(resource);
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        self.looks.push(path.into());
        self.watcher.look(path)
    }
}

/// A walk the engine emitted, before the walker reads it.
struct Walk {
    number: usize,
    owner: WatchId,
    emitted: u64,
    request: ProbeRequest,
}

/// A walk the walker read, before its answer is stepped.
struct Read {
    number: usize,
    emitted: u64,
    response: ProbeResponse,
}

/// The command of `effect`, the `nth` run's of the watch shown as `name`, ending at `at` with
/// `outcome`.
struct Completion {
    at: u64,
    name: CompactString,
    nth: u32,
    effect: Effect,
    outcome: EffectOutcome,
}

/// The instants a change can be placed after: each run's fire and exit, and the first read of each
/// path a change waits on.
#[derive(Default)]
struct Marks {
    fires: BTreeMap<(CompactString, u32), u64>,
    exits: BTreeMap<(CompactString, u32), u64>,
    reads: BTreeMap<(Option<CompactString>, CompactString), u64>,
}

/// A watch the scenario attached, one a `watch_attached` line: by the name the answer shows it under,
/// and by the engine's, which the door finds it by.
struct Tracked {
    name: CompactString,
    watch_name: WatchName,
    hold: Hold,
    /// Its state's label as the world last saw it, at a step's end: none before its first.
    seen: Option<StateLabel>,
}

impl Tracked {
    /// Its state's label, while the daemon holds it.
    fn label(&self, engine: &Engine) -> Option<StateLabel> {
        match self.hold {
            Hold::Held => Some(
                engine.watch(&self.watch_name).expect("a held watch is found by its name").label(),
            ),
            Hold::Leaving { .. } | Hold::Gone => None,
        }
    }
}

/// Where a tracked watch stands with the daemon.
#[derive(PartialEq, Eq)]
enum Hold {
    Held,
    /// Detached, `running` commands of its run still out as its line said: gone at once where it
    /// says none, and else at the line that says their end ([`World::observe`]).
    Leaving {
        running: Option<NonZeroU32>,
    },
    Gone,
}

/// What the scenario has still to make, attach or detach, and the overflows and looks still to come.
struct Schedule {
    changes: Vec<Change>,
    attaches: Vec<Watch>,
    /// Each watch to detach, by name, and when.
    detaches: Vec<(CompactString, At)>,
    overflows: Vec<At>,
    looks: Vec<At>,
}

impl World {
    fn run(scenario: Scenario) -> Answer {
        let Scenario { tree, watches, changes, commands, overflows, looks, until, under } =
            scenario;
        let names: Vec<CompactString> = watches.iter().map(|watch| watch.name.clone()).collect();
        let first = names.first().expect("a scenario holds a watch");
        let commands = commands
            .into_iter()
            .map(|(name, k, command)| ((name.unwrap_or_else(|| first.clone()), k), command))
            .collect();
        let mut world = Self::new(under.as_deref(), names, commands);
        for op in &tree {
            world.make(op);
        }
        let detaches = watches
            .iter()
            .filter_map(|watch| Some((watch.name.clone(), watch.detached.clone()?)))
            .collect();
        let (attaches, initial): (Vec<Watch>, Vec<Watch>) =
            watches.into_iter().partition(|watch| watch.attached.is_some());
        // The start: the first watches, one set stepped once, as the daemon's.
        let wanted = initial.iter().map(|watch| wanted_watch(world.request(watch))).collect();
        world.step("the start", Input::Watches(wanted));
        let mut ahead = Schedule { changes, attaches, detaches, overflows, looks };
        while let Some(due) = world.next(&ahead, until) {
            world.instant(due, &mut ahead);
        }
        for change in &ahead.changes {
            world.trace.push(format!("never made: {:?} at {:?}", change.op, change.at));
        }
        world.into_answer()
    }

    fn new(
        under: Option<&Path>, names: Vec<CompactString>,
        commands: BTreeMap<(CompactString, u32), Command>,
    ) -> Self {
        let (watcher, _) = specter_sensor::default_watcher(specter_sensor::WALK_DESCRIPTORS)
            .expect("the platform's watcher opens");
        let root = Root::new(under);
        Self {
            clock: Clock { start: Instant::now(), now: 0 },
            engine: Engine::new(),
            watcher,
            paths: BTreeMap::new(),
            walker: Walker::new(),
            unread: Vec::new(),
            unanswered: Vec::new(),
            numbered: 0,
            completions: Vec::new(),
            commands,
            marks: Marks::default(),
            names,
            wanted: WatchSet::default(),
            tracked: Vec::new(),
            events: Vec::new(),
            trace: Vec::new(),
            granule: root.granule(),
            changed: None,
            root,
        }
    }

    /// The next instant something is due at, while it is within the scenario.
    fn next(&self, ahead: &Schedule, until: u64) -> Option<u64> {
        let earliest = self.clock.now + 1;
        let next_due = self.engine.next_due();
        let placed = ahead
            .changes
            .iter()
            .map(|change| &change.at)
            .chain(ahead.attaches.iter().filter_map(|watch| watch.attached.as_ref()))
            .chain(ahead.detaches.iter().map(|(_, at)| at))
            .chain(&ahead.overflows)
            .chain(&ahead.looks)
            .filter_map(|at| self.resolve(at))
            .inspect(|&t| assert!(t >= earliest, "something came due at {t}, an instant stepped"));
        let due = self
            .is_woken()
            .then_some(earliest)
            .into_iter()
            .chain(self.unread.iter().map(|walk| walk.emitted + 1))
            .chain(self.unanswered.iter().map(|read| read.emitted + 2))
            .chain(next_due.map(|at| self.clock.millis(at).max(earliest)))
            .chain(self.completions.iter().map(|completion| completion.at))
            .chain(placed)
            .min()?;
        (due <= until).then_some(due)
    }

    /// One instant, in the order [`EngineDriver::tick`](crate::driver::EngineDriver::tick) steps
    /// its inputs: the watcher's notes; the walks' answers; what is due; a reload's detach and
    /// attach, and then its look; the completions. A change is made before the drain or after it,
    /// and the walker reads between the drain and the answers.
    fn instant(&mut self, now: u64, ahead: &mut Schedule) {
        self.clock.now = now;
        self.make_due(ahead, Placed::BeforeDrain);
        self.drain(ahead);
        self.make_due(ahead, Placed::AfterDrain);
        self.read_walks(ahead);
        let answers: Vec<Read> =
            self.unanswered.extract_if(.., |read| read.emitted + 2 == now).collect();
        for read in answers {
            self.step_answer(read);
        }
        if self.engine.next_due().is_some_and(|at| at <= self.clock.at(now)) {
            self.step("due", Input::Due);
        }
        let detaches: Vec<CompactString> = ahead
            .detaches
            .extract_if(.., |(_, at)| self.resolve(at) == Some(now))
            .map(|(name, _)| name)
            .collect();
        for name in detaches {
            self.detach(&name);
        }
        let attaches: Vec<Watch> = ahead
            .attaches
            .extract_if(.., |watch| {
                watch.attached.as_ref().and_then(|at| self.resolve(at)) == Some(now)
            })
            .collect();
        for watch in &attaches {
            self.attach(watch);
        }
        if ahead.looks.extract_if(.., |at| self.resolve(at) == Some(now)).count() > 0 {
            self.step("look again", Input::LookAgain);
        }
        let completions: Vec<Completion> =
            self.completions.extract_if(.., |completion| completion.at == now).collect();
        for completion in completions {
            self.complete(completion);
        }
    }

    /// Whether the watcher holds what no drain has read, as the driver's poll wakes for it: its
    /// descriptor reads ready, or it owes what a call read off its queue ([`FsWatcher::owes`]).
    fn is_woken(&self) -> bool {
        // Registered anew each time: a registration says whether the descriptor is ready as it is
        // made, and one that stands says only that it became so since it was last asked.
        let mut poll = Poll::new().expect("a poll opens");
        let watcher = self.watcher.as_fd().as_raw_fd();
        poll.registry()
            .register(&mut SourceFd(&watcher), Token(0), Interest::READABLE)
            .expect("the watcher's descriptor registers");
        let mut ready = Events::with_capacity(1);
        poll.poll(&mut ready, Some(Duration::ZERO)).expect("the poll answers");
        self.watcher.owes() || !ready.is_empty()
    }

    fn make_due(&mut self, ahead: &mut Schedule, placed: Placed) {
        let now = self.clock.now;
        let due: Vec<Change> = ahead
            .changes
            .extract_if(.., |change| {
                change.placed == placed && self.resolve(&change.at) == Some(now)
            })
            .collect();
        for change in due {
            self.make(&change.op);
            let suffix = match placed {
                Placed::BeforeDrain => "",
                Placed::AfterDrain => ", after the drain",
            };
            self.note(&format!("change {:?}{suffix}", change.op));
        }
    }

    /// The watcher's drain, one step, as the tick takes it. At an overflow the scenario places each
    /// of its events is lost, and the overflow is stepped in their place.
    fn drain(&mut self, ahead: &mut Schedule) {
        let now = self.clock.now;
        let mut events = Vec::new();
        self.watcher.drain_ready(&mut events).expect("the watcher drains");
        let told: Vec<String> = events
            .iter()
            .map(|event| match *event {
                WatcherEvent::Fs { resource, event } => {
                    format!("event {event:?} @ {}", self.slot(resource))
                }
                WatcherEvent::Overflow => "an overflow".to_owned(),
            })
            .collect();
        if ahead.overflows.extract_if(.., |at| self.resolve(at) == Some(now)).count() > 0 {
            for lost in told {
                self.note(&format!("lost to an overflow: {lost}"));
            }
            self.step("an overflow", Input::WatcherEvents(vec![WatcherEvent::Overflow]));
        } else if !events.is_empty() {
            self.step(&told.join(", "), Input::WatcherEvents(events));
        }
    }

    fn read_walks(&mut self, ahead: &Schedule) {
        let now = self.clock.now;
        let due: Vec<Walk> = self.unread.extract_if(.., |walk| walk.emitted + 1 == now).collect();
        for Walk { number, owner, emitted, request } in due {
            let root = root_path(&request).into_owned();
            let response = self.walker.walk(request);
            if let ProbeOutcome::SubtreeProven { snapshot, .. } = &response.outcome {
                self.mark_reads(ahead, owner, &root, snapshot);
            }
            self.unanswered.push(Read { number, emitted, response });
        }
    }

    /// Mark the first read of each path a change waits on that `owner`'s walk rooted at `root` lists.
    fn mark_reads(&mut self, ahead: &Schedule, owner: WatchId, root: &Path, read: &DirSnapshot) {
        for change in &ahead.changes {
            let At::Read { name, path, .. } = &change.at else { continue };
            let key = (name.clone(), path.clone());
            let by = name.as_deref().is_none_or(|name| self.watch_of(name) == Some(owner));
            let path = self.root.0.join(path.as_str());
            let listed = path.strip_prefix(root).is_ok_and(|relative| lists(read, relative));
            if by && listed && !self.marks.reads.contains_key(&key) {
                self.marks.reads.insert(key, self.clock.now);
            }
        }
    }

    fn step_answer(&mut self, Read { number, response, .. }: Read) {
        let what = match &response.outcome {
            ProbeOutcome::SubtreeProven { snapshot, authority } => {
                let read = answer::tree(&TreeSnapshot::Dir(Arc::clone(snapshot)));
                match authority {
                    ProofAuthority::Authoritative => format!("walk#{number} answers {read}"),
                    ProofAuthority::Undischarged { .. } => {
                        format!("walk#{number} answers {read}, undischarged")
                    }
                }
            }
            outcome => format!("walk#{number} answers {}", variant(outcome)),
        };
        self.step(&what, Input::ProbeResponse(response));
    }

    fn complete(&mut self, Completion { name, nth, effect, outcome, .. }: Completion) {
        // A run exits with its last command.
        if !self
            .completions
            .iter()
            .any(|completion| completion.name == name && completion.nth == nth)
        {
            self.marks.exits.insert((name.clone(), nth), self.clock.now);
        }
        let file =
            effect.file().map_or_else(String::new, |file| format!(" for {}", answer::entry(file)));
        let stopped = match &outcome {
            EffectOutcome::Failed(Termination::Stopped) => ", stopped",
            EffectOutcome::Ok | EffectOutcome::Failed(_) => "",
        };
        let what = format!("{name} #{nth} exits {}{file}{stopped}", variant(&outcome));
        self.step(&what, Input::EffectComplete(EffectCompletion::new(&effect, outcome)));
    }

    /// The request `watch` asks: its path or pattern under the world's root, and each knob as a
    /// config lowers it.
    fn request(&self, watch: &Watch) -> WatchRequest {
        let target = match &watch.target {
            Target::Path(path) => {
                let path = self.root.0.join(path.as_str());
                let path = path.to_str().expect("the world's root is UTF-8");
                WatchTarget::Path(AttachPath::parse(path).expect("a path"))
            }
            Target::Pattern(glob) => {
                let glob = self.root.0.join(glob.as_str());
                let glob = glob.to_str().expect("the world's root is UTF-8");
                WatchTarget::Pattern(PatternSpec::parse(glob).expect("a pattern"))
            }
        };
        let events = watch.events.unwrap_or(match watch.scope {
            EffectScope::SubtreeRoot => ClassSet::DEFAULT_SUBTREE_ROOT,
            EffectScope::PerStableFile => ClassSet::DEFAULT_PER_FILE,
        });
        let max_settle = Duration::from_millis(watch.max_settle);
        // An exec that names what the change created is handed the diff, which the answer shows. It
        // is stopped four `max_settle` after it starts, as one that sets no `timeout` is.
        let timeout = max_settle.saturating_mul(4);
        let exec = ExecAction { timeout, ..exec(["true", "${specter.created}"]) };
        WatchRequest {
            name: watch_name(&watch.name),
            target,
            scan: watch.scan.clone(),
            events,
            parameters: WatchParameters {
                settle: SettleSpec { settle: Duration::from_millis(watch.settle), max_settle },
                spawn: SpawnSpec { actions: [Action::Exec(exec)].into(), scope: watch.scope },
            },
        }
    }

    /// Attach `watch`, as the reload of a config that adds it steps it: the set with it more.
    fn attach(&mut self, watch: &Watch) {
        let wanted =
            self.wanted.iter().cloned().chain([wanted_watch(self.request(watch))]).collect();
        self.step(&format!("attach {}", watch.name), Input::Watches(wanted));
    }

    /// Detach the watch named `name`, as the reload of a config that no longer holds it steps it:
    /// the set less it.
    fn detach(&mut self, name: &str) {
        let wanted =
            self.wanted.iter().filter(|wanted| &*wanted.request.name != name).cloned().collect();
        self.step(&format!("detach {name}"), Input::Watches(wanted));
    }

    /// Step `input`, lent the world's watcher, assert what every step leaves true of the engine
    /// ([`assert_invariants`]), which the driver does not, and take what the step hands on where
    /// the driver's forward would. A set of watches it steps is the one each later attach and detach
    /// steps one watch off.
    fn step(&mut self, what: &str, input: Input) {
        if let Input::Watches(set) = &input {
            self.wanted = set.clone();
        }
        let now = moment(self.clock.at(self.clock.now));
        let mut asks =
            Asks { watcher: &mut self.watcher, paths: &mut self.paths, looks: Vec::new() };
        let StepOutput { probe_ops, effects, lines } = self.engine.step(input, now, &mut asks);
        assert_invariants(&self.engine);
        let mut notes = Vec::new();
        // A name above the root is no part of the scenario, and its depth none of the trace's.
        let looks: Vec<String> = asks
            .looks
            .iter()
            .filter(|path| path.starts_with(&self.root.0))
            .map(|path| self.root.show(path))
            .collect();
        if !looks.is_empty() {
            notes.push(format!("looks {}", looks.join(" ")));
        }
        for op in probe_ops.into_values() {
            self.probe_op(op, &mut notes);
        }
        let mut runs: Vec<Vec<Effect>> = Vec::new();
        for effect in effects {
            match runs.last_mut() {
                Some(run) if run[0].watch == effect.watch => run.push(effect),
                _ => runs.push(vec![effect]),
            }
        }
        for run in runs {
            self.fire(run, &mut notes);
        }
        for line in &lines {
            self.line(line, &mut notes);
        }
        let mut said = self.observe(&lines);
        if !notes.is_empty() {
            said.push(format!("[{}]", notes.join("; ")));
        }
        self.note(&format!("{what}: {}", said.join(" ")));
    }

    fn probe_op(&mut self, op: ProbeOp, notes: &mut Vec<String>) {
        let owner = op.owner();
        // An unread walk is the prober's to skip: a cancel clears its owner's expectation, and a
        // newer walk for the owner displaces it.
        for walk in self.unread.extract_if(.., |walk| walk.owner == owner) {
            notes.push(format!("walk#{} dropped", walk.number));
        }
        let ProbeOp::Probe { request } = op else { return };
        self.numbered += 1;
        let number = self.numbered;
        notes.push(format!("walk#{number} {}", self.shape(&request)));
        self.unread.push(Walk { number, owner, emitted: self.clock.now, request });
    }

    /// Fire `run`, one watch's Effects in one step: each Effect's command starts as the one before
    /// it ends, its deadline from its own start.
    fn fire(&mut self, run: Vec<Effect>, notes: &mut Vec<String>) {
        let lead = &run[0];
        let name = self.root.shorten(&lead.watch_name);
        let nth =
            u32::try_from(1 + self.marks.fires.keys().filter(|(fired, _)| *fired == name).count())
                .expect("a world fires fewer than 2^32 times");
        let held = answer::disk(&lead.anchor_path);
        let view = self
            .engine
            .watch(&lead.watch_name)
            .expect("a watch that fires is held")
            .view()
            .map(|current| answer::tree(&current))
            .filter(|view| *view != held);
        let forced = run.iter().any(|effect| effect.forced);
        let target = match &lead.target {
            EffectTarget::Subtree { diff } => RunTarget::Subtree(answer::diff(diff.as_deref())),
            EffectTarget::PerFile { .. } => {
                RunTarget::PerFile(run.iter().filter_map(|effect| effect.file().cloned()).collect())
            }
        };
        let command = self.commands.get(&(name.clone(), nth)).copied().unwrap_or_default();
        notes.push(format!("{name} #{nth} fires, {command}"));
        self.marks.fires.insert((name.clone(), nth), self.clock.now);
        let run_event = Event::Run { name: name.clone(), nth, forced, held, view, target };
        self.events.push((self.clock.now, run_event));
        assert!(
            !self.completions.iter().any(|completion| completion.effect.watch == lead.watch),
            "{name} fires while its last command runs",
        );
        // The world's watches run one exec, whose deadline counts from each command's own start.
        let deadline = u64::try_from(lead.actions[0].stages()[0].timeout.as_millis())
            .expect("a deadline fits the world's clock");
        let mut at = self.clock.now;
        for effect in run {
            let Exit { after, outcome } = command.exit(&effect, deadline);
            at += after;
            self.completions.push(Completion { at, name: name.clone(), nth, effect, outcome });
        }
    }

    fn line(&mut self, Line { watch, diagnostic }: &Line, notes: &mut Vec<String>) {
        let about = || watch.as_ref().expect("a line about a watch names it");
        match diagnostic {
            Diagnostic::WatchAttached { .. } => {
                let watch_name = about();
                let place = |name: &str| {
                    self.names.iter().position(|named| named == name).unwrap_or(self.names.len())
                };
                let at = self
                    .tracked
                    .partition_point(|tracked| place(&tracked.watch_name) <= place(watch_name));
                let tracked = Tracked {
                    name: self.root.shorten(watch_name),
                    watch_name: watch_name.clone(),
                    hold: Hold::Held,
                    seen: None,
                };
                self.tracked.insert(at, tracked);
            }
            Diagnostic::WatchDetached { running, .. } => {
                let watch_name = about();
                let tracked = self
                    .tracked
                    .iter_mut()
                    .find(|tracked| tracked.hold == Hold::Held && tracked.watch_name == *watch_name)
                    .expect("the daemon lets go of a watch it holds");
                tracked.hold = Hold::Leaving { running: *running };
                notes.push(variant(diagnostic));
            }
            Diagnostic::KernelWatchRefused { path, failure } => {
                assert!(
                    !matches!(failure, WatchFailure::Pressure { .. }),
                    "a watch wanted a resource ({failure:?}): the world ran short",
                );
                notes.push(format!("{} refused {failure:?}", self.root.show(path)));
            }
            Diagnostic::WatchParked { refusal: Some(WatchRefusal { path, failure }), .. } => {
                let path = self.root.show(path);
                notes.push(format!("{} on {path} refused {failure:?}", variant(diagnostic)));
            }
            Diagnostic::EventOnUnwatchedResource { resource } => {
                panic!("the watcher told of {}, whose watch was let go", self.slot(*resource));
            }
            Diagnostic::BoundNotAsRead { path, .. } => {
                notes.push(format!("{} bound not as read", self.root.show(path)));
            }
            Diagnostic::WatchFired { .. } => {}
            other => notes.push(variant(other)),
        }
    }

    /// Each tracked watch's move since the world last saw it, and each arrival at rest; a leaving
    /// watch is gone where nothing of it runs on, or at the step's line that says the end of the
    /// run that does. That line names the watch and no more, so two that leave a run under one name
    /// panic: which of them ended, nothing says.
    fn observe(&mut self, lines: &[Line]) -> Vec<String> {
        let now = self.clock.now;
        let (mut moves, mut leaving) = (Vec::new(), BTreeSet::new());
        for tracked in &mut self.tracked {
            if let Hold::Leaving { running } = tracked.hold {
                let watch = Some(tracked.watch_name.clone());
                let reaped = Line { watch, diagnostic: Diagnostic::WatchReaped };
                if running.is_none() || lines.contains(&reaped) {
                    tracked.hold = Hold::Gone;
                    moves.push(format!("{} gone", tracked.name));
                    self.events.push((now, Event::Gone { name: tracked.name.clone() }));
                } else {
                    assert!(
                        leaving.insert(tracked.watch_name.clone()),
                        "two runs of {} outlive their watches",
                        tracked.name,
                    );
                }
            }
            let Some(label) = tracked.label(&self.engine) else { continue };
            let prior = tracked.seen.replace(label);
            if prior == Some(label) {
                continue;
            }
            let from = prior.map_or("-", StateLabel::as_str);
            moves.push(format!("{} {from}->{label}", tracked.name));
            if matches!(label, StateLabel::Idle | StateLabel::Pending | StateLabel::Parked) {
                self.events.push((now, Event::Rest { name: tracked.name.clone(), label }));
            }
        }
        moves
    }

    /// The pin: what came, then each watch's end against a fresh whole read.
    fn into_answer(mut self) -> Answer {
        let ends: Vec<End> = self
            .tracked
            .iter()
            .filter_map(|tracked| match tracked.hold {
                Hold::Held => Some(Self::end(&self.engine, &mut self.walker, tracked)),
                Hold::Leaving { .. } => panic!(
                    "{} ends leaving: a run it started is still out, which the answer \
                     has no word for",
                    tracked.name,
                ),
                Hold::Gone => None,
            })
            .collect();
        // The answer names its lines where the watches attached show more than one name, a watch
        // gone among them.
        let named = self
            .tracked
            .first()
            .is_some_and(|first| self.tracked.iter().any(|tracked| tracked.name != first.name));
        let lines = answer::render(&self.events, &ends, named);
        Answer { lines, trace: std::mem::take(&mut self.trace) }
    }

    fn end(engine: &Engine, walker: &mut Walker, tracked: &Tracked) -> End {
        let watch = engine.watch(&tracked.watch_name).expect("a held watch is found by its name");
        let view = watch.view();
        let reference = match watch.baseline() {
            Baseline::Snapshot(tree) => Some(tree),
            Baseline::Absent | Baseline::Unset => None,
        };
        let disk = view.as_ref().or(reference).and_then(|tree| {
            let request = ProbeRequest {
                owner: watch.id(),
                correlation: ProbeCorrelation::from(u64::MAX),
                anchor_path: watch.anchor(),
                read: match tree {
                    TreeSnapshot::Dir(_) => ProbeRead::Subtree(SubtreeWalk {
                        scan_config: watch.scan_config().clone(),
                        ..subtree_walk()
                    }),
                    TreeSnapshot::File(_) => ProbeRead::AnchorFile,
                },
            };
            match walker.walk(request).outcome {
                ProbeOutcome::SubtreeProven { snapshot, .. } => Some(TreeSnapshot::Dir(snapshot)),
                ProbeOutcome::AnchorOk(leaf) => Some(TreeSnapshot::File(leaf)),
                ProbeOutcome::Vanished => None,
                ProbeOutcome::Failed(failure) => panic!("the end's read failed: {failure:?}"),
            }
        });
        End {
            name: tracked.name.clone(),
            label: watch.label(),
            walking: watch.is_probing(),
            view: Side::new(view.as_ref(), disk.as_ref()),
            reference: match watch.baseline() {
                Baseline::Absent => Side::Absent,
                Baseline::Snapshot(_) | Baseline::Unset => Side::new(reference, disk.as_ref()),
            },
            disk: disk.as_ref().map(answer::tree),
        }
    }

    /// Make `op` on the tree, twice the granule after the last change where that was made at another
    /// instant.
    fn make(&mut self, op: &Op) {
        if let Some((at, made)) = self.changed
            && at < self.clock.now
        {
            let apart = made + 2 * self.granule;
            std::thread::sleep(apart.saturating_duration_since(Instant::now()));
        }
        op.apply(&self.root.0).unwrap_or_else(|e| panic!("{op:?} failed: {e}"));
        self.changed = Some((self.clock.now, Instant::now()));
    }

    fn resolve(&self, at: &At) -> Option<u64> {
        let key =
            |name: Option<&CompactString>, k: u32| (name.unwrap_or(&self.names[0]).clone(), k);
        match at {
            At::Origin(millis) => Some(*millis),
            At::Fire { name, nth, after } => {
                self.marks.fires.get(&key(name.as_ref(), *nth)).map(|t| t + after)
            }
            At::Exit { name, nth, after } => {
                self.marks.exits.get(&key(name.as_ref(), *nth)).map(|t| t + after)
            }
            At::Read { name, path, after } => {
                self.marks.reads.get(&(name.clone(), path.clone())).map(|t| t + after)
            }
        }
    }

    /// The number of the watch shown as `name`, while the daemon holds it.
    fn watch_of(&self, name: &str) -> Option<WatchId> {
        let tracked = self
            .tracked
            .iter()
            .find(|tracked| tracked.hold == Hold::Held && tracked.name == name)?;
        let watch =
            self.engine.watch(&tracked.watch_name).expect("a held watch is found by its name");
        Some(watch.id())
    }

    fn slot(&self, resource: ResourceId) -> String {
        self.paths.get(&resource).map_or_else(|| "?".to_owned(), |path| self.root.show(path))
    }

    fn shape(&self, request: &ProbeRequest) -> String {
        match &request.read {
            ProbeRead::Subtree(walk) => {
                let obligation = match &walk.obligation {
                    ProofObligation::Chains(chains) => format!("chains×{}", chains.iter().count()),
                    ProofObligation::Whole => "whole".to_owned(),
                };
                format!("@{} {obligation}", self.root.show(&walk.root.under(&request.anchor_path)))
            }
            ProbeRead::AnchorFile => {
                format!("anchor file @{}", self.root.show(&request.anchor_path))
            }
        }
    }

    /// Trace `line` at this instant.
    fn note(&mut self, line: &str) {
        self.trace.push(format!("{} {line}", self.clock.now));
    }
}

/// Whether `dir` lists `relative`, a path below it.
fn lists(dir: &DirSnapshot, relative: &Path) -> bool {
    let mut at = dir;
    let mut segments = relative.iter().peekable();
    while let Some(segment) = segments.next() {
        let Some(child) = segment.to_str().and_then(|name| at.entries().get(name)) else {
            return false;
        };
        if segments.peek().is_none() {
            return true;
        }
        let specter_core::ChildEntry::Dir(specter_core::DirChild::Covered(below)) = child else {
            return false;
        };
        at = below;
    }
    false
}

/// A value's variant name, as its `Debug` opens.
fn variant(value: &dyn std::fmt::Debug) -> String {
    let debug = format!("{value:?}");
    debug.split([' ', '{', '(']).next().unwrap_or_default().to_owned()
}

/// The world's root: made fresh under a scratch directory, and removed with everything in it.
struct Root(PathBuf);

impl Root {
    fn new(under: Option<&Path>) -> Self {
        static WORLDS: AtomicUsize = AtomicUsize::new(0);
        let under = under.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let number = WORLDS.fetch_add(1, Ordering::Relaxed);
        let dir = under.join(format!("specter-world-{}-{number}", std::process::id()));
        fs::create_dir(&dir).expect("the world's root is made fresh");
        Self(fs::canonicalize(&dir).expect("the world's root resolves"))
    }

    /// The volume's stamp granule: from one stamp's move to the next, under writes with a stat
    /// between each, as a walk's read stands between two changes.
    fn granule(&self) -> Duration {
        let path = self.0.join(".granule");
        let mut file = File::create(&path).expect("the granule's file is made");
        let mut stamp = || {
            file.write_all(b"g").expect("the granule's file is written");
            file.metadata()
                .and_then(|metadata| metadata.modified())
                .expect("the granule's file stats")
        };
        let patience = Instant::now() + Duration::from_secs(1);
        let mut last = stamp();
        let mut moved: Option<Instant> = None;
        let granule = loop {
            let now = stamp();
            if now != last {
                match moved {
                    None => moved = Some(Instant::now()),
                    Some(at) => break at.elapsed(),
                }
                last = now;
            }
            assert!(Instant::now() < patience, "the volume's stamps never moved in a second");
        };
        fs::remove_file(&path).expect("the granule's file is removed");
        granule
    }

    /// `path` as the trace names it: from the root, which is `.`.
    fn show(&self, path: &Path) -> String {
        match path.strip_prefix(&self.0) {
            Ok(relative) if relative.as_os_str().is_empty() => ".".to_owned(),
            Ok(relative) => relative.display().to_string(),
            Err(_) => path.display().to_string(),
        }
    }

    /// A watch's name as the answer shows it: a match's path from the root.
    fn shorten(&self, name: &str) -> CompactString {
        name.replace(&format!("{}/", self.0.display()), "").into()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        // A scenario may leave a directory its owner cannot list; give each one back before the
        // removal.
        let mut dirs = vec![self.0.clone()];
        while let Some(dir) = dirs.pop() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    dirs.push(entry.path());
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::{At, Command, Op, Scenario, Watch};

    /// One append to a watched file, under the default mask.
    fn append() -> Scenario {
        Scenario::new()
            .with(Op::mkdir("w"))
            .with(Op::write("w/log", 1))
            .watch(Watch::at("w"))
            .at(1000, Op::append("w/log", 1))
            .until(4000)
    }

    #[test]
    fn the_clock_does_not_count_the_depth_of_the_root() {
        let shallow = tempfile::tempdir().expect("a scratch directory");
        let deep = shallow.path().join("a/b/c/d/e");
        std::fs::create_dir_all(&deep).expect("a deeper scratch directory");
        let near = append().under(shallow.path()).run();
        let far = append().under(&deep).run();
        assert_eq!(near.to_string(), far.to_string());
        assert_eq!(near.trace(), far.trace());
    }

    /// A change after the drain makes the next instant due, though nothing else is: by the watcher's
    /// descriptor, or, where a bind of its own instant read its note off the queue, as inotify's
    /// does, by what the watcher owes. The last world's bind is of `d`, at the look's commit.
    #[test]
    fn a_change_after_the_drain_is_stepped_an_instant_later() {
        append().run().pins(
            "
        2 idle
        2002 #1 held {log=2} diff m:[log]
        2302 idle
        end: idle; view = disk; reference = disk
        ",
        );
        Scenario::new()
            .with(Op::mkdir("w"))
            .with(Op::write("w/log", 1))
            .watch(Watch::at("w"))
            .after_drain(1000, Op::append("w/log", 1))
            .until(4000)
            .run()
            .pins(
                "
            2 idle
            2003 #1 held {log=2} diff m:[log]
            2303 idle
            end: idle; view = disk; reference = disk
            ",
            );
        Scenario::new()
            .with(Op::mkdir("w"))
            .with(Op::write("w/log", 1))
            .watch(Watch::at("w"))
            .at(1000, Op::mkdir("w/d"))
            .after_drain(1002, Op::append("w/log", 1))
            .until(4000)
            .run()
            .pins(
                "
            2 idle
            2005 #1 held {d/{} log=2} diff c:[d] m:[log]
            2305 idle
            end: idle; view = disk; reference = disk
            ",
            );
    }

    /// The trace's completions are the pin: an answer shows an Effect's outcome only through what
    /// the engine makes of it.
    #[test]
    fn a_command_failing_for_one_file_fails_that_files_effect_alone() {
        let answer = Scenario::new()
            .with(Op::mkdir("w"))
            .watch(Watch::at("w").per_file())
            .at(1000, Op::write("w/a", 1))
            .at(1000, Op::write("w/b", 1))
            .command(1, Command::default().failed_for("a"))
            .until(4000)
            .run();
        let exits: Vec<&str> = answer
            .trace()
            .iter()
            .filter_map(|line| Some(line.split_once(" exits ")?.1.split_once(':')?.0))
            .collect();
        assert_eq!(exits, ["Failed for a", "Ok for b"]);
    }

    /// The trace is the pin: a run exits with its last command, so a change placed at its exit is
    /// made once both of a per-file run's commands have ended.
    #[test]
    fn a_run_exits_with_its_last_command() {
        let answer = Scenario::new()
            .with(Op::mkdir("w"))
            .watch(Watch::at("w").per_file())
            .at(1000, Op::write("w/a", 1))
            .at(1000, Op::write("w/b", 1))
            .at(At::exit(1, 1), Op::write("w/c", 1))
            .until(4000)
            .run();
        let trace = answer.trace();
        assert!(trace.iter().any(|line| line.starts_with("2604 w #1 exits Ok for b")));
        assert!(trace.iter().any(|line| line.starts_with("2605 change Write")));
    }

    /// A command lasting past its deadline, four `max_settle` after it starts, is stopped there:
    /// its run ends at the stop, and fails.
    #[test]
    fn a_command_lasting_past_its_deadline_is_stopped_there() {
        Scenario::new()
            .with(Op::mkdir("w"))
            .watch(Watch::at("w").settle(500).max_settle(2000))
            .at(1000, Op::write("w/a", 1))
            .command(1, Command::lasting(9000))
            .until(12_000)
            .run()
            .pins(
                "
            2 idle
            1504 #1 held {a=1} diff c:[a]
            9504 idle
            end: idle; disk {a=1}; view = disk; reference {}
            ",
            );
    }

    /// The trace is the pin: the reseed an overflow starts reads what the notes it lost said.
    #[test]
    fn an_overflow_loses_the_notes_of_its_instant() {
        let answer = append().overflow(1000).run();
        let trace = answer.trace();
        assert!(
            trace.iter().any(|line| {
                line.starts_with("1000 lost to an overflow: ") && line.ends_with(" @ w/log")
            }),
            "the lost note, at the path its watch was asked at: {trace:?}",
        );
        assert!(!trace.iter().any(|line| line.starts_with("1000 event ")));
    }

    /// The scenario ends in the instant the append's first read is sent: its end says the walk out.
    #[test]
    fn an_end_says_a_walk_still_out() {
        append().until(2000).run().pins(
            "
            2 idle
            end: verifying, walking; disk {log=2}; view {log=1}; reference {log=1}
            ",
        );
    }
}
