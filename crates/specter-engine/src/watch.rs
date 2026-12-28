//! The unit: one watch — where it stands, and what of its tree it reads and hears; whose request it
//! runs; and what the daemon knows of that tree, and is doing about it.
//!
//! A watch is founded at the slot of its path, and filed under its number, by the registry
//! ([`Watches::attach`], [`Watches::attach_match`]). The values it moves through stand one module
//! deeper ([`state`]), where a burst is written by its own edges alone.
//!
//! An item is as wide as its widest reader, or a signature that carries it: `pub(crate)` where
//! another module of the engine reads it, this module's own where only its files do, and `state`'s,
//! or its file's, where nothing past that does. What the engine's edge carries is `pub`, and the
//! crate's root exports it.

mod account;
mod answer;
mod conclusion;
mod graft;
mod path;
mod pattern;
mod read;
mod state;
mod turn;
mod watches;

pub use account::{ReactionAccount, WatchAccount};
pub(crate) use answer::AnswerVerdict;
pub use state::{Baseline, FireHistory, RunEnd, TreeSnapshot};
pub(crate) use state::{HeldAnchor, NoteOrigin, PathFinding, Run, StableReason};
pub(crate) use watches::{OrphanRun, OrphanVerdict, Watches};

use path::Prefix;
use specter_core::{
    ClassSet, Diff, MatchEntry, PathWitness, ResourceId, ResourceKind, ScanConfig, WantedWatch,
    WatchId, WatchName, WatchRequest, WatchTarget,
};
use state::{ActiveBurst, AnchorState, DiscoveryState, PendingPath, Reaction, SpawnState};
use std::mem;
use std::path::Path;
use std::sync::Arc;

/// One watch, in three parts by who writes each: its founding, an edit, and the steps that reach it.
///
/// Outside this module one is only ever borrowed, shared, off the registry that founds it
/// ([`Watches`]), so what is open of it is read there and never written. Had by value, its state
/// could be laid whole over a filed watch's, in that one's turn.
#[derive(Debug)]
pub(crate) struct Watch {
    pub(crate) seat: Seat,
    origin: WatchOrigin,
    pub(crate) state: WatchState,
}

/// Where a watch stands and under which name, and what of its tree it reads and hears. Written at
/// its founding alone: an edit of any of it replaces the watch ([`Watch::sits_as`]).
#[derive(Debug)]
pub(crate) struct Seat {
    pub(crate) name: WatchName,
    /// The path it is on, its slot's own.
    pub(crate) path: Arc<Path>,
    /// The Tree's slot of that path, which records the watch ([`crate::tree::Tree::anchored`]).
    pub(crate) anchor: ResourceId,
    /// The scan its tree is read under: a subtree's, or, a dynamic watch's, its pattern's chain.
    pub(crate) scan_config: ScanConfig,
    /// The classes of event it hears its tree by.
    events: ClassSet,
}

/// Who made a watch, and so whose request it runs, or, a dynamic watch's, its matches run
/// ([`Watches::request`]).
#[derive(Debug)]
enum WatchOrigin {
    /// A request, the watch's own, as the operator's set last handed it: an edit the watch sits
    /// through takes its place ([`Watches::rebind`]).
    Requested(Arc<WatchRequest>),
    /// The dynamic watch numbered `dynamic`, whose match it is and whose request it runs, read
    /// through it.
    Matched { dynamic: WatchId },
}

/// What a step moves of a watch, beside its kind, which its founding wrote.
///
/// Its fields are this module's alone: outside it a watch is moved in its turn, by what a step tells
/// it ([`crate::Engine::lend`]).
#[derive(Debug)]
pub(crate) struct WatchState {
    /// What it knows of its anchor or holds of it, and what it is doing about it.
    anchor: AnchorState,
    /// Where it stands on its path, above its anchor.
    prefix: Prefix,
    /// What the view is measured against; it outlives the anchor's loss, which takes the view.
    baseline: Baseline,
    /// What it does when its tree settles, and what that keeps: the one discriminant of its kind.
    reaction: Reaction,
}

impl Watch {
    /// The watch `request` asks for, at `anchor`, the slot of `path`: a watch that runs under the
    /// request's knobs, or, for a pattern, a dynamic watch on its chain, each of whose matches does
    /// ([`Self::matched`]), its own walk heard by the classes that witness a match set, whatever
    /// the request says, so settle-window silence witnesses its matches. Nothing but intent stands
    /// behind a request, so it has seen nothing of its path.
    #[must_use]
    fn requested(anchor: ResourceId, path: Arc<Path>, request: &Arc<WatchRequest>) -> Self {
        let (scan_config, events, reaction) = match &request.target {
            WatchTarget::Path(_) => (
                ScanConfig::Subtree(request.scan.clone()),
                request.events,
                Reaction::Spawn(SpawnState::default()),
            ),
            WatchTarget::Pattern(pattern) => (
                ScanConfig::MatchChain(Arc::clone(&pattern.chain)),
                ClassSet::MEMBERSHIP_CHANGES,
                Reaction::Discovery(DiscoveryState::default()),
            ),
        };
        Self {
            seat: Seat { name: request.name.clone(), path, anchor, scan_config, events },
            origin: WatchOrigin::Requested(Arc::clone(request)),
            state: WatchState::new(reaction, PathWitness::Unobserved),
        }
    }

    /// The match at `anchor`, the slot of `path`, that the dynamic watch numbered `dynamic` is to
    /// hold by `request`, its own: named for the request and the path, its tree read under the
    /// request's scan and heard by its mask, and running the request through `dynamic`. It has seen
    /// of its path what its `entry` into the set says: an enumeration pins cold, and an appearance
    /// is measured against absence, and runs.
    ///
    /// The one constructor that names a dynamic watch, so a watch's origin is the engine's to write,
    /// never a request's; and what it founds runs, so no match holds matches, and a removal's cascade
    /// is one deep.
    #[must_use]
    fn matched(
        dynamic: WatchId, request: &WatchRequest, anchor: ResourceId, path: Arc<Path>,
        entry: MatchEntry,
    ) -> Self {
        let witness = match entry {
            MatchEntry::Enumerated => PathWitness::Unobserved,
            MatchEntry::Appeared => PathWitness::Appeared,
        };
        Self {
            seat: Seat {
                name: request.name.match_at(&path),
                path,
                anchor,
                scan_config: ScanConfig::Subtree(request.scan.clone()),
                events: request.events,
            },
            origin: WatchOrigin::Matched { dynamic },
            state: WatchState::new(Reaction::Spawn(SpawnState::default()), witness),
        }
    }

    /// Whether it sits as the one wanted does: at its anchor, their requests of one chain, or of
    /// none, one scan and one mask. Nothing else of the two is compared: its caller found the watch
    /// by its name, and an edit of its parameters, or of the text of a path that leads where it did,
    /// is one it sits through ([`Watches::rebind`]). A match sits as none: no request asks for one.
    #[must_use]
    pub(crate) fn sits_as(&self, WantedWatch { request, anchor }: &WantedWatch) -> bool {
        // Whole, so a field a request gains is sorted before it compiles.
        let WatchRequest { name: _, target, scan, events, parameters: _ } = &**request;
        let WatchOrigin::Requested(own) = &self.origin else {
            return false;
        };
        // The slot joins its names as `AttachPath` does, so the bytes compare.
        self.seat.path.as_os_str() == anchor.as_str()
            && own.target.chain() == target.chain()
            && own.scan == *scan
            && own.events == *events
    }

    /// What is kept of the watch as it leaves: the run it awaits ([`HeldAnchor::into_run`]), under
    /// its name, at its anchor and as the kind it holds of it. Nothing where it awaits none.
    fn into_orphan_run(self) -> Option<OrphanRun> {
        let Self { seat: Seat { name, anchor, .. }, state, .. } = self;
        let AnchorState::Held(held) = state.anchor else {
            return None;
        };
        let kind = held.kind();
        Some(OrphanRun { name, anchor, kind, run: held.into_run()? })
    }
}

impl WatchOrigin {
    /// The dynamic watch whose match its watch is; `None` for one a request made.
    #[must_use]
    const fn matched_by(&self) -> Option<WatchId> {
        match self {
            Self::Requested(_) => None,
            Self::Matched { dynamic } => Some(*dynamic),
        }
    }

    /// [`Watches::rebind`]'s write: the watch's own request is `request` from now on; returns whether
    /// its parameters moved. A match has none of its own: one asked here is a breach, loud in a debug
    /// build, and moves nothing.
    #[must_use]
    fn rebind(&mut self, request: &Arc<WatchRequest>) -> bool {
        let Self::Requested(own) = self else {
            debug_assert!(false, "a rebind is handed a match, which runs its dynamic watch's");
            return false;
        };
        // By value: actions read again are equal by what they hold, and shared ones by their pointer.
        mem::replace(own, Arc::clone(request)).parameters != request.parameters
    }
}

impl WatchState {
    /// The state of a watch that does as `reaction` says, holds no anchor and has not looked for
    /// it, having seen `witness` of its path: no view, a baseline never set, no prefix, nothing owed.
    fn new(reaction: Reaction, witness: PathWitness) -> Self {
        Self {
            anchor: AnchorState::Pending(PendingPath::new(witness)),
            prefix: Prefix::default(),
            baseline: Baseline::Unset,
            reaction,
        }
    }

    /// Whether the watch holds its anchor.
    #[must_use]
    pub(crate) const fn holds_anchor(&self) -> bool {
        self.held().is_some()
    }

    /// What it holds of its anchor; `None` while it holds none.
    #[must_use]
    pub(crate) const fn held(&self) -> Option<&HeldAnchor> {
        match &self.anchor {
            AnchorState::Pending(_) => None,
            AnchorState::Held(held) => Some(held),
        }
    }

    /// The `&mut` mirror of [`Self::held`], for this module alone: what is held is written in its
    /// watch's turn, which files the watch by it ([`crate::Engine::lend`]).
    const fn held_mut(&mut self) -> Option<&mut HeldAnchor> {
        match &mut self.anchor {
            AnchorState::Pending(_) => None,
            AnchorState::Held(held) => Some(held),
        }
    }

    /// The tree at its anchor as last read whole ([`HeldAnchor::view`]); `None` too while it holds
    /// none.
    #[must_use]
    fn view(&self) -> Option<&TreeSnapshot> {
        self.held()?.view()
    }

    /// The directory of its path its claim above its anchor stands on.
    #[must_use]
    pub(crate) const fn prefix(&self) -> Option<ResourceId> {
        self.prefix.dir()
    }

    /// What the view shows over the baseline ([`Baseline::diff`]); nothing, with no view.
    #[must_use]
    pub(crate) fn net_diff(&self) -> Diff {
        self.view().map_or_default(|view| self.baseline.diff(view))
    }

    /// The kind of anchor the watch holds the watches above it back as, by which their scans read
    /// its place ([`crate::Engine::holders`]); `None` where it holds no one. It holds them where
    /// its burst runs a command, or may. Past its fire it does, whatever fired it, until the burst
    /// ends. Before its fire it does where what it concludes can run one, by what a conclusion asks
    /// ([`HeldAnchor::conclude`]): it is a watch that runs, no `absorb` takes the burst in
    /// ([`HeldAnchor::folds`]), and something asked it for quiet ([`HeldAnchor::is_asked`]) or its
    /// view differs from its baseline already ([`HeldAnchor::differs`]), as a failed run leaves it:
    /// such a burst runs though its read shows nothing new. A cold read, a first one or one over
    /// the tree the baseline holds, is neither, and holds no one.
    #[must_use]
    pub(crate) fn holds_ancestors_as(&self) -> Option<ResourceKind> {
        let held = self.held()?;
        let holds = match (held.burst()?, &self.reaction) {
            (ActiveBurst::PostFire(_), _) => true,
            (ActiveBurst::PreFire(_), Reaction::Spawn(state)) => {
                (held.is_asked() || held.differs(&self.baseline)) && !held.folds(state)
            }
            (ActiveBurst::PreFire(_), Reaction::Discovery(_)) => false,
        };
        holds.then(|| held.kind())
    }
}

#[cfg(test)]
mod tests {
    //! What a burst carries, built by hand — a run, a walk, why it concluded, and the paths a read
    //! or a run holds — and a watch as a request founds it, for the tests of this module's files;
    //! then the unit's own.

    use super::{Watch, WatchState};
    use crate::testkit::{MAX_SETTLE, SETTLE_SPEC, anchor_request, pattern_request};
    use crate::watch::state::{
        AnchorState, Baseline, HeldAnchor, PathScope, PathSet, Reach, Reaction, Run, SpawnState,
        StableReason, TreeSnapshot, Walk,
    };
    use specter_core::testkit::{dir_snapshot, wanted_watch};
    use specter_core::{
        AbsorbMode, ClassSet, CorrelationId, EntryKind, EntryPath, ProbeCorrelation, ResourceId,
        ResourceKind, SubtreeScan, WantedWatch, WatchRequest, WindowOrigin, WindowTrigger,
    };
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// The per-file run of the `len` Effects whose correlations follow on from `first`, each handed
    /// a file named by its place.
    #[must_use]
    pub(super) fn run(first: u64, len: u32) -> Run {
        let files = (0..len).map(|place| EntryPath::BASE.child(&place.to_string())).collect();
        Run::with_files(CorrelationId::from(first), files).expect("a run holds an Effect")
    }

    /// The [`PathScope`] of `paths` — the canonical fixture for what a view is owed, what a run
    /// failed or absorbed, and what a walk is sent to read.
    ///
    /// Paths must be **absolute**, as production's are (a slot's root-materialised `Arc<Path>`): an
    /// LCA is shared from the root down, so a relative path is a fixture bug, caught loudly in dev/CI
    /// and inert in release (the same discipline as
    /// [`dir_snapshot`](specter_core::testkit::dir_snapshot)'s single-component-name check).
    #[must_use]
    pub(super) fn path_scope(paths: &[&str]) -> PathScope {
        let paths = paths.iter().map(|path| {
            debug_assert!(
                path.starts_with('/'),
                "path_scope: '{path}' must be an absolute path \
                 (production captures a root-materialised Arc<Path>)",
            );
            Arc::from(Path::new(path))
        });
        PathScope::Paths(paths.collect())
    }

    /// A walk rooted at the anchor, sent at `sent`, that no test answers.
    #[must_use]
    pub(super) fn walk(sent: Instant) -> Walk {
        Walk { correlation: ProbeCorrelation::default(), root: EntryPath::BASE, sent }
    }

    /// Why a burst concluded whose closing read, its bound reached, met its window closed, or held
    /// open by `open`.
    #[must_use]
    pub(super) fn reason(open: Option<WindowTrigger>) -> StableReason {
        let born = Instant::now();
        let mut held = HeldAnchor::new(ResourceKind::Dir);
        held.renew_burst(open.map(|by| WindowOrigin { by, path: None }), born, SETTLE_SPEC);
        held.wait_for_read(Reach::Close, walk(born));
        assert_eq!(held.take_due(SETTLE_SPEC), None, "its bound, over the read in flight");
        held.note_walk_read(PathSet::default(), None, born, SETTLE_SPEC)
            .expect("an answer at the bound concludes")
    }

    /// The watch `request` founds at `anchor`, taken for the slot of the path the request writes.
    #[must_use]
    pub(super) fn requested(anchor: ResourceId, request: WatchRequest) -> Watch {
        let path = Arc::from(request.target.written_path().as_path());
        Watch::requested(anchor, path, &Arc::new(request))
    }

    /// The fixtures' watch on `/anchor`, at `resource`, as it is founded: holding no anchor.
    fn founded(resource: ResourceId) -> Watch {
        requested(resource, anchor_request("w", "/anchor"))
    }

    /// What `watch`, one that runs, keeps of its runs.
    fn spawn_state(watch: &Watch) -> &SpawnState {
        let Reaction::Spawn(state) = &watch.state.reaction else {
            panic!("a watch that runs");
        };
        state
    }

    /// `watch` at rest, holding its anchor as `kind`, none of it read.
    fn holding(watch: Watch, kind: ResourceKind) -> Watch {
        let anchor = AnchorState::Held(HeldAnchor::new(kind));
        Watch { state: WatchState { anchor, ..watch.state }, ..watch }
    }

    /// The fixtures' watch at `resource`, at rest holding its anchor as `kind`.
    fn at_rest(resource: ResourceId, kind: ResourceKind) -> Watch {
        holding(founded(resource), kind)
    }

    /// The fixtures' watch at rest on a directory, its `absorb` window armed until `expiry`.
    fn absorbing(expiry: Instant) -> Watch {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        let Reaction::Spawn(state) = &mut watch.state.reaction else {
            panic!("a watch that runs");
        };
        state.arm_absorb(expiry, AbsorbMode::ConsumeOnFirst);
        watch
    }

    /// `watch`, which holds its anchor, is in a burst before its fire, to read its tree whole from
    /// `now` ([`HeldAnchor::renew_burst`]): its window opened there by `asked`, if by anything.
    fn start(watch: &mut Watch, asked: Option<WindowTrigger>, now: Instant) {
        let asked = asked.map(|by| WindowOrigin { by, path: None });
        watch.state.held_mut().expect("it holds its anchor").renew_burst(asked, now, SETTLE_SPEC);
    }

    /// `watch`, which holds its anchor, awaits `run`, which a quiet tree started.
    fn fire(watch: &mut Watch, run: Run) {
        start(watch, None, Instant::now());
        let held = watch.state.held_mut().expect("it holds its anchor");
        held.fire_burst(run, &reason(None));
    }

    /// A watch is founded holding no anchor, having come to rest on nothing and standing nowhere.
    #[test]
    fn a_new_watch_holds_no_anchor() {
        let resource = ResourceId::default();
        let watch = founded(resource);
        let AnchorState::Pending(pending) = &watch.state.anchor else {
            panic!("a founding holds no anchor");
        };
        assert_eq!((pending.finding(), watch.state.prefix()), (None, None));
        assert_eq!(watch.state.baseline, Baseline::Unset);
        // It keeps nothing of a run: no window armed, no fold, no fire.
        let state = spawn_state(&watch);
        assert!(state.absorb_window_if_live(Instant::now()).is_none(), "no absorb window");
        assert_eq!(state.absorb_count(), 0, "it has folded nothing");
        let history = state.history();
        assert!(history.last_fired_at.is_none(), "no fire timestamp");
        assert_eq!(history.fire_count, 0, "no cumulative fires");
    }

    /// [`WatchState::holds_ancestors_as`], an arm a row: a burst past its fire holds, whatever it
    /// is, as the kind of its anchor; one before its fire holds where something asked it for quiet,
    /// or its view differs from its baseline already, but for one that folds and a pattern's; a watch
    /// at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let resource = ResourceId::default();
        let subtree = || at_rest(resource, ResourceKind::Dir);
        // Its view lists `a` under the first number, its baseline under the second.
        let measured = |view, baseline| {
            let listing = |a| TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, a)]));
            let mut watch = subtree();
            watch.state.held_mut().expect("it holds its anchor").install_view(listing(view));
            watch.state.baseline = Baseline::Snapshot(listing(baseline));
            watch
        };
        let chain = || {
            let request = pattern_request("disc", "/srv/*/log");
            holding(requested(resource, request), ResourceKind::Dir)
        };
        let holds = |mut watch: Watch, asked| {
            start(&mut watch, asked, Instant::now());
            watch.state.holds_ancestors_as()
        };
        let asked = Some(WindowTrigger::Event);
        let (dir, file) = (Some(ResourceKind::Dir), Some(ResourceKind::File));

        assert_eq!(holds(subtree(), asked), dir, "a burst asked for quiet holds");
        assert_eq!(holds(measured(1, 1), None), None, "a cold one does not");
        assert_eq!(holds(measured(2, 1), None), dir, "one that differs already does");
        let folding = absorbing(Instant::now() + MAX_SETTLE);
        assert_eq!(holds(folding, asked), None, "a burst that folds runs nothing");
        assert_eq!(holds(chain(), asked), None, "a pattern's burst runs no command");
        assert_eq!(subtree().state.holds_ancestors_as(), None, "a watch at rest holds no one");
        let mut fired = at_rest(resource, ResourceKind::File);
        fire(&mut fired, run(1, 1));
        assert_eq!(fired.state.holds_ancestors_as(), file, "a run in flight holds, on a file too");
    }

    /// A watch sits where it is wanted as it was founded, whatever an edit moves of its parameters
    /// and of the text of its path, and not where one moves its anchor, its chain, its scan or its
    /// mask, or asks for the other kind.
    #[test]
    fn sits_as_discriminates_every_axis() {
        let events = ClassSet::CONTENT | ClassSet::METADATA;
        let founding = || WatchRequest { events, ..pattern_request("w", "/w/*") };
        let watch = requested(ResourceId::default(), founding());
        let WantedWatch { anchor, .. } = wanted_watch(founding());
        let sits = |request| {
            watch.sits_as(&WantedWatch { request: Arc::new(request), anchor: anchor.clone() })
        };
        let addressed = |WatchRequest { target, .. }| WatchRequest { target, ..founding() };

        assert!(sits(founding()), "as it was founded");
        let mut slower = founding();
        slower.parameters.settle.settle *= 2;
        assert!(sits(slower), "its parameters");
        assert!(sits(addressed(pattern_request("w", "/link/*"))), "the text of its path");

        assert!(!sits(addressed(pattern_request("w", "/w/*/log"))), "its chain");
        assert!(!sits(addressed(anchor_request("w", "/w"))), "its kind");
        let scan = SubtreeScan { hidden: true, ..SubtreeScan::default() };
        assert!(!sits(WatchRequest { scan, ..founding() }), "its scan");
        assert!(!sits(WatchRequest { events: ClassSet::CONTENT, ..founding() }), "its mask");
        let WantedWatch { anchor, .. } = wanted_watch(pattern_request("w", "/v/*"));
        let elsewhere = WantedWatch { request: Arc::new(founding()), anchor };
        assert!(!watch.sits_as(&elsewhere), "its anchor");
    }
}
