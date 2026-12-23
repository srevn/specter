//! The unit: one watch — what the operator asked of a tree, and where; whose parameters it runs;
//! and what the daemon knows of that tree, and is doing about it.
//!
//! A watch is founded at its anchor's slot, by one attach or one mint ([`Watch::requested`],
//! [`Watch::minted`]), and filed under its number by the registry ([`Watches`]). The values it moves
//! through stand one module deeper ([`state`]), where a burst is written by its own edges alone.
//!
//! An item is as wide as its widest reader, or a signature that carries it: `pub(crate)` where
//! another module of the engine reads it, this module's own where only its files do, and `state`'s,
//! or its file's, where nothing past that does. What the engine's edge carries is `pub`, and the
//! crate's root exports it.

mod account;
mod conclusion;
mod path;
mod read;
mod state;
mod turn;
mod watches;

pub use account::{ReactionAccount, WatchAccount};
pub use state::{AbsorbWindow, Baseline, FireHistory, RunEnd, TreeSnapshot};
pub(crate) use state::{
    Deadline, DescentFinding, EntryNote, HeldAnchor, NoteOrigin, PreFireBurst, Reach, Reaction,
    Run, StableReason, ViewVerdict, Walk, diff_tree,
};
pub(crate) use watches::{OrphanRun, OrphanVerdict, Watches};

use path::Prefix;
use smallvec::smallvec;
use specter_core::{
    ClassSet, DescentWitness, Diff, EntryPath, EntryRef, ResourceId, ResourceKind, ScanConfig,
    WatchId, WatchParameters, WatchRef, WatchRequest, WatchTarget, WindowOrigin,
};
use state::{
    ActiveBurst, AnchorState, AnchorView, AwaitVerdict, DescentState, MintNarration, MintSpec,
    MintState, PathScope, SpawnState, ViewDebt,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use turn::Turn;

/// One watch, in three parts by who writes each: its founding, an edit, and the steps that reach it.
#[derive(Debug)]
pub(crate) struct Watch {
    pub(crate) seat: Seat,
    origin: WatchOrigin,
    pub(crate) state: WatchState,
}

/// What was asked of a watch, and the slot it was founded at. Written at its founding alone: an edit
/// of any of it replaces the watch ([`Watch::sits_as`]).
#[derive(Debug)]
pub(crate) struct Seat {
    /// Its operator-facing name: a request's `[[watch]].name`, a match's `<template_name>@<path>`.
    pub(crate) name: Arc<str>,
    /// The path it is on: its request's, a match's terminus's.
    pub(crate) path: Arc<Path>,
    /// The Tree's slot of that path, which records the watch ([`crate::tree::Tree::anchored`]).
    pub(crate) anchor: ResourceId,
    /// The scan its tree is read under, a subtree's where it runs, a chain's where it mints: behind
    /// its sharing handle, which a walk's request takes across threads.
    pub(crate) scan_config: Arc<ScanConfig>,
    /// The classes of event it hears its tree by.
    pub(crate) events: ClassSet,
}

/// Who made a watch, and so whose parameters it runs, or, a dynamic watch's, its matches run
/// ([`Watches::parameters`]).
#[derive(Debug)]
enum WatchOrigin {
    /// A request, whose parameters are the watch's own. An edit replaces them in place
    /// ([`Watches::rebind`]).
    Declared(WatchParameters),
    /// The dynamic watch numbered `template`, whose parameters it runs, read through it.
    Minted { template: WatchId },
}

/// What a step moves of a watch, beside its kind and what that stamps, which its founding wrote.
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
    /// The watch `request` asks for, at `anchor`, the slot of its path: a watch that runs under the
    /// request's knobs, or, for a pattern, a dynamic watch on its chain, each of whose matches does
    /// ([`Self::minted`]), its own walk heard by the classes that witness a match set, whatever the
    /// request says, so settle-window silence witnesses its matches. Nothing but intent stands behind
    /// a request, so it has seen nothing of its path.
    ///
    /// The request is borrowed, a set keeping it: what the watch keeps of it is cloned.
    #[must_use]
    pub(crate) fn requested(anchor: ResourceId, request: &WatchRequest) -> Self {
        let WatchRequest { name, target, scan, events, parameters } = request;
        let (scan_config, events, reaction) = match target {
            WatchTarget::Path(_) => {
                (ScanConfig::Subtree(scan.clone()), *events, Reaction::Spawn(SpawnState::default()))
            }
            WatchTarget::Pattern(pattern) => (
                ScanConfig::MatchChain(Arc::clone(&pattern.chain)),
                ClassSet::MEMBERSHIP_CHANGES,
                Reaction::Mint {
                    spec: MintSpec::new(scan.clone(), *events),
                    state: MintState::default(),
                },
            ),
        };
        Self {
            seat: Seat {
                name: Arc::clone(name),
                path: Arc::from(target.path().as_path()),
                anchor,
                scan_config: Arc::new(scan_config),
                events,
            },
            origin: WatchOrigin::Declared(parameters.clone()),
            state: WatchState::new(reaction, DescentWitness::Unobserved),
        }
    }

    /// The match `dynamic`, the dynamic watch numbered `template`, mints at `anchor`, the slot of
    /// `path`, having seen `witness` of its path: named for `dynamic` and `path`, holding the scan
    /// and the mask `dynamic` stamps, and running its parameters, through it. `None` where `dynamic`
    /// mints nothing.
    ///
    /// The one constructor that names a dynamic watch, so a watch's origin is the engine's to write,
    /// never a request's; and what it founds runs, so no match mints, and a removal's cascade is
    /// one deep.
    #[must_use]
    pub(crate) fn minted(
        template: WatchId, dynamic: &Self, anchor: ResourceId, path: Arc<Path>,
        witness: DescentWitness,
    ) -> Option<Self> {
        let Reaction::Mint { spec, .. } = &dynamic.state.reaction else {
            return None;
        };
        Some(Self {
            seat: Seat {
                // `<template_name>@<path>`: config validation reserves `@`, so no request's name is
                // a match's, and the first `@` parts the dynamic watch's name from the path — no
                // two matches are named alike.
                name: Arc::from(format!("{}@{}", dynamic.seat.name, path.display())),
                path,
                anchor,
                scan_config: Arc::clone(spec.scan_config()),
                events: spec.events(),
            },
            origin: WatchOrigin::Minted { template },
            state: WatchState::new(Reaction::Spawn(SpawnState::default()), witness),
        })
    }

    /// Whether it sits where `request` asks: at its path, and on the seat [`Self::requested`] founds
    /// from `request` — its kind of watch, and the scan its tree is read under and the mask it hears
    /// it by, or, a dynamic watch's, its chain and the scan and the mask it stamps. Neither its name
    /// nor its parameters are compared: its caller found it by its name, and an edit of its
    /// parameters rebinds it ([`Watches::rebind`]).
    #[must_use]
    pub(crate) fn sits_as(&self, request: &WatchRequest) -> bool {
        // Whole, so a field a request gains is sorted before it compiles.
        let WatchRequest { name: _, target, scan, events, parameters: _ } = request;
        let Self { seat, origin, state } = self;
        // Each is spelled once, by `AttachPath`, so the bytes compare.
        if seat.path.as_os_str() != target.path().as_str() {
            return false;
        }
        match (target, origin, &state.reaction) {
            (WatchTarget::Path(_), WatchOrigin::Declared(_), Reaction::Spawn(_)) => {
                seat.scan_config.subtree() == Some(scan) && seat.events == *events
            }
            (
                WatchTarget::Pattern(pattern),
                WatchOrigin::Declared(_),
                Reaction::Mint { spec, .. },
            ) => {
                seat.scan_config.match_chain() == Some(&pattern.chain)
                    && spec.scan_config().subtree() == Some(scan)
                    && spec.events() == *events
            }
            // A request names no dynamic watch, so it asks for no match; and it edits no watch's
            // kind in place.
            (_, WatchOrigin::Minted { .. }, _)
            | (WatchTarget::Path(_), _, Reaction::Mint { .. })
            | (WatchTarget::Pattern(_), _, Reaction::Spawn(_)) => false,
        }
    }

    /// Who a line about this watch is about, under its number `id`.
    #[must_use]
    pub(crate) fn reference(&self, id: WatchId) -> WatchRef {
        self.seat.reference(id, &self.origin)
    }

    /// What is kept of the watch as it leaves under its number `id`: the run it awaits
    /// ([`HeldAnchor::into_run`]), at its anchor and as the kind it holds of it, said as the watch
    /// was. Nothing where it awaits none.
    fn into_orphan_run(self, id: WatchId) -> Option<OrphanRun> {
        let Self { seat: Seat { name, anchor, .. }, origin, state } = self;
        let AnchorState::Held(held) = state.anchor else {
            return None;
        };
        let kind = held.kind();
        let run = held.into_run()?;
        // Its name moved, where a line's reference clones it ([`Seat::reference`]).
        let watch = WatchRef { name, id, minted_by: origin.minted_by() };
        Some(OrphanRun { watch, anchor, kind, run })
    }
}

impl Seat {
    /// Who a line about its watch is about, under the watch's number `id`: one a dynamic watch
    /// minted, where `origin` says so.
    fn reference(&self, id: WatchId, origin: &WatchOrigin) -> WatchRef {
        WatchRef { name: Arc::clone(&self.name), id, minted_by: origin.minted_by() }
    }

    /// The classes of the shape's proof object ([`ScanConfig::proof_classes`]) the events mask does
    /// not announce: none where a watch speaks for each entry it is on. In each it holds, no watch
    /// speaks for any entry — every leaf, without `content`; every listing, without `structure`.
    #[must_use]
    fn unannounced(&self) -> ClassSet {
        self.scan_config.proof_classes() - self.events
    }
}

impl WatchOrigin {
    /// The dynamic watch that minted its watch; `None` for one a request declared.
    #[must_use]
    const fn minted_by(&self) -> Option<WatchId> {
        match self {
            Self::Declared(_) => None,
            Self::Minted { template } => Some(*template),
        }
    }

    /// [`Watches::rebind`]'s write: the watch's own parameters are `parameters` from now on; returns
    /// whether they moved. A match has none of its own: one asked here is a breach, loud in a debug
    /// build, and moves nothing.
    #[must_use]
    fn rebind(&mut self, parameters: &WatchParameters) -> bool {
        let Self::Declared(own) = self else {
            debug_assert!(false, "a rebind is handed a match, which runs its dynamic watch's");
            return false;
        };
        // By value: a program lowered again is equal by its ops, one shared by its pointer first.
        if *own == *parameters {
            return false;
        }
        own.clone_from(parameters);
        true
    }
}

impl WatchState {
    /// The state of a watch that does as `reaction` says, holds no anchor and has not looked for
    /// it, having seen `witness` of its path: no view, a baseline never set, no prefix, nothing owed.
    fn new(reaction: Reaction, witness: DescentWitness) -> Self {
        Self {
            anchor: AnchorState::Pending(DescentState::new(witness)),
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
    pub(crate) fn view(&self) -> Option<&TreeSnapshot> {
        self.held()?.view()
    }

    /// What stopped the watch's path where it last came to rest; `None` where it has not, or holds
    /// its anchor.
    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        match &self.anchor {
            AnchorState::Pending(descent) => descent.finding(),
            AnchorState::Held(_) => None,
        }
    }

    /// The directory of its path its claim above its anchor stands on.
    #[must_use]
    pub(crate) const fn prefix(&self) -> Option<ResourceId> {
        self.prefix.dir()
    }

    /// The baseline ([`Baseline`]).
    #[must_use]
    pub(crate) const fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    /// What the watch does when its tree settles, and what that keeps.
    #[must_use]
    pub(crate) const fn reaction(&self) -> &Reaction {
        &self.reaction
    }

    /// Whether the view differs from the baseline: from absence always, from a tree by hash. A view
    /// implies a baseline, a first view pinning it; with no view nothing differs.
    #[must_use]
    pub(crate) fn differs(&self) -> bool {
        self.view().is_some_and(|view| match &self.baseline {
            Baseline::Absent => true,
            Baseline::Snapshot(tree) => view.hash() != tree.hash(),
            Baseline::Unset => false,
        })
    }

    /// The view's diff against the baseline: against a tree, [`diff_tree`]'s; against absence, every
    /// entry the view holds, created. A watch with no view has nothing to diff.
    #[must_use]
    pub(crate) fn net_diff(&self) -> Diff {
        let Some(view) = self.view() else {
            return Diff::default();
        };
        match (&self.baseline, view) {
            (Baseline::Snapshot(tree), view) => diff_tree(tree, view),
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::Dir(listing)) => {
                Diff::all_created(listing)
            }
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::File(leaf)) => {
                Diff { created: smallvec![EntryRef::at_anchor(leaf)], ..Diff::default() }
            }
        }
    }

    /// Whether its burst before its fire folds where it would run: its `absorb` window ends past
    /// what woke that burst ([`PreFireBurst::woken`]), whether the window was live then or was armed
    /// since, as the burst went on. The burst may outlast the window: what began inside it is taken
    /// in whole.
    #[must_use]
    pub(crate) fn folds(&self) -> bool {
        self.held()
            .and_then(HeldAnchor::pre_fire_burst)
            .is_some_and(|burst| self.absorb_window_if_live(burst.woken).is_some())
    }

    /// Its `absorb` window, where it is live at `at` ([`SpawnState::absorb_window_if_live`]); a
    /// dynamic watch, which runs nothing, holds none.
    #[must_use]
    fn absorb_window_if_live(&self, at: Instant) -> Option<&AbsorbWindow> {
        match &self.reaction {
            Reaction::Spawn(state) => state.absorb_window_if_live(at),
            Reaction::Mint { .. } => None,
        }
    }

    /// The kind of anchor the watch holds its covering ancestors' fire back as, by which the scans
    /// above read its place; `None` where it holds no one. It holds them where its burst runs a
    /// command, or may. Past its fire it does, whatever fired it, until the burst ends. Before its
    /// fire it does where what it concludes can run one: it is a watch that runs
    /// ([`Reaction::Spawn`]), no `absorb` takes the burst in ([`Self::folds`]), and something asked
    /// it for quiet ([`PreFireBurst::opened`]) or its view differs from its baseline already
    /// ([`Self::differs`]), as a failed run leaves it: such a burst runs though its read shows
    /// nothing new. A cold read, a first one or one over the tree the baseline holds, is neither,
    /// and holds no one.
    #[must_use]
    pub(crate) fn holds_ancestors_as(&self) -> Option<ResourceKind> {
        let held = self.held()?;
        let holds = match held.burst()? {
            ActiveBurst::PostFire(_) => true,
            ActiveBurst::PreFire(burst) => {
                matches!(self.reaction, Reaction::Spawn(_))
                    && (burst.opened.is_some() || self.differs())
                    && !self.folds()
            }
        };
        holds.then(|| held.kind())
    }

    /// Install `tree`, the answer of a read that read all it was sent for, as the view: its one
    /// writer. A first view, over a baseline never set ([`Baseline::Unset`]), is the baseline too:
    /// what the watch attached over is never run on.
    ///
    /// A walk answers the watch that holds its anchor, and [`crate::probe::certify_answer`] takes a
    /// tree of another kind for a read that found nothing, before any commit. A view on a watch that
    /// holds none, or of another kind, is a breach, loud in a debug build: a release one drops the
    /// first, and holds the anchor as the second was read.
    pub(crate) fn install_view(&mut self, tree: TreeSnapshot) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "install_view: a view on a watch that holds no anchor");
            return;
        };
        debug_assert_eq!(held.kind(), tree.kind(), "install_view: a view of another kind");
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(tree.clone());
        }
        held.view = AnchorView::Read(tree);
    }

    /// The read after its run is committed: the baseline moves to the view, but for what is kept of
    /// it as it moves ([`Baseline::rebase`]).
    pub(crate) fn rebase_baseline(&mut self, turn: &Turn<'_>) {
        if let AnchorState::Held(held) = &self.anchor {
            self.baseline.rebase(held, &turn.seat().path);
        } else {
            debug_assert!(false, "rebase_baseline: no anchor held");
        }
    }

    /// Sort what a commit at its walk's `root` shows ([`ViewDebt::sort`]): `diff`, between `prior`,
    /// the view there before the commit, and `answer`. Its entries are read under the watch's path,
    /// in the classes its shape's proof holds.
    pub(crate) fn sort_diff(
        &mut self, root: &EntryPath, diff: &Diff, prior: &TreeSnapshot, answer: &TreeSnapshot,
        turn: &Turn<'_>,
    ) -> Option<WindowOrigin> {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "sort_diff: no anchor held");
            return None;
        };
        let Seat { path, scan_config, .. } = turn.seat();
        held.debt.sort(diff, &root.under(path), prior, answer, scan_config.proof_classes())
    }

    /// Its path was seen incomplete ([`DescentState::note_incomplete`]). Nothing where it holds its
    /// anchor.
    pub(crate) const fn note_incomplete(&mut self) {
        if let AnchorState::Pending(descent) = &mut self.anchor {
            descent.note_incomplete();
        }
    }

    /// Record one absorbed fold ([`SpawnState::note_absorb_fold`]).
    pub(crate) fn note_absorb_fold(&mut self) {
        match &mut self.reaction {
            Reaction::Spawn(state) => state.note_absorb_fold(),
            Reaction::Mint { .. } => {
                debug_assert!(false, "note_absorb_fold: a dynamic watch runs no command");
            }
        }
    }

    /// The live burst concluded on the baseline and ran nothing: where something asked it for quiet
    /// — an event, an appearance, what an earlier burst left owed — count it. A first read's pin
    /// and a reseed over an unchanged tree asked nothing, and count nothing.
    pub(crate) fn note_suppressed(&mut self) {
        let burst = self.held().and_then(HeldAnchor::pre_fire_burst);
        if burst.is_some_and(|burst| burst.opened.is_some()) {
            match &mut self.reaction {
                Reaction::Spawn(state) => state.note_suppressed(),
                Reaction::Mint { .. } => {
                    debug_assert!(false, "note_suppressed: a dynamic watch runs no command");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! What a burst carries, built by hand — a run, a walk, and the paths a read or a run holds —
    //! for the tests of this module's files; then the unit's own.

    use super::{
        AnchorState, Baseline, ClassSet, HeldAnchor, PathScope, Reaction, Run, SpawnState,
        StableReason, TreeSnapshot, Walk, Watch, WatchOrigin, WatchState, WindowOrigin,
    };
    use crate::testkit::{MAX_SETTLE, SETTLE, SETTLE_SPEC, anchor_request, discovery_request};
    use specter_core::testkit::{dir_snapshot, file_leaf};
    use specter_core::{
        AbsorbMode, CorrelationId, EntryKind, EntryPath, ProbeCorrelation, ResourceId,
        ResourceKind, ScanConfig, SubtreeScan, WatchRequest, WindowTrigger,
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

    /// The fixtures' watch on `/anchor`, at `resource`, as it is founded: holding no anchor.
    fn founded(resource: ResourceId) -> Watch {
        Watch::requested(resource, &anchor_request("w", "/anchor"))
    }

    /// What `watch`, one a request declared, keeps as a watch that runs.
    fn spawn_state(watch: &Watch) -> &SpawnState {
        let Reaction::Spawn(state) = &watch.state.reaction else {
            panic!("a watch a request declared runs");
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
            panic!("a watch a request declared runs");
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
        held.fire_burst(run, &StableReason::Natural);
    }

    /// A directory that lists the file `a` alone, of identity `inode`.
    fn listing(inode: u64) -> TreeSnapshot {
        TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, inode)]))
    }

    /// A watch is founded holding no anchor, having come to rest on nothing and standing nowhere.
    #[test]
    fn a_new_watch_holds_no_anchor() {
        let resource = ResourceId::default();
        let watch = founded(resource);
        assert!(watch.state.held().is_none());
        assert_eq!((watch.state.finding(), watch.state.prefix()), (None, None));
        assert_eq!(watch.state.baseline(), &Baseline::Unset);
        // It keeps nothing of a run: no window armed, no fold, no fire.
        let state = spawn_state(&watch);
        assert!(state.absorb_window_if_live(Instant::now()).is_none(), "no absorb window");
        assert_eq!(state.absorb_count(), 0, "it has folded nothing");
        let history = state.history();
        assert!(history.last_fired_at.is_none(), "no fire timestamp");
        assert_eq!(history.fire_count, 0, "no cumulative fires");
    }

    /// For the `Subtree` shape, [`Seat::unannounced`] is what [`ClassSet::SUBTREE_CHANGES`] holds
    /// beyond the mask: `metadata` is no class of the proof. (The shape dispatch — a `MatchChain`
    /// watch under the identical masks — is pinned by [`unannounced_dispatches_on_scan_shape`].)
    #[test]
    fn unannounced_is_what_the_subtree_proof_holds_beyond_the_mask() {
        let resource = ResourceId::default();
        let unannounced = |events| {
            let request = WatchRequest { events, ..anchor_request("w", "/w") };
            Watch::requested(resource, &request).seat.unannounced()
        };

        assert_eq!(unannounced(ClassSet::EMPTY), ClassSet::SUBTREE_CHANGES, "no class announced");
        assert_eq!(
            unannounced(ClassSet::STRUCTURE),
            ClassSet::CONTENT,
            "without content, no watch speaks for a leaf",
        );
        assert_eq!(
            unannounced(ClassSet::CONTENT),
            ClassSet::STRUCTURE,
            "without structure, no watch speaks for a listing",
        );
        assert_eq!(unannounced(ClassSet::CONTENT | ClassSet::METADATA), ClassSet::STRUCTURE);
        assert_eq!(unannounced(ClassSet::STRUCTURE | ClassSet::METADATA), ClassSet::CONTENT);
        assert_eq!(unannounced(ClassSet::SUBTREE_CHANGES), ClassSet::EMPTY);
        assert_eq!(unannounced(ClassSet::SUBTREE_CHANGES | ClassSet::METADATA), ClassSet::EMPTY);
    }

    /// The classes are shape-owned: a `MatchChain` watch's proof object is the match set, whose
    /// changes are all `structure` — so the STRUCTURE-only mask that leaves `content` unannounced
    /// on a `Subtree` (the sibling test above) is a chain's whole mask, and every kernel watch on
    /// it speaks for the set.
    #[test]
    fn unannounced_dispatches_on_scan_shape() {
        let resource = ResourceId::default();
        let chain = Watch::requested(resource, &discovery_request("disc", "/srv/*/log"));
        assert_eq!(
            chain.seat.unannounced(),
            ClassSet::EMPTY,
            "STRUCTURE covers MEMBERSHIP_CHANGES — every watch speaks for the match set",
        );
    }

    /// A first view over a baseline never set is the baseline, and a later one leaves it, one of
    /// another kind too: the anchor returned as that is measured against what it left.
    #[test]
    fn a_first_view_is_the_baseline() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.state.install_view(listing(1));
        let first = Baseline::Snapshot(listing(1));
        assert_eq!(watch.state.baseline(), &first);
        assert!(!watch.state.differs());

        watch.state.install_view(listing(2));
        assert_eq!(watch.state.baseline(), &first, "a view stands");
        assert!(watch.state.differs());

        let mut returned = holding(watch, ResourceKind::File);
        returned.state.install_view(TreeSnapshot::File(file_leaf(EntryKind::File, 3)));
        assert_eq!(returned.state.baseline(), &first, "a file took the directory's name");
        assert!(returned.state.differs());
    }

    /// An anchor that appeared is measured against absence: every entry its view holds is created.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        watch.state.baseline = Baseline::Absent;
        let files = [("a", EntryKind::File, 1), ("b", EntryKind::File, 2)];
        watch.state.install_view(TreeSnapshot::Dir(dir_snapshot(&files)));
        assert_eq!(
            watch.state.baseline(),
            &Baseline::Absent,
            "a view over absence is no first read"
        );
        assert!(watch.state.differs());
        let diff = watch.state.net_diff();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, ["a", "b"]);
    }

    /// A view of another kind than the anchor's is a breach of its commit, loud in a debug build;
    /// in a release one the anchor is held as it was read.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "install_view: a view of another kind"))]
    fn install_view_of_another_kind_is_loud_in_debug_and_holds_what_was_read() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::File);
        watch.state.install_view(listing(1));
        assert_eq!(watch.state.held().map(HeldAnchor::kind), Some(ResourceKind::Dir));
    }

    /// [`WatchState::holds_ancestors_as`], an arm a row: a burst past its fire holds, whatever it
    /// is, as the kind of its anchor; one before its fire holds where something asked it for quiet,
    /// or its view differs from its baseline already, but for one that folds and a pattern's; a watch
    /// at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let resource = ResourceId::default();
        let subtree = || at_rest(resource, ResourceKind::Dir);
        // Its reads found each of `inodes` at `a` in turn, the first of them its baseline.
        let read = |inodes: &[u64]| {
            let mut watch = subtree();
            for &inode in inodes {
                watch.state.install_view(listing(inode));
            }
            watch
        };
        let chain = || {
            let request = discovery_request("disc", "/srv/*/log");
            holding(Watch::requested(resource, &request), ResourceKind::Dir)
        };
        let holds = |mut watch: Watch, asked| {
            start(&mut watch, asked, Instant::now());
            watch.state.holds_ancestors_as()
        };
        let asked = Some(WindowTrigger::Event);
        let (dir, file) = (Some(ResourceKind::Dir), Some(ResourceKind::File));

        assert_eq!(holds(subtree(), asked), dir, "a burst asked for quiet holds");
        assert_eq!(holds(read(&[1]), None), None, "a cold one does not");
        assert_eq!(holds(read(&[1, 2]), None), dir, "one that differs already does");
        let folding = absorbing(Instant::now() + MAX_SETTLE);
        assert_eq!(holds(folding, asked), None, "a burst that folds runs nothing");
        assert_eq!(holds(chain(), asked), None, "a pattern's burst runs no command");
        assert_eq!(subtree().state.holds_ancestors_as(), None, "a watch at rest holds no one");
        let mut fired = at_rest(resource, ResourceKind::File);
        fire(&mut fired, run(1, 1));
        assert_eq!(fired.state.holds_ancestors_as(), file, "a run in flight holds, on a file too");
    }

    /// A burst before its fire folds by a window that ends past what woke it: one live then, or one
    /// armed since, were it of no width. One woken as its window ends runs, as one with no window
    /// does; and a watch at rest, or past its fire, has no burst to fold.
    #[test]
    fn a_burst_folds_by_a_window_that_ends_past_what_woke_it() {
        let before = Instant::now();
        let armed = before + SETTLE;
        let ends = armed + SETTLE;
        let folds = |woken, mut watch: Watch| {
            start(&mut watch, None, woken);
            watch.state.folds()
        };

        assert!(folds(armed, absorbing(ends)), "woken inside it");
        assert!(folds(before, absorbing(ends)), "met by its arming");
        assert!(folds(before, absorbing(armed)), "met by one of no width");
        assert!(!folds(ends, absorbing(ends)), "woken as it ends");
        assert!(!folds(armed, at_rest(ResourceId::default(), ResourceKind::Dir)), "no window");
        let mut watch = absorbing(ends);
        assert!(!watch.state.folds(), "at rest");
        fire(&mut watch, run(1, 1));
        assert!(!watch.state.folds(), "past its fire");
    }

    /// A conclusion that owed no run counts where something asked its burst for quiet, and nowhere
    /// else: a cold read's pin asked nothing.
    #[test]
    fn note_suppressed_counts_only_a_burst_asked_for_quiet() {
        for (asked, counted) in [(None, 0), (Some(WindowTrigger::Event), 1)] {
            let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
            start(&mut watch, asked, Instant::now());
            watch.state.note_suppressed();
            assert_eq!(spawn_state(&watch).suppressed_count(), counted, "asked by {asked:?}");
        }
    }

    /// A watch sits as the request that founded it, and as no request with one of its axes moved: a
    /// declared watch's path, kind, scan and mask, and a dynamic watch's prefix, kind, chain and
    /// the scan and mask it stamps.
    #[test]
    fn sits_as_discriminates_every_axis() {
        let hidden = || SubtreeScan::builder().hidden(true).build();
        let declared = WatchRequest {
            events: ClassSet::CONTENT | ClassSet::METADATA,
            ..anchor_request("w", "/w")
        };
        let watch = Watch::requested(ResourceId::default(), &declared);
        assert!(watch.sits_as(&declared), "the request that founded it");
        let request = WatchRequest { target: anchor_request("w", "/v").target, ..declared.clone() };
        assert!(!watch.sits_as(&request), "the path must discriminate");
        let request = WatchRequest { scan: hidden(), ..declared.clone() };
        assert!(!watch.sits_as(&request), "the scan must discriminate");
        let request = WatchRequest { events: ClassSet::CONTENT, ..declared.clone() };
        assert!(!watch.sits_as(&request), "events must discriminate");
        let request = WatchRequest { target: discovery_request("w", "/w/*").target, ..declared };
        assert!(!watch.sits_as(&request), "the kind must discriminate");

        let dynamic = discovery_request("d", "/srv/*");
        let watch = Watch::requested(ResourceId::default(), &dynamic);
        assert!(watch.sits_as(&dynamic), "the request that founded the dynamic watch");
        let request =
            WatchRequest { target: discovery_request("d", "/opt/*").target, ..dynamic.clone() };
        assert!(!watch.sits_as(&request), "the prefix must discriminate");
        let request =
            WatchRequest { target: discovery_request("d", "/srv/*/log").target, ..dynamic.clone() };
        assert!(!watch.sits_as(&request), "the chain must discriminate");
        let request = WatchRequest { scan: hidden(), ..dynamic.clone() };
        assert!(!watch.sits_as(&request), "the scan it stamps must discriminate");
        let request = WatchRequest { events: ClassSet::CONTENT, ..dynamic.clone() };
        assert!(!watch.sits_as(&request), "the mask it stamps must discriminate");
        let request = WatchRequest { target: anchor_request("d", "/srv").target, ..dynamic };
        assert!(!watch.sits_as(&request), "the dynamic watch's kind must discriminate");
    }

    /// A dynamic watch reads its chain alone, under STRUCTURE, the classes that witness a match set,
    /// whatever the request says; the request's mask it stamps, and its parameters its matches run.
    #[test]
    fn a_dynamic_watch_reads_its_chain_under_its_own_mask() {
        let request = discovery_request("disc", "/srv/*/log");
        let watch = Watch::requested(ResourceId::default(), &request);
        let specter_core::WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a pattern's request");
        };
        assert_eq!(*watch.seat.scan_config, ScanConfig::MatchChain(Arc::clone(&pattern.chain)));
        assert_eq!(watch.seat.events, ClassSet::STRUCTURE);
        let (WatchOrigin::Declared(parameters), Reaction::Mint { spec, .. }) =
            (&watch.origin, &watch.state.reaction)
        else {
            panic!("a pattern's watch is a dynamic watch, its parameters its own");
        };
        assert_eq!((spec.events(), parameters), (request.events, &request.parameters));
    }

    /// A watch a request declared holds the request's program as it is: the config's lowered `Arc`
    /// flows through its founding without a new allocation.
    #[test]
    fn requested_does_not_rewrap_program_arc() {
        let request = anchor_request("w", "/w");
        let watch = Watch::requested(ResourceId::default(), &request);
        let WatchOrigin::Declared(parameters) = &watch.origin else {
            panic!("a declared watch runs its own parameters");
        };
        assert!(
            Arc::ptr_eq(parameters.spawn.program(), request.parameters.spawn.program()),
            "Watch::requested must not allocate a new ActionProgram",
        );
    }
}
