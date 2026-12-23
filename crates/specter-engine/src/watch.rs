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
mod state;
mod watches;

pub use account::{ReactionAccount, WatchAccount};
pub use state::{AbsorbWindow, Baseline, FireHistory, RunEnd, TreeSnapshot};
pub(crate) use state::{
    AnchorState, AwaitVerdict, Deadline, DescentFinding, EntryNote, HeldAnchor, MintNarration,
    NoteOrigin, PathScope, PreFireBurst, Reach, Reaction, Run, StableReason, ViewDebt, Walk,
    diff_tree,
};
pub(crate) use watches::{OrphanRun, OrphanVerdict, Watches};

use smallvec::smallvec;
use specter_core::{
    AbsorbMode, ClassSet, CorrelationId, DescentWitness, Diff, EffectOutcome, EntryPath, EntryRef,
    ResourceId, ResourceKind, ScanConfig, WatchId, WatchParameters, WatchRef, WatchRequest,
    WatchTarget, WindowOrigin,
};
use state::{
    ActiveBurst, AnchorView, DescentState, MintSpec, MintState, PostFirePhase, SpawnState,
};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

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
/// Its fields are this module's alone: outside it a watch is moved by the edges here, and by those
/// of what it holds of its anchor ([`Watches::write_burst`]).
#[derive(Debug)]
pub(crate) struct WatchState {
    /// What it knows of its anchor or holds of it, and what it is doing about it.
    anchor: AnchorState,
    /// The directory of its path its one claim above its anchor stands on
    /// ([`crate::tree::ClaimKey::Prefix`]): where it waits, or, while it holds its anchor, the
    /// nearest directory above it that bound, by an answer, when it last came to stand. `None` where
    /// its anchor is `/`, and where no directory it would stand on has bound. Written with its
    /// claim's edge on the Tree; a claim under its key on any other slot awaits an answer, inside a
    /// step's round alone.
    prefix: Option<ResourceId>,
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
        WatchRef { name: Arc::clone(&self.seat.name), id, minted_by: self.origin.minted_by() }
    }

    /// What is kept of the watch as it leaves under its number `id`: the run it awaits, at its anchor
    /// and as the kind it holds of it, said as the watch was. Nothing where it awaits none. Its arms
    /// are [`HeldAnchor::outstanding`]'s, which the removal's line reads before this keeps the run.
    fn into_orphan_run(self, id: WatchId) -> Option<OrphanRun> {
        let Self { seat: Seat { name, anchor, .. }, origin, state } = self;
        let AnchorState::Held(held) = state.anchor else {
            return None;
        };
        let kind = held.kind();
        match held.burst? {
            ActiveBurst::PostFire(burst) => match burst.phase {
                PostFirePhase::Awaiting(run) => {
                    // Its name moved, where a line's reference clones it ([`Self::reference`]).
                    let watch = WatchRef { name, id, minted_by: origin.minted_by() };
                    Some(OrphanRun { watch, anchor, kind, run })
                }
                PostFirePhase::Rebasing { .. } => None,
            },
            ActiveBurst::PreFire(_) => None,
        }
    }
}

impl Seat {
    /// The classes of the shape's proof object ([`ScanConfig::proof_classes`]) the events mask does
    /// not announce: none where a watch speaks for each entry it is on. In each it holds, no watch
    /// speaks for any entry — every leaf, without `content`; every listing, without `structure`.
    #[must_use]
    pub(crate) fn unannounced(&self) -> ClassSet {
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
    const fn new(reaction: Reaction, witness: DescentWitness) -> Self {
        Self {
            anchor: AnchorState::Pending(DescentState::new(witness)),
            prefix: None,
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

    /// The `&mut` mirror of [`Self::held`], for this module alone: outside it what is held is lent
    /// by the registry, which files the watch by it ([`Watches::write_burst`]).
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
        self.prefix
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

    /// Move the baseline to the view, but for what is kept of it as it moves ([`HeldAnchor::kept`]):
    /// each path kept keeps the state the baseline holds there, read under `path`, the watch's, and
    /// the whole subtree kept leaves the baseline as it is.
    ///
    /// The anchor holds a view wherever it is called, and it is never called on a looping arm: an
    /// anchor's return keeps what it is measured against until a burst concludes.
    pub(crate) fn rebase_baseline(&mut self, path: &Path) {
        if let AnchorState::Held(held) = &self.anchor
            && let Some(view) = held.view()
        {
            self.baseline.rebase(view, &held.kept(), path);
        } else {
            debug_assert!(false, "rebase_baseline: no view to move the baseline to");
        }
    }

    /// Sort what a commit at its walk's `root` shows ([`ViewDebt::sort`]): `diff`, between `prior`,
    /// the view there before the commit, and `answer`. Its entries are read under the path of `seat`,
    /// the watch's, in the classes its shape's proof holds.
    pub(crate) fn sort_diff(
        &mut self, seat: &Seat, root: &EntryPath, diff: &Diff, prior: &TreeSnapshot,
        answer: &TreeSnapshot,
    ) -> Option<WindowOrigin> {
        let AnchorState::Held(held) = &mut self.anchor else {
            return None;
        };
        held.debt.sort(
            diff,
            &root.under(&seat.path),
            prior,
            answer,
            seat.scan_config.proof_classes(),
        )
    }

    /// Hold what its anchor's watch was found on, an object of `kind` it has read nothing of: the
    /// one it waited for, or another under the name of the one it held, whose burst, if it is in
    /// one, stands ([`HeldAnchor::replace`]). It appeared where its path was seen incomplete or
    /// another object held the name ([`Self::note_appeared`]). Hands back what the hold ends: the
    /// wait, what the watch had come to rest on and seen of its path; or what it held of the last
    /// object, its burst out of it, the claims under whose view are the caller's to let go. Inverse
    /// of [`Self::lose_anchor`].
    pub(crate) fn hold_anchor(&mut self, kind: ResourceKind) -> AnchorState {
        match &mut self.anchor {
            AnchorState::Held(held) => {
                let last = held.replace(kind);
                self.note_appeared();
                AnchorState::Held(last)
            }
            AnchorState::Pending(descent) => {
                if descent.witness == DescentWitness::Appeared {
                    self.note_appeared();
                }
                std::mem::replace(&mut self.anchor, AnchorState::Held(HeldAnchor::new(kind)))
            }
        }
    }

    /// The anchor it holds appeared: a baseline never set is absence ([`Baseline::Absent`]), so all
    /// the anchor holds is new, and a dynamic watch holds a certified set, the empty one, so a match
    /// its pass finds in a branch that stood appeared ([`MintState::close_enumeration`]). A baseline
    /// that was set stands: an anchor that returns is measured against what it left.
    fn note_appeared(&mut self) {
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Absent;
        }
        // Its pass could not read this off its Seed: a cold Seed an event interrupts has its window
        // opened too.
        if let Reaction::Mint { state, .. } = &mut self.reaction {
            state.close_enumeration();
        }
    }

    /// Hold the anchor no longer, having seen nothing of its path and come to rest on nothing. Hands
    /// back all it held of it, the burst it was in with it; `None` where it held none, which leaves
    /// it as it is, with what it rests on and has seen of its path. The baseline stands, for the
    /// anchor's return to be measured against, and so does the prefix: the watch stands where it
    /// stood. Inverse of [`Self::hold_anchor`], and the registry's to call, which files the watch
    /// by it ([`Watches::lose_anchor`]).
    ///
    /// While its run is awaited a watch gives up nothing ([`HeldAnchor::awaits_run`]): asked then,
    /// it is left as it is, a breach, loud in a debug build.
    fn lose_anchor(&mut self) -> Option<HeldAnchor> {
        if self.held().is_some_and(HeldAnchor::awaits_run) {
            debug_assert!(false, "lose_anchor: the watch awaits its run");
            return None;
        }
        let descent = DescentState::new(DescentWitness::Unobserved);
        match std::mem::replace(&mut self.anchor, AnchorState::Pending(descent)) {
            AnchorState::Held(held) => Some(held),
            kept @ AnchorState::Pending(_) => {
                self.anchor = kept;
                None
            }
        }
    }

    /// The watch comes to rest on `finding`; returns whether that is news, and writes it where it
    /// is: `false` where it rested on `finding` already, and where it holds its anchor, which rests
    /// on nothing.
    pub(crate) fn wait_on(&mut self, finding: DescentFinding) -> bool {
        match &mut self.anchor {
            AnchorState::Pending(descent) => descent.finding.replace(finding) != Some(finding),
            AnchorState::Held(_) => false,
        }
    }

    /// Its path was seen incomplete: an anchor it finds from now on appeared. Nothing where it holds
    /// its anchor.
    pub(crate) const fn note_incomplete(&mut self) {
        if let AnchorState::Pending(descent) = &mut self.anchor {
            descent.witness = DescentWitness::Appeared;
        }
    }

    /// It stands on `dir` from now on; returns the directory it leaves, for its claim there to be
    /// let go: none where it stood on `dir` already, or on none.
    pub(crate) fn replace_prefix(&mut self, dir: ResourceId) -> Option<ResourceId> {
        self.prefix.replace(dir).filter(|left| *left != dir)
    }

    /// It stands on `resource` no longer, where it did; returns whether it did.
    pub(crate) fn leave_prefix(&mut self, resource: ResourceId) -> bool {
        self.prefix.take_if(|prefix| *prefix == resource).is_some()
    }

    /// Count the completion of the Effect minted `correlation`, which ended as `outcome` says, toward
    /// the run the watch awaits, whose [`Run`] is the count's one writer: [`AwaitVerdict::Unawaited`]
    /// where it awaits none. What a failed Effect was handed is read under `path`, the watch's.
    #[must_use]
    pub(crate) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, path: &Arc<Path>,
    ) -> AwaitVerdict {
        match self.held_mut().and_then(|held| held.burst.as_mut()) {
            Some(ActiveBurst::PostFire(burst)) => {
                burst.note_effect_completion(correlation, outcome, path)
            }
            Some(ActiveBurst::PreFire(_)) | None => AwaitVerdict::Unawaited,
        }
    }

    /// A fire of `count` Effects at `now` ([`SpawnState::record_fired`]): at most once a fire.
    pub(crate) fn record_fired(&mut self, count: NonZeroU32, now: Instant) {
        match &mut self.reaction {
            Reaction::Spawn(state) => state.record_fired(count, now),
            Reaction::Mint { .. } => {
                debug_assert!(false, "record_fired: a dynamic watch runs no command");
            }
        }
    }

    /// Its run ended as `end` at `now` ([`SpawnState::record_ended`]).
    pub(crate) fn record_ended(&mut self, end: RunEnd, now: Instant) {
        match &mut self.reaction {
            Reaction::Spawn(state) => state.record_ended(end, now),
            Reaction::Mint { .. } => {
                debug_assert!(false, "record_ended: a dynamic watch runs no command");
            }
        }
    }

    /// Arm (or re-arm) the operator `absorb` window: the last writer wins, over the whole window.
    /// It takes in the burst it finds in flight before its fire, as one woken inside it
    /// ([`Self::folds`]). A dynamic watch holds no window: one handed here is a breach, loud in a
    /// debug build.
    pub(crate) fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        match &mut self.reaction {
            Reaction::Spawn(state) => state.arm_absorb(expiry, mode),
            Reaction::Mint { .. } => {
                debug_assert!(false, "arm_absorb: a dynamic watch runs no command");
            }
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

    /// Whether the dynamic watch makes `what` now ([`MintState::narrate_once`]).
    pub(crate) fn narrate_once(&mut self, what: MintNarration) -> bool {
        match &mut self.reaction {
            Reaction::Mint { state, .. } => state.narrate_once(what),
            Reaction::Spawn(_) => {
                debug_assert!(false, "narrate_once: a watch that runs mints nothing");
                false
            }
        }
    }

    /// The dynamic watch's pass leaves a certified set ([`MintState::close_enumeration`]).
    pub(crate) fn close_enumeration(&mut self) {
        match &mut self.reaction {
            Reaction::Mint { state, .. } => state.close_enumeration(),
            Reaction::Spawn(_) => {
                debug_assert!(false, "close_enumeration: a watch that runs mints nothing");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AbsorbMode, AnchorState, AwaitVerdict, Baseline, ClassSet, DescentFinding, HeldAnchor,
        MintNarration, Reaction, Run, SpawnState, StableReason, TreeSnapshot, Watch, WatchOrigin,
        WatchState, WindowOrigin,
    };
    use crate::testkit::{MAX_SETTLE, SETTLE, SETTLE_SPEC, anchor_request, discovery_request, run};
    use crate::tree::Tree;
    use specter_core::testkit::{dir_snapshot, file_leaf};
    use specter_core::{
        CorrelationId, DescentWitness, EffectOutcome, EntryKind, ProbeFailure, ResourceId,
        ResourceKind, ScanConfig, StateLabel, SubtreeScan, UnwatchableKind, WatchRequest,
        WindowTrigger,
    };
    use std::sync::Arc;
    use std::time::Instant;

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

    /// A first view over a baseline never set is the baseline; a later one moves it only through a
    /// rebase.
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

        watch.state.rebase_baseline(&watch.seat.path);
        assert_eq!(watch.state.baseline(), &Baseline::Snapshot(listing(2)));
        assert!(!watch.state.differs());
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
        let absorbing = || {
            let mut watch = subtree();
            watch.state.arm_absorb(Instant::now() + MAX_SETTLE, AbsorbMode::ConsumeOnFirst);
            watch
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
        assert_eq!(holds(absorbing(), asked), None, "a burst that folds runs nothing");
        assert_eq!(holds(chain(), asked), None, "a pattern's burst runs no command");
        assert_eq!(subtree().state.holds_ancestors_as(), None, "a watch at rest holds no one");
        let mut fired = at_rest(resource, ResourceKind::File);
        fire(&mut fired, run(1, 1));
        assert_eq!(fired.state.holds_ancestors_as(), file, "a run in flight holds, on a file too");
    }

    /// What a watch came to rest on is written once: the same finding again is no news, another is,
    /// and a watch that holds its anchor rests on nothing.
    #[test]
    fn a_watch_waits_on_what_it_met_once() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let name = tree.ensure_child(root, "a").expect("a live /");
        let mut watch = founded(name);

        assert!(watch.state.wait_on(DescentFinding::Absent(name)), "a first rest is news");
        assert!(!watch.state.wait_on(DescentFinding::Absent(name)), "the same rest is none");
        assert!(watch.state.wait_on(DescentFinding::Refused(name)), "another finding at the slot");
        assert!(watch.state.wait_on(DescentFinding::Refused(root)), "the same finding at another");
        assert_eq!(watch.state.finding(), Some(DescentFinding::Refused(root)));

        let _ = watch.state.hold_anchor(ResourceKind::Dir);
        assert!(!watch.state.wait_on(DescentFinding::Refused(name)), "it holds its anchor");
        assert_eq!(watch.state.finding(), None);
    }

    /// A watch without its anchor reads `parked` where it rests on a refusal, a lookup's, a watch's
    /// or a read's, and `pending` where it waits for a name, or has not come to rest.
    #[test]
    fn a_watch_without_its_anchor_reads_by_what_it_rests_on() {
        let resource = ResourceId::default();
        let denied = ProbeFailure::Denied { errno: 13 };
        let mut watch = founded(resource);
        assert_eq!(watch.state.anchor.label(), StateLabel::Pending, "not come to rest");
        for (finding, label) in [
            (DescentFinding::Absent(resource), StateLabel::Pending),
            (DescentFinding::Unwatchable(resource, UnwatchableKind::Special), StateLabel::Pending),
            (DescentFinding::Failed(resource, denied), StateLabel::Parked),
            (DescentFinding::Refused(resource), StateLabel::Parked),
            (DescentFinding::Denied(resource), StateLabel::Parked),
        ] {
            let _ = watch.state.wait_on(finding);
            assert_eq!(watch.state.anchor.label(), label, "{finding:?}");
        }
    }

    /// A prefix is replaced, the directory it leaves handed back, and left only where the watch
    /// stands on the directory named.
    #[test]
    fn a_prefix_moves_and_goes_where_the_watch_stands() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let dir = tree.ensure_child(root, "a").expect("a live /");
        let mut watch = founded(dir);

        assert_eq!(watch.state.replace_prefix(root), None, "it stood nowhere");
        assert_eq!(watch.state.replace_prefix(dir), Some(root), "the directory it leaves");
        assert!(!watch.state.leave_prefix(root), "it stands on another");
        assert_eq!(watch.state.prefix(), Some(dir));
        assert!(watch.state.leave_prefix(dir));
        assert_eq!(watch.state.prefix(), None);
    }

    /// A completion counts toward the run the watch awaits, and nowhere else: `Unawaited` without
    /// its anchor, at rest and before a fire.
    #[test]
    fn a_completion_counts_toward_the_run_the_watch_awaits() {
        let resource = ResourceId::default();
        let complete = |watch: &mut Watch, minted: u64| {
            let (correlation, path) = (CorrelationId::from(minted), &watch.seat.path);
            watch.state.note_effect_completion(correlation, EffectOutcome::Ok, path)
        };

        assert_eq!(complete(&mut founded(resource), 1), AwaitVerdict::Unawaited);
        let mut watch = at_rest(resource, ResourceKind::Dir);
        assert_eq!(complete(&mut watch, 1), AwaitVerdict::Unawaited);
        start(&mut watch, None, Instant::now());
        assert_eq!(complete(&mut watch, 1), AwaitVerdict::Unawaited);

        fire(&mut watch, run(1, 2));
        assert_eq!(complete(&mut watch, 1), AwaitVerdict::Decremented);
        assert!(matches!(complete(&mut watch, 2), AwaitVerdict::Ended(_)));
    }

    /// A burst before its fire folds by a window that ends past what woke it: one live then, or one
    /// armed since, were it of no width. One woken as its window ends runs, as one with no window
    /// does; and a watch at rest, or past its fire, has no burst to fold.
    #[test]
    fn a_burst_folds_by_a_window_that_ends_past_what_woke_it() {
        let before = Instant::now();
        let armed = before + SETTLE;
        let ends = armed + SETTLE;
        let absorbing = |expiry: Option<Instant>| {
            let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
            if let Some(expiry) = expiry {
                watch.state.arm_absorb(expiry, AbsorbMode::ConsumeOnFirst);
            }
            watch
        };
        let folds = |woken, expiry| {
            let mut watch = absorbing(expiry);
            start(&mut watch, None, woken);
            watch.state.folds()
        };

        assert!(folds(armed, Some(ends)), "woken inside it");
        assert!(folds(before, Some(ends)), "met by its arming");
        assert!(folds(before, Some(armed)), "met by one of no width");
        assert!(!folds(ends, Some(ends)), "woken as it ends");
        assert!(!folds(armed, None), "no window");
        let mut watch = absorbing(Some(ends));
        assert!(!watch.state.folds(), "at rest");
        fire(&mut watch, run(1, 1));
        assert!(!watch.state.folds(), "past its fire");
    }

    /// `note_absorb_fold` bumps `absorb_count` **unconditionally** (the fold happened), then retires
    /// the window only when the current window is a `ConsumeOnFirst`. `PersistUntil` survives the
    /// bump; an unarmed (`None`) window stays `None` while the count still advances.
    #[test]
    fn note_absorb_fold_bumps_count_and_consumes_only_consume_on_first() {
        let resource = ResourceId::default();
        let base = Instant::now();

        // ConsumeOnFirst: count bumps, window retires.
        let mut consume = at_rest(resource, ResourceKind::Dir);
        consume.state.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        consume.state.note_absorb_fold();
        assert_eq!(spawn_state(&consume).absorb_count(), 1);
        assert!(
            consume.state.absorb_window_if_live(base).is_none(),
            "ConsumeOnFirst retires on the first fold",
        );

        // PersistUntil: count bumps, window stands.
        let mut persist = at_rest(resource, ResourceKind::Dir);
        persist.state.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        persist.state.note_absorb_fold();
        assert_eq!(spawn_state(&persist).absorb_count(), 1);
        assert!(
            persist.state.absorb_window_if_live(base).is_some(),
            "PersistUntil survives the fold"
        );

        // No window: count still bumps unconditionally, stays None.
        let mut unarmed = at_rest(resource, ResourceKind::Dir);
        unarmed.state.note_absorb_fold();
        assert_eq!(
            spawn_state(&unarmed).absorb_count(),
            1,
            "the bump is unconditional — the fold happened even with no live window",
        );
        assert!(unarmed.state.absorb_window_if_live(base).is_none());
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

    /// A dynamic watch's edge aimed at a watch that runs is a routing error: loud in a debug build,
    /// and in a release build no line is made.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "a watch that runs mints nothing"))]
    fn narrate_once_on_a_watch_that_runs_is_loud_in_debug_and_makes_no_line() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        assert!(!watch.state.narrate_once(MintNarration::FanoutThreshold));
    }

    /// An anchor's loss hands back what was held of it and leaves the baseline and the prefix,
    /// whatever kind of object takes the name again: the watch has come to rest on nothing, the
    /// return is measured against the baseline, and a view over it is no first read. A watch that
    /// holds none has nothing to hand back.
    #[test]
    fn the_baseline_and_the_prefix_outlive_the_anchors_loss() {
        let mut tree = Tree::default();
        let dir = tree.ensure_root();
        let resource = tree.ensure_child(dir, "a").expect("a live /");
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.state.replace_prefix(dir);
        watch.state.install_view(listing(1));
        let kept = Baseline::Snapshot(listing(1));

        let lost = watch.state.lose_anchor().expect("it held its anchor");
        assert_eq!(lost.view(), Some(&listing(1)), "handed back");
        assert!(watch.state.held().is_none());
        assert_eq!(watch.state.finding(), None, "it has come to rest on nothing");
        assert_eq!(watch.state.prefix(), Some(dir), "it stands where it stood");
        assert_eq!(watch.state.baseline(), &kept, "the loss leaves the baseline");
        assert!(watch.state.lose_anchor().is_none(), "it holds none");

        let AnchorState::Pending(ended) = watch.state.hold_anchor(ResourceKind::File) else {
            panic!("it held no anchor");
        };
        assert_eq!(ended.witness(), DescentWitness::Unobserved, "a loss sees nothing of its path");
        watch.state.install_view(TreeSnapshot::File(file_leaf(EntryKind::File, 2)));
        assert_eq!(watch.state.baseline(), &kept, "the return is no first read");
        assert!(watch.state.differs());
        let diff = watch.state.net_diff();
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!((deleted, created), (vec!["a"], vec![""]));
    }

    /// Holding the anchor ends the wait: the watch rests over the kind it is handed, a file's or a
    /// directory's, with no view yet, and what the watch had come to rest on and seen of its path
    /// is handed back. A path seen incomplete makes a baseline never set absence; one never seen so
    /// leaves it for the first view to set.
    #[test]
    fn a_hold_ends_the_wait_and_hands_back_what_the_watch_met() {
        let resource = ResourceId::default();
        let met = DescentFinding::Absent(resource);
        for (kind, witness, baseline) in [
            (ResourceKind::Dir, DescentWitness::Appeared, Baseline::Absent),
            (ResourceKind::File, DescentWitness::Appeared, Baseline::Absent),
            (ResourceKind::Dir, DescentWitness::Unobserved, Baseline::Unset),
        ] {
            let mut watch = founded(resource);
            let _ = watch.state.wait_on(met);
            if witness == DescentWitness::Appeared {
                watch.state.note_incomplete();
            }

            let AnchorState::Pending(ended) = watch.state.hold_anchor(kind) else {
                panic!("it held no anchor");
            };

            assert_eq!((ended.finding(), ended.witness()), (Some(met), witness));
            assert_eq!(watch.state.anchor.label(), StateLabel::Idle);
            assert_eq!(watch.state.held().map(HeldAnchor::kind), Some(kind));
            assert!(watch.state.view().is_none(), "held, not yet read");
            assert_eq!(watch.state.baseline(), &baseline);
            watch.state.note_incomplete();
            assert_eq!(watch.state.anchor.label(), StateLabel::Idle, "nothing where it holds one");
        }
    }

    /// While its run is awaited a watch gives up nothing: asked for its anchor then, it is a breach,
    /// loud in a debug build, and in a release one it keeps its burst and what it holds.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "lose_anchor: the watch awaits its run"))]
    fn lose_anchor_on_a_watch_that_awaits_its_run_is_loud_in_debug_and_leaves_it() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        fire(&mut watch, run(1, 1));
        assert!(watch.state.lose_anchor().is_none());
        assert!(watch.state.held().is_some_and(HeldAnchor::awaits_run), "its run stands");
    }
}
