//! The unit: one watch — what the operator asked of a tree, where it stands, what the daemon knows
//! of that tree, and what it is doing about it.
//!
//! A watch is founded at its anchor's slot, by one attach or one mint ([`Watch::requested`],
//! [`Watch::minted`]), and filed under its number by the registry ([`crate::model::Watches`]).

use crate::model::anchor::{AnchorView, DescentFinding, DescentState, HeldAnchor, WatchState};
use crate::model::burst::{
    ActiveBurst, AwaitVerdict, PostFireBurst, PostFirePhase, PreFireBurst, Residual, RunEnd,
};
use crate::model::debt::PathScope;
use crate::model::reaction::{
    AbsorbWindow, MintNarration, MintSpec, MintState, Reaction, SpawnState, WatchOrigin,
};
use crate::model::snapshot::TreeSnapshot;
use crate::model::watches::OrphanRun;
use specter_core::{
    AbsorbMode, ClassSet, CorrelationId, DescentWitness, Diff, EffectOutcome, ProbeCorrelation,
    ResourceId, ResourceKind, ScanConfig, WatchId, WatchParameters, WatchRef, WatchRequest,
    WatchTarget,
};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// What a burst's view is measured against.
///
/// The tree the last Ok run finished on, its own writes in, or the tree a pin found. The watch's,
/// not the anchor's: an anchor's loss takes the view and leaves it, so the anchor's return is
/// measured against what it left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// Never read: the watch attached over a tree that was there. Its first view is the baseline,
    /// so a view implies a baseline.
    Unset,
    /// The anchor was seen to appear: all its view holds is new.
    Absent,
    /// The tree the last Ok run, or pin, left.
    Snapshot(TreeSnapshot),
}

impl Baseline {
    /// Become `view`, but for `kept`: each path there keeps the state this baseline holds, and the
    /// whole subtree kept leaves it as it is. A file anchor's leaf is kept or not, whole; a
    /// directory's paths are put back by [`specter_core::keeping`], over this baseline's listing of
    /// it.
    fn rebase(&mut self, view: &TreeSnapshot, kept: &PathScope, base: &Path) {
        let PathScope::Paths(kept) = kept else {
            return;
        };
        if kept.is_empty() {
            *self = Self::Snapshot(view.clone());
            return;
        }
        // A path is kept where an Effect was handed it, and none is handed before a first view pins.
        if matches!(self, Self::Unset) {
            debug_assert!(false, "a path kept over a baseline never set: {kept:?}");
            return;
        }
        let rebased = match view {
            TreeSnapshot::File(_) if kept.contains(base) => return,
            TreeSnapshot::File(leaf) => TreeSnapshot::File(leaf.clone()),
            TreeSnapshot::Dir(listing) => {
                let prior = match &*self {
                    Self::Snapshot(TreeSnapshot::Dir(prior)) => Some(prior),
                    Self::Snapshot(TreeSnapshot::File(_)) | Self::Absent | Self::Unset => None,
                };
                match specter_core::keeping(listing, prior, kept.iter().map(AsRef::as_ref), base) {
                    Some(listing) => TreeSnapshot::Dir(listing),
                    None => return,
                }
            }
        };
        *self = Self::Snapshot(rebased);
    }
}

/// One watch: what the operator asked of a tree, where it stands, what the daemon knows of that tree,
/// and what it is doing about it.
///
/// What was asked is written at its founding alone, but for the parameters an edit rebinds
/// ([`Self::rebind`]). What it does at a conclusion, and what that keeps — what its runs left, its
/// `absorb` window, the bursts it decided with no run — is its reaction's ([`Reaction`]).
#[derive(Debug)]
pub(crate) struct Watch {
    /// Its operator-facing name: a request's `[[watch]].name`, a match's `<template_name>@<path>`.
    name: Arc<str>,
    /// The scan its tree is read under, behind its sharing handle: a subtree's where it runs, a
    /// chain's where it mints.
    scan_config: Arc<ScanConfig>,
    /// The classes of event it hears its tree by.
    events: ClassSet,
    /// What it does when its tree settles, and what that keeps: the one discriminant of its kind.
    reaction: Reaction,
    /// The path it is on, written at its founding alone with its anchor, that path's slot.
    path: Arc<Path>,
    /// The Tree slot its stability machine anchors at, where it was founded.
    ///
    /// **Write-once**, at its founding: re-assigning this would desynchronise the anchor slot's
    /// record of the watch ([`crate::model::Tree::anchored`]) and every reader of [`Self::anchor`].
    /// The invariant is held by encapsulation — module-private with no setter — matching the
    /// discipline on [`Self::scan_config`], frozen the same way.
    anchor: ResourceId,
    /// The directory of its path its one claim above its anchor stands on
    /// ([`crate::model::ClaimKey::Prefix`]): where it waits, or, while it holds its anchor, the
    /// nearest directory above it that bound, by an answer, when it last came to stand. `None` where
    /// its anchor is `/`, and where no directory it would stand on has bound. Written with its
    /// claim's edge on the Tree, by [`Self::replace_prefix`] and [`Self::leave_prefix`]; a claim
    /// under its key on any other slot awaits an answer, inside a step's round alone.
    prefix: Option<ResourceId>,
    /// What the view is measured against; it outlives the anchor's loss, which takes the view.
    /// Written by [`Self::install_view`] (a first view pins it), [`Self::hold_anchor`] and
    /// [`Self::rebase_baseline`].
    baseline: Baseline,
    /// What it knows of its anchor and holds of it, and what it is doing about it: its state machine.
    /// Written by [`Self::hold_anchor`] and [`Self::lose_anchor`], which move it between its two
    /// sides, and inside either by that side's own edges.
    state: WatchState,
}

impl Watch {
    /// The watch `request` asks for, at `anchor`, the slot of its path: a watch that runs under the
    /// request's knobs, or, for a pattern, a dynamic watch on its chain that stamps them on each
    /// match ([`MintSpec`]), its own walk heard by the classes that witness a match set, whatever
    /// the request says, so settle-window silence witnesses its matches. Nothing but intent stands
    /// behind a request, so it has seen nothing of its path.
    ///
    /// The request is borrowed, a set keeping it: what the watch keeps of it is cloned.
    #[must_use]
    pub(crate) fn requested(anchor: ResourceId, request: &WatchRequest) -> Self {
        let WatchRequest { name, target, scan, events, parameters } = request;
        let path = Arc::from(target.path().as_path());
        match target {
            WatchTarget::Path(_) => Self::new(
                Arc::clone(name),
                Arc::new(ScanConfig::Subtree(scan.clone())),
                *events,
                Reaction::Spawn {
                    origin: WatchOrigin::Declared(parameters.clone()),
                    state: SpawnState::default(),
                },
                path,
                anchor,
                DescentWitness::Unobserved,
            ),
            WatchTarget::Pattern(pattern) => Self::new(
                Arc::clone(name),
                Arc::new(ScanConfig::MatchChain(Arc::clone(&pattern.chain))),
                ClassSet::MEMBERSHIP_CHANGES,
                Reaction::Mint {
                    spec: MintSpec::new(scan.clone(), *events, parameters.clone()),
                    state: MintState::default(),
                },
                path,
                anchor,
                DescentWitness::Unobserved,
            ),
        }
    }

    /// The match `dynamic`, the dynamic watch numbered `template`, mints at `anchor`, the slot of
    /// `path`, having seen `witness` of its path: named for `dynamic` and `path`, holding the scan
    /// and the mask `dynamic` stamps, and running the parameters it stamps, through it. `None` where
    /// `dynamic` mints nothing.
    ///
    /// The one constructor that names a dynamic watch, so a watch's origin is the engine's to write,
    /// never a request's.
    #[must_use]
    pub(crate) fn minted(
        template: WatchId, dynamic: &Self, anchor: ResourceId, path: Arc<Path>,
        witness: DescentWitness,
    ) -> Option<Self> {
        let Reaction::Mint { spec, .. } = &dynamic.reaction else {
            return None;
        };
        // `<template_name>@<path>`: config validation reserves `@`, so no request's name is a
        // match's, and the first `@` parts the dynamic watch's name from the path — no two matches
        // are named alike.
        Some(Self::new(
            Arc::from(format!("{}@{}", dynamic.name, path.display())),
            Arc::clone(spec.scan_config()),
            spec.events(),
            Reaction::Spawn {
                origin: WatchOrigin::Minted { template },
                state: SpawnState::default(),
            },
            path,
            anchor,
            witness,
        ))
    }

    /// A watch on `path`, at `anchor`, that holds no anchor and has not looked for it, having seen
    /// `witness` of its path: no view, a baseline never set, no prefix, nothing owed.
    const fn new(
        name: Arc<str>, scan_config: Arc<ScanConfig>, events: ClassSet, reaction: Reaction,
        path: Arc<Path>, anchor: ResourceId, witness: DescentWitness,
    ) -> Self {
        Self {
            name,
            scan_config,
            events,
            reaction,
            path,
            anchor,
            prefix: None,
            baseline: Baseline::Unset,
            state: WatchState::Pending(DescentState::new(witness)),
        }
    }

    /// Whether it sits where `request` asks: at its path, and on the seat [`Self::requested`] founds
    /// from `request` — its kind of watch, and the scan its tree is read under and the mask it hears
    /// it by, or, a dynamic watch's, its chain and the scan and the mask it stamps. Neither its name
    /// nor its parameters are compared: its caller found it by its name, and an edit of its
    /// parameters rebinds it ([`Self::rebind`]).
    #[must_use]
    pub(crate) fn sits_as(&self, request: &WatchRequest) -> bool {
        // Whole, so a field a request gains is sorted before it compiles.
        let WatchRequest { name: _, target, scan, events, parameters: _ } = request;
        // Each is spelled once, by `AttachPath`, so the bytes compare.
        if self.path.as_os_str() != target.path().as_str() {
            return false;
        }
        match (target, &self.reaction) {
            (WatchTarget::Path(_), Reaction::Spawn { origin: WatchOrigin::Declared(_), .. }) => {
                self.scan_config.subtree() == Some(scan) && self.events == *events
            }
            (WatchTarget::Pattern(pattern), Reaction::Mint { spec, .. }) => {
                self.scan_config.match_chain() == Some(&pattern.chain)
                    && spec.scan_config().subtree() == Some(scan)
                    && spec.events() == *events
            }
            // A request names no dynamic watch, so it asks for no match; and it edits no watch's
            // kind in place.
            (
                WatchTarget::Path(_),
                Reaction::Spawn { origin: WatchOrigin::Minted { .. }, .. } | Reaction::Mint { .. },
            )
            | (WatchTarget::Pattern(_), Reaction::Spawn { .. }) => false,
        }
    }

    /// Its operator-facing name: a request's `[[watch]].name`, a match's `<template_name>@<path>`.
    #[must_use]
    pub(crate) const fn name(&self) -> &Arc<str> {
        &self.name
    }

    /// The scan its tree is read under, written at its founding, behind its sharing handle: the probe
    /// emission ships it cross-thread on a walk's request as a refcount bump, and every other reader
    /// borrows the scan through it for the named scope predicates (`accepts*` / `descends_into`
    /// coverage reads, the witness-class requirement), never destructuring the shape.
    #[must_use]
    pub(crate) const fn scan_config(&self) -> &Arc<ScanConfig> {
        &self.scan_config
    }

    /// The classes of event it hears its tree by, written at its founding.
    #[must_use]
    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// The classes of the shape's proof object ([`ScanConfig::proof_classes`]) the events mask does
    /// not announce: none where a watch speaks for each entry it is on. In each it holds, no watch
    /// speaks for any entry — every leaf, without `content`; every listing, without `structure`.
    /// The composition of its scan and its mask; it holds no shape knowledge itself. Not `const`:
    /// reads the shape through [`Self::scan_config`]'s `Arc` deref.
    #[must_use]
    pub(crate) fn unannounced(&self) -> ClassSet {
        self.scan_config().proof_classes() - self.events()
    }

    /// What it does when its tree settles, and what that keeps.
    #[must_use]
    pub(crate) const fn reaction(&self) -> &Reaction {
        &self.reaction
    }

    /// The dynamic watch that minted it; `None` for a watch a request declared. Written once, at
    /// [`Self::minted`]: the registry files it among that watch's matches
    /// ([`crate::model::Watches::minted`]).
    #[must_use]
    pub(crate) const fn minted_by(&self) -> Option<WatchId> {
        self.reaction.minted_by()
    }

    /// Who a line about this watch is about, under its number `id`.
    #[must_use]
    pub(crate) fn reference(&self, id: WatchId) -> WatchRef {
        WatchRef { name: Arc::clone(&self.name), id, minted_by: self.minted_by() }
    }

    /// Have it run `parameters`: a watch a request declared takes them as its own, and a dynamic
    /// watch as what it stamps, which each of its matches reads through it. Returns whether they
    /// moved: `false` where it runs them already.
    ///
    /// **Preserves** all else: its name, which its caller found it by, and its origin, which
    /// parameters carry nothing to change; what it reads its tree under, so each match a dynamic
    /// watch holds reads its tree as it did; what its runs left, recorded under its name, which a
    /// program swap leaves; and a dynamic watch's enumeration, so a match that appears after the
    /// edit is still an appearance.
    ///
    /// **Replaces** the [`WatchParameters`] wholesale. The sealed [`specter_core::SpawnSpec`] carries
    /// `needs_diff` pre-derived at [`specter_core::SpawnSpec::new`], so there is no recompute here
    /// to forget. A match holds none of its own: one handed here is a breach, loud in a debug build,
    /// and moves nothing.
    #[must_use]
    pub(crate) fn rebind(&mut self, parameters: &WatchParameters) -> bool {
        self.reaction.rebind(parameters)
    }

    /// Install `tree`, the answer of a read that read all it was sent for, as the view: its one
    /// writer. A first view, over a baseline never set ([`Baseline::Unset`]), is the baseline too:
    /// what the watch attached over is never run on.
    ///
    /// A walk answers the watch that holds its anchor, and the certifier takes a tree of another
    /// kind for a read that found nothing, before any commit. A view on a watch that holds none, or
    /// of another kind, is a breach, loud in a debug build: a release one drops the first, and holds
    /// the anchor as the second was read.
    pub(crate) fn install_view(&mut self, tree: TreeSnapshot) {
        let WatchState::Held(held) = &mut self.state else {
            debug_assert!(false, "install_view: a view on a watch that holds no anchor");
            return;
        };
        debug_assert_eq!(held.kind(), tree.kind(), "install_view: a view of another kind");
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(tree.clone());
        }
        held.view = AnchorView::Read(tree);
    }

    /// Move the baseline to the view, but for what the live burst keeps of it: a post-fire burst
    /// keeps what its run failed and, at its rebase's answer, every path its residual holds
    /// ([`PostFireBurst::residual`]), each such path keeping the state the baseline holds there,
    /// and the whole subtree kept leaving the baseline as it is; at any other moment — a pin —
    /// nothing is kept. Those paths are read under its path.
    ///
    /// The anchor holds a view wherever it is called, and it is never called on a looping arm: an
    /// anchor's return keeps what it is measured against until a burst concludes.
    pub(crate) fn rebase_baseline(&mut self) {
        let WatchState::Held(HeldAnchor { view: AnchorView::Read(view), burst, .. }) = &self.state
        else {
            debug_assert!(false, "rebase_baseline: no view to move the baseline to");
            return;
        };
        let kept = match burst {
            Some(ActiveBurst::PostFire(burst)) => burst.kept(),
            Some(ActiveBurst::PreFire(_)) | None => Cow::Owned(PathScope::default()),
        };
        self.baseline.rebase(view, &kept, &self.path);
    }

    /// Hold what its anchor's watch was found on, an object of `kind` it has read nothing of: the
    /// one it waited for, or another under the name of the one it held, whose burst, if it is in
    /// one, stands ([`HeldAnchor::replace`]). It appeared where its path was seen incomplete or
    /// another object held the name ([`Self::note_appeared`]). Hands back what the hold ends: the
    /// wait, what the watch had come to rest on and seen of its path; or what it held of the last
    /// object, its burst out of it, the claims under whose view are the caller's to let go. Inverse
    /// of [`Self::lose_anchor`].
    pub(crate) fn hold_anchor(&mut self, kind: ResourceKind) -> WatchState {
        match &mut self.state {
            WatchState::Held(held) => {
                let last = held.replace(kind);
                self.note_appeared();
                WatchState::Held(last)
            }
            WatchState::Pending(descent) => {
                if descent.witness == DescentWitness::Appeared {
                    self.note_appeared();
                }
                std::mem::replace(&mut self.state, WatchState::Held(HeldAnchor::new(kind)))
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
    /// by it ([`crate::model::Watches::lose_anchor`]).
    ///
    /// While its run is awaited a watch gives up nothing ([`WatchState::awaits_run`]): asked then,
    /// it is left as it is, a breach, loud in a debug build.
    pub(super) fn lose_anchor(&mut self) -> Option<HeldAnchor> {
        if self.state.awaits_run() {
            debug_assert!(false, "lose_anchor: the watch awaits its run");
            return None;
        }
        let descent = DescentState::new(DescentWitness::Unobserved);
        match std::mem::replace(&mut self.state, WatchState::Pending(descent)) {
            WatchState::Held(held) => Some(held),
            kept @ WatchState::Pending(_) => {
                self.state = kept;
                None
            }
        }
    }

    /// The watch comes to rest on `finding`; returns whether that is news, and writes it where it
    /// is: `false` where it rested on `finding` already, and where it holds its anchor, which rests
    /// on nothing.
    pub(crate) fn wait_on(&mut self, finding: DescentFinding) -> bool {
        match &mut self.state {
            WatchState::Pending(descent) => descent.finding.replace(finding) != Some(finding),
            WatchState::Held(_) => false,
        }
    }

    /// Its path was seen incomplete: an anchor it finds from now on appeared. Nothing where it holds
    /// its anchor.
    pub(crate) const fn note_incomplete(&mut self) {
        if let WatchState::Pending(descent) = &mut self.state {
            descent.witness = DescentWitness::Appeared;
        }
    }

    /// The path it is on: its request's, a match's terminus's.
    #[must_use]
    pub(crate) const fn path(&self) -> &Arc<Path> {
        &self.path
    }

    /// The Tree slot this watch anchors at, where it was founded. Write-once; see the field rustdoc
    /// for the load-bearing invariant.
    #[must_use]
    pub(crate) const fn anchor(&self) -> ResourceId {
        self.anchor
    }

    /// The directory of its path its claim above its anchor stands on.
    #[must_use]
    pub(crate) const fn prefix(&self) -> Option<ResourceId> {
        self.prefix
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

    /// Borrow the state machine: the read path of every `&self` [`WatchState`] projection.
    #[must_use]
    pub(crate) const fn state(&self) -> &WatchState {
        &self.state
    }

    /// What it holds of its anchor; `None` while it holds none.
    #[must_use]
    pub(crate) const fn held(&self) -> Option<&HeldAnchor> {
        match &self.state {
            WatchState::Pending(_) => None,
            WatchState::Held(held) => Some(held),
        }
    }

    /// The `&mut` mirror of [`Self::held`], for the registry's edges to its burst.
    pub(super) const fn held_mut(&mut self) -> Option<&mut HeldAnchor> {
        match &mut self.state {
            WatchState::Pending(_) => None,
            WatchState::Held(held) => Some(held),
        }
    }

    /// Its burst, where it is in one before its fire.
    #[must_use]
    pub(crate) const fn pre_fire_burst(&self) -> Option<&PreFireBurst> {
        match self.state.burst() {
            Some(ActiveBurst::PreFire(burst)) => Some(burst),
            Some(ActiveBurst::PostFire(_)) | None => None,
        }
    }

    /// The `&mut` mirror of [`Self::pre_fire_burst`].
    pub(crate) const fn pre_fire_burst_mut(&mut self) -> Option<&mut PreFireBurst> {
        match self.state.burst_mut() {
            Some(ActiveBurst::PreFire(burst)) => Some(burst),
            Some(ActiveBurst::PostFire(_)) | None => None,
        }
    }

    /// Its burst, where it is in one past its fire.
    #[must_use]
    pub(crate) const fn post_fire_burst(&self) -> Option<&PostFireBurst> {
        match self.state.burst() {
            Some(ActiveBurst::PostFire(burst)) => Some(burst),
            Some(ActiveBurst::PreFire(_)) | None => None,
        }
    }

    /// The `&mut` mirror of [`Self::post_fire_burst`].
    pub(crate) const fn post_fire_burst_mut(&mut self) -> Option<&mut PostFireBurst> {
        match self.state.burst_mut() {
            Some(ActiveBurst::PostFire(burst)) => Some(burst),
            Some(ActiveBurst::PreFire(_)) | None => None,
        }
    }

    /// Whether this watch holds its covering ancestors' fire back: its burst runs a command, or may.
    /// Past its fire it does, whatever fired it, until the burst ends. Before its fire it does where
    /// something asked it for quiet ([`PreFireBurst::opened`]) and what it concludes can run one:
    /// it is a watch that runs ([`Reaction::Spawn`]), and no `absorb` takes the burst in
    /// ([`Self::folds`]).
    #[must_use]
    pub(crate) fn holds_ancestors(&self) -> bool {
        match self.state.burst() {
            Some(ActiveBurst::PostFire(_)) => true,
            Some(ActiveBurst::PreFire(burst)) => {
                burst.opened.is_some()
                    && matches!(self.reaction, Reaction::Spawn { .. })
                    && !self.folds()
            }
            None => false,
        }
    }

    /// The baseline ([`Baseline`]).
    #[must_use]
    pub(crate) const fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    /// Borrow the baseline's listing where it is a directory's — discovery's prior, symmetric with
    /// [`Self::view_dir`].
    #[must_use]
    pub(crate) const fn baseline_dir(&self) -> Option<&Arc<specter_core::DirSnapshot>> {
        match &self.baseline {
            Baseline::Snapshot(TreeSnapshot::Dir(listing)) => Some(listing),
            Baseline::Snapshot(TreeSnapshot::File(_)) | Baseline::Absent | Baseline::Unset => None,
        }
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

    /// The view's diff against the baseline: against a tree, [`crate::model::snapshot::diff_tree`]'s;
    /// against absence, every entry the view holds, created. A watch with no view has nothing to
    /// diff.
    #[must_use]
    pub(crate) fn net_diff(&self) -> Diff {
        let Some(view) = self.view() else {
            return Diff::default();
        };
        match (&self.baseline, view) {
            (Baseline::Snapshot(tree), view) => crate::model::snapshot::diff_tree(tree, view),
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::Dir(listing)) => {
                Diff::all_created(listing)
            }
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::File(leaf)) => {
                specter_core::diff_leaf(None, leaf)
            }
        }
    }

    /// The tree at its anchor as last read whole ([`HeldAnchor::view`]); `None` too while it holds
    /// none.
    #[must_use]
    pub(crate) fn view(&self) -> Option<&TreeSnapshot> {
        self.held()?.view()
    }

    /// The view's listing, where it is a directory's.
    #[must_use]
    pub(crate) fn view_dir(&self) -> Option<&Arc<specter_core::DirSnapshot>> {
        match self.view()? {
            TreeSnapshot::Dir(listing) => Some(listing),
            TreeSnapshot::File(_) => None,
        }
    }

    /// The view's leaf, where it is a file's.
    #[must_use]
    pub(crate) fn view_file(&self) -> Option<&specter_core::LeafEntry> {
        match self.view()? {
            TreeSnapshot::File(leaf) => Some(leaf),
            TreeSnapshot::Dir(_) => None,
        }
    }

    /// Disarm this watch's in-flight probe and return its prior correlation — thin delegator to
    /// [`WatchState::take_probe`].
    #[must_use]
    pub(crate) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        self.state.take_probe()
    }

    /// Count the completion of the Effect minted `correlation`, which ended as `outcome` says, toward
    /// the run the watch awaits, whose [`crate::model::Run`] is the count's one writer:
    /// [`AwaitVerdict::Unawaited`] where it awaits none. What a failed Effect was handed is read
    /// under the watch's path.
    #[must_use]
    pub(crate) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome,
    ) -> AwaitVerdict {
        match self.state.burst_mut() {
            Some(ActiveBurst::PostFire(burst)) => {
                burst.note_effect_completion(correlation, outcome, &self.path)
            }
            Some(ActiveBurst::PreFire(_)) | None => AwaitVerdict::Unawaited,
        }
    }

    /// Its burst gives up, its walk having read nothing: what it owes a read is taken from it
    /// ([`ActiveBurst::take_evidence`]) and left owed ([`HeldAnchor::owed`]), unioned onto what is
    /// owed already. Nothing where it is in none.
    pub(crate) fn park_burst_evidence(&mut self) {
        if let WatchState::Held(HeldAnchor { owed, burst: Some(burst), .. }) = &mut self.state {
            owed.union(burst.take_evidence());
        }
    }

    /// Take what the live burst leaves the burst it restarts ([`crate::model::burst::Residual`]);
    /// outside an active burst there is none. The edge of the end of a burst a walk or a conclusion
    /// ended, which restarts from it or finishes, so the emptied burst feeds no other read.
    #[must_use]
    pub(crate) fn take_burst_residual(&mut self) -> Residual {
        self.state.burst_mut().map_or_default(ActiveBurst::take_residual)
    }

    /// Take what a burst that gave up left owed ([`HeldAnchor::owed`]), leaving nothing owed — called
    /// at every pre-fire burst birth, whose burst owes it.
    #[must_use]
    pub(crate) fn take_owed(&mut self) -> PathScope {
        self.held_mut().map_or_default(|held| std::mem::take(&mut held.owed))
    }

    /// A fire of `count` Effects at `now` ([`SpawnState::record_fired`]): at most once a fire.
    pub(crate) fn record_fired(&mut self, count: NonZeroU32, now: Instant) {
        match &mut self.reaction {
            Reaction::Spawn { state, .. } => state.record_fired(count, now),
            Reaction::Mint { .. } => {
                debug_assert!(false, "record_fired: a dynamic watch runs no command");
            }
        }
    }

    /// Its run ended as `end` at `now` ([`SpawnState::record_ended`]).
    pub(crate) fn record_ended(&mut self, end: RunEnd, now: Instant) {
        match &mut self.reaction {
            Reaction::Spawn { state, .. } => state.record_ended(end, now),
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
            Reaction::Spawn { state, .. } => state.arm_absorb(expiry, mode),
            Reaction::Mint { .. } => {
                debug_assert!(false, "arm_absorb: a dynamic watch runs no command");
            }
        }
    }

    /// Record one absorbed fold ([`SpawnState::note_absorb_fold`]).
    pub(crate) fn note_absorb_fold(&mut self) {
        match &mut self.reaction {
            Reaction::Spawn { state, .. } => state.note_absorb_fold(),
            Reaction::Mint { .. } => {
                debug_assert!(false, "note_absorb_fold: a dynamic watch runs no command");
            }
        }
    }

    /// Its `absorb` window, where it is live at `at` ([`SpawnState::absorb_window_if_live`]); a
    /// dynamic watch, which runs nothing, holds none.
    #[must_use]
    pub(crate) fn absorb_window_if_live(&self, at: Instant) -> Option<&AbsorbWindow> {
        match &self.reaction {
            Reaction::Spawn { state, .. } => state.absorb_window_if_live(at),
            Reaction::Mint { .. } => None,
        }
    }

    /// Whether its burst before its fire folds where it would run: its `absorb` window ends past
    /// what woke that burst ([`PreFireBurst::woken`]), whether the window was live then or was armed
    /// since, as the burst went on. The burst may outlast the window: what began inside it is taken
    /// in whole.
    #[must_use]
    pub(crate) fn folds(&self) -> bool {
        self.pre_fire_burst().is_some_and(|burst| self.absorb_window_if_live(burst.woken).is_some())
    }

    /// The live burst concluded on the baseline and ran nothing: where something asked it for quiet
    /// — an event, an appearance, evidence an earlier burst parked — count it. A first read's pin
    /// and a reseed over an unchanged tree asked nothing, and count nothing.
    pub(crate) fn note_suppressed(&mut self) {
        if self.pre_fire_burst().is_some_and(|burst| burst.opened.is_some()) {
            match &mut self.reaction {
                Reaction::Spawn { state, .. } => state.note_suppressed(),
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
            Reaction::Spawn { .. } => {
                debug_assert!(false, "narrate_once: a watch that runs mints nothing");
                false
            }
        }
    }

    /// The dynamic watch's pass leaves a certified set ([`MintState::close_enumeration`]).
    pub(crate) fn close_enumeration(&mut self) {
        match &mut self.reaction {
            Reaction::Mint { state, .. } => state.close_enumeration(),
            Reaction::Spawn { .. } => {
                debug_assert!(false, "close_enumeration: a watch that runs mints nothing");
            }
        }
    }

    /// What is kept of the watch as it leaves under its number `id`: the run it awaits, at its anchor
    /// and as the kind it holds of it, said as the watch was. Nothing where it awaits none. Its arms
    /// are [`WatchState::outstanding`]'s, which the removal's line reads before this keeps the run.
    pub(super) fn into_orphan_run(self, id: WatchId) -> Option<OrphanRun> {
        let WatchState::Held(held) = self.state else {
            return None;
        };
        let kind = held.kind();
        match held.burst? {
            ActiveBurst::PostFire(burst) => match burst.phase {
                PostFirePhase::Awaiting(run) => {
                    // Its name moved, where a line's reference clones it ([`Self::reference`]).
                    let watch =
                        WatchRef { name: self.name, id, minted_by: self.reaction.minted_by() };
                    Some(OrphanRun { watch, anchor: self.anchor, kind, run })
                }
                PostFirePhase::Rebasing { .. } => None,
            },
            ActiveBurst::PreFire(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Baseline, ClassSet, DescentFinding, HeldAnchor, MintNarration, Reaction, SpawnState, Watch,
        WatchOrigin, WatchState,
    };
    use crate::model::probe::ProbeSlot;
    use crate::model::snapshot::TreeSnapshot;
    use crate::model::tree::Tree;
    use crate::testkit::{MAX_SETTLE, SETTLE, anchor_request, discovery_request};
    use compact_str::CompactString;
    use specter_core::{
        ChildEntry, DescentWitness, DirMetadata, DirSnapshot, EffectScope, EntryKind, EntryPath,
        FsIdentity, LeafEntry, ProbeFailure, ResourceId, ResourceKind, ScanConfig, SettleSpec,
        SpawnSpec, StateLabel, SubtreeScan, UnwatchableKind, WatchParameters, WatchRequest,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Instant, UNIX_EPOCH};

    /// The fixtures' watch on `/anchor`, at `resource`, as it is founded: holding no anchor.
    fn founded(resource: ResourceId) -> Watch {
        Watch::requested(resource, &anchor_request("w", "/anchor"))
    }

    /// What `watch`, one a request declared, keeps as a watch that runs.
    fn spawn_state(watch: &Watch) -> &SpawnState {
        let Reaction::Spawn { state, .. } = watch.reaction() else {
            panic!("a watch a request declared runs");
        };
        state
    }

    /// The fixtures' watch at `resource`, at rest holding its anchor as `kind`.
    fn at_rest(resource: ResourceId, kind: ResourceKind) -> Watch {
        let mut watch = founded(resource);
        let _ = watch.hold_anchor(kind);
        watch
    }

    /// `watch`, which holds its anchor, is in `burst` from now on.
    fn start(watch: &mut Watch, burst: ActiveBurst) {
        watch.held_mut().expect("it holds its anchor").burst = Some(burst);
    }

    /// A watch is founded holding no anchor, having come to rest on nothing and standing nowhere.
    #[test]
    fn a_new_watch_holds_no_anchor() {
        let resource = ResourceId::default();
        let watch = founded(resource);
        assert!(watch.held().is_none());
        assert_eq!((watch.state().finding(), watch.prefix()), (None, None));
        assert_eq!(watch.baseline(), &Baseline::Unset);
        // It keeps nothing of a run: no window armed, no fold, no fire.
        let state = spawn_state(&watch);
        assert!(state.absorb_window_if_live(Instant::now()).is_none(), "no absorb window");
        assert_eq!(state.absorb_count(), 0, "it has folded nothing");
        let history = state.history();
        assert!(history.last_fired_at.is_none(), "no fire timestamp");
        assert_eq!(history.fire_count, 0, "no cumulative fires");
    }

    /// For the `Subtree` shape, [`Watch::unannounced`] is what [`ClassSet::SUBTREE_CHANGES`] holds
    /// beyond the mask: `metadata` is no class of the proof. (The shape dispatch — a `MatchChain`
    /// watch under the identical masks — is pinned by [`unannounced_dispatches_on_scan_shape`].)
    #[test]
    fn unannounced_is_what_the_subtree_proof_holds_beyond_the_mask() {
        let resource = ResourceId::default();
        let unannounced = |events| {
            let request = WatchRequest { events, ..anchor_request("w", "/w") };
            Watch::requested(resource, &request).unannounced()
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
            chain.unannounced(),
            ClassSet::EMPTY,
            "STRUCTURE covers MEMBERSHIP_CHANGES — every watch speaks for the match set",
        );
    }

    // -----------------------------------------------------------------------
    // the baseline: its first view, its moves, absence
    // -----------------------------------------------------------------------

    /// A file of `size` bytes whose identity is `inode`.
    fn file(size: u64, inode: u64) -> ChildEntry {
        ChildEntry::Leaf(LeafEntry::synthetic(
            EntryKind::File,
            size,
            UNIX_EPOCH,
            FsIdentity::synthetic(inode, 0),
        ))
    }

    /// A listing of the directory whose identity is 1.
    fn listing<'a>(entries: impl IntoIterator<Item = (&'a str, ChildEntry)>) -> Arc<DirSnapshot> {
        Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(1, 0)),
            entries.into_iter().map(|(name, entry)| (CompactString::new(name), entry)).collect(),
        ))
    }

    /// A first view over a baseline never set is the baseline; a later one moves it only through a
    /// rebase.
    #[test]
    fn a_first_view_is_the_baseline() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        let first = TreeSnapshot::Dir(listing([("a", file(1, 10))]));
        watch.install_view(first.clone());
        let first = Baseline::Snapshot(first);
        assert_eq!(watch.baseline(), &first);
        assert!(!watch.differs());

        let second = TreeSnapshot::Dir(listing([("a", file(2, 10))]));
        watch.install_view(second.clone());
        assert_eq!(watch.baseline(), &first, "a view stands");
        assert!(watch.differs());

        watch.rebase_baseline();
        assert_eq!(watch.baseline(), &Baseline::Snapshot(second));
        assert!(!watch.differs());
    }

    /// `watch` holding a post-fire burst whose run failed `failed`.
    fn run_failed(watch: &mut Watch, failed: PathScope) {
        let mut burst = batching_burst().into_post_fire(run(1, 1), &StableReason::Natural);
        burst.failed = failed;
        start(watch, ActiveBurst::PostFire(Box::new(burst)));
    }

    /// A run that failed whole leaves the baseline as it is; one that failed for a file keeps that
    /// file's state, and the rest of the baseline moves to the view.
    #[test]
    fn rebase_baseline_keeps_what_the_run_failed() {
        let leaf = |size, inode| {
            ChildEntry::Leaf(LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            ))
        };
        let listing = |f, g| {
            Arc::new(DirSnapshot::new(
                DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(1, 0)),
                BTreeMap::from_iter([(CompactString::new("f"), f), (CompactString::new("g"), g)]),
            ))
        };
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.install_view(TreeSnapshot::Dir(listing(leaf(1, 10), leaf(1, 11))));
        watch.install_view(TreeSnapshot::Dir(listing(leaf(2, 10), leaf(2, 11))));

        run_failed(&mut watch, PathScope::Whole);
        watch.rebase_baseline();
        assert_eq!(
            watch.baseline_dir().expect("a baseline").entries(),
            listing(leaf(1, 10), leaf(1, 11)).entries(),
            "a run that failed whole leaves the baseline",
        );

        run_failed(&mut watch, PathScope::Paths(path_set(&["/anchor/f"])));
        watch.rebase_baseline();
        assert_eq!(
            watch.baseline_dir().expect("a baseline").entries(),
            listing(leaf(1, 10), leaf(2, 11)).entries(),
            "`f` keeps its state, `g` moves to the view",
        );
    }

    /// A file anchor's leaf is kept where its own path is, and moves to the view where it is not.
    #[test]
    fn rebase_baseline_keeps_a_file_anchors_leaf_whole() {
        let leaf = |size| {
            LeafEntry::synthetic(EntryKind::File, size, UNIX_EPOCH, FsIdentity::synthetic(10, 0))
        };
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::File);
        watch.install_view(TreeSnapshot::File(leaf(1)));
        watch.install_view(TreeSnapshot::File(leaf(2)));

        run_failed(&mut watch, PathScope::Paths(path_set(&["/anchor"])));
        watch.rebase_baseline();
        let kept = Baseline::Snapshot(TreeSnapshot::File(leaf(1)));
        assert_eq!(watch.baseline(), &kept, "its own path, kept");

        run_failed(&mut watch, PathScope::Paths(path_set(&["/elsewhere"])));
        watch.rebase_baseline();
        let moved = Baseline::Snapshot(TreeSnapshot::File(leaf(2)));
        assert_eq!(watch.baseline(), &moved, "a path elsewhere keys nothing");
    }

    /// An anchor seen to appear is measured against absence: every entry its view holds is created,
    /// and a run that failed for a file keeps that file out; the anchor itself kept leaves absence.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let mut watch = founded(ResourceId::default());
        watch.note_incomplete();
        let _ = watch.hold_anchor(ResourceKind::Dir);
        watch.install_view(TreeSnapshot::Dir(listing([("a", file(1, 10)), ("b", file(1, 11))])));
        assert_eq!(watch.baseline(), &Baseline::Absent, "a view over absence is no first read");
        assert!(watch.differs());
        let diff = watch.net_diff();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, ["a", "b"]);

        run_failed(&mut watch, PathScope::Paths(path_set(&["/anchor"])));
        watch.rebase_baseline();
        assert_eq!(watch.baseline(), &Baseline::Absent, "the anchor kept over absence");
        run_failed(&mut watch, PathScope::Paths(path_set(&["/anchor/a"])));
        watch.rebase_baseline();
        assert_eq!(watch.baseline_dir().map(|l| l.entries().len()), Some(1), "`a` alone stays out");
    }

    /// A view of another kind than the anchor's is the certifier's breach, loud in a debug build;
    /// in a release one the anchor is held as it was read.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "install_view: a view of another kind"))]
    fn install_view_of_another_kind_is_loud_in_debug_and_holds_what_was_read() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::File);
        watch.install_view(TreeSnapshot::Dir(listing([])));
        assert_eq!(watch.held().map(HeldAnchor::kind), Some(ResourceKind::Dir));
    }

    // -----------------------------------------------------------------------
    // what holds a covering watch back
    // -----------------------------------------------------------------------

    use super::AbsorbMode;
    use crate::model::burst::{
        ActiveBurst, AwaitVerdict, PostFireBurst, PreFireBurst, PreFirePhase, Reach, Residual,
        StableReason,
    };
    use crate::model::debt::{EntryNote, EntryNotes, PathScope};
    use crate::testkit::{awaiting, batching_burst, held, opened, path_set, rebasing, run};
    use specter_core::{CorrelationId, EffectOutcome, ProofObligation, WindowTrigger};
    use std::num::NonZeroU32;
    use std::path::Path;

    /// [`Watch::holds_ancestors`], an arm a row: a burst past its fire holds, whatever it is; one
    /// before its fire holds where something asked it for quiet, but for one that folds and a
    /// pattern's; a watch at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let resource = ResourceId::default();
        let subtree = || at_rest(resource, ResourceKind::Dir);
        let chain = || {
            let mut watch = Watch::requested(resource, &discovery_request("disc", "/srv/*/log"));
            let _ = watch.hold_anchor(ResourceKind::Dir);
            watch
        };
        let asked = || PreFireBurst {
            opened: Some(opened(Instant::now(), WindowTrigger::Event)),
            ..batching_burst()
        };
        let absorbing = || {
            let mut watch = subtree();
            watch.arm_absorb(Instant::now() + MAX_SETTLE, AbsorbMode::ConsumeOnFirst);
            watch
        };
        let pre_fire = |burst: PreFireBurst| ActiveBurst::PreFire(Box::new(burst));
        let holds = |mut watch: Watch, burst| {
            start(&mut watch, burst);
            watch.holds_ancestors()
        };

        assert!(holds(subtree(), awaiting(run(1, 1))), "a run in flight holds");
        assert!(holds(subtree(), pre_fire(asked())), "a burst asked for quiet holds");
        assert!(!holds(subtree(), pre_fire(batching_burst())), "a cold one does not");
        assert!(!holds(absorbing(), pre_fire(asked())), "a burst that folds runs nothing");
        assert!(!holds(chain(), pre_fire(asked())), "a pattern's burst runs no command");
        assert!(!subtree().holds_ancestors(), "a watch at rest holds no one");
    }

    // -----------------------------------------------------------------------
    // a watch without its anchor: what it rests on, what it has seen, where it stands
    // -----------------------------------------------------------------------

    /// What a watch came to rest on is written once: the same finding again is no news, another is,
    /// and a watch that holds its anchor rests on nothing.
    #[test]
    fn a_watch_waits_on_what_it_met_once() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let name = tree.ensure_child(root, "a").expect("a live /");
        let mut watch = founded(name);

        assert!(watch.wait_on(DescentFinding::Absent(name)), "a first rest is news");
        assert!(!watch.wait_on(DescentFinding::Absent(name)), "the same rest is none");
        assert!(watch.wait_on(DescentFinding::Refused(name)), "another finding at the slot");
        assert!(watch.wait_on(DescentFinding::Refused(root)), "the same finding at another");
        assert_eq!(watch.state().finding(), Some(DescentFinding::Refused(root)));

        let _ = watch.hold_anchor(ResourceKind::Dir);
        assert!(!watch.wait_on(DescentFinding::Refused(name)), "it holds its anchor");
        assert_eq!(watch.state().finding(), None);
    }

    /// A watch without its anchor reads `parked` where it rests on a refusal, a lookup's, a watch's
    /// or a read's, and `pending` where it waits for a name, or has not come to rest.
    #[test]
    fn a_watch_without_its_anchor_reads_by_what_it_rests_on() {
        let resource = ResourceId::default();
        let denied = ProbeFailure::Denied { errno: 13 };
        let mut watch = founded(resource);
        assert_eq!(watch.state().label(), StateLabel::Pending, "not come to rest");
        for (finding, label) in [
            (DescentFinding::Absent(resource), StateLabel::Pending),
            (DescentFinding::Unwatchable(resource, UnwatchableKind::Special), StateLabel::Pending),
            (DescentFinding::Failed(resource, denied), StateLabel::Parked),
            (DescentFinding::Refused(resource), StateLabel::Parked),
            (DescentFinding::Denied(resource), StateLabel::Parked),
        ] {
            let _ = watch.wait_on(finding);
            assert_eq!(watch.state().label(), label, "{finding:?}");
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

        assert_eq!(watch.replace_prefix(root), None, "it stood nowhere");
        assert_eq!(watch.replace_prefix(dir), Some(root), "the directory it leaves");
        assert!(!watch.leave_prefix(root), "it stands on another");
        assert_eq!(watch.prefix(), Some(dir));
        assert!(watch.leave_prefix(dir));
        assert_eq!(watch.prefix(), None);
    }

    // -----------------------------------------------------------------------
    // what it holds of its anchor: a hold, a loss, and what a burst leaves
    // -----------------------------------------------------------------------

    fn batching() -> ActiveBurst {
        ActiveBurst::PreFire(Box::new(batching_burst()))
    }

    /// A completion counts toward the run the watch awaits, and nowhere else: `Unawaited` without
    /// its anchor, at rest and before a fire.
    #[test]
    fn a_completion_counts_toward_the_run_the_watch_awaits() {
        let correlation = CorrelationId::from;
        let resource = ResourceId::default();
        let mut watch = founded(resource);
        let outcome = EffectOutcome::Ok;

        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);
        let _ = watch.hold_anchor(ResourceKind::Dir);
        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);
        start(&mut watch, batching());
        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);

        start(&mut watch, awaiting(run(1, 2)));
        assert_eq!(
            watch.note_effect_completion(correlation(1), outcome),
            AwaitVerdict::Decremented
        );
        assert!(matches!(
            watch.note_effect_completion(correlation(2), outcome),
            AwaitVerdict::Ended(_)
        ));
    }

    fn rebasing_post(named: EntryNotes) -> PostFireBurst {
        let residual = Residual { named, ..Residual::default() };
        PostFireBurst::new(rebasing(), &StableReason::Natural, residual)
    }

    /// A burst that gives up leaves what it owes a read owed, unioned onto what is owed already:
    /// pre-fire, what it was told, what a walk in flight covers and what it owes, taken from it;
    /// post-fire, what its run absorbed, taken, its residual staying for the burst it restarts.
    /// [`Watch::take_owed`] empties it.
    #[test]
    fn park_burst_evidence_takes_live_carrier_and_unions_across_parks() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        let at = |path: &str| -> Arc<Path> { Arc::from(Path::new(path)) };

        // Pre-fire: a departure is owed at the listing that held it.
        let mut covers = EntryNotes::default();
        covers.note(EntryNote::File(at("/w/c3")));
        let mut burst = PreFireBurst {
            phase: PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::default(),
                root: EntryPath::BASE,
                covers,
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            ..batching_burst()
        };
        burst.named.note(EntryNote::Gone(at("/w/d/x")));
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        start(&mut watch, ActiveBurst::PreFire(Box::new(burst)));
        watch.park_burst_evidence();
        let parked = watch.pre_fire_burst().expect("still PreFire");
        assert!(parked.named.is_empty() && parked.owed.is_empty(), "the park empties the burst");

        // A second pre-fire park unions onto the first.
        let mut told = batching_burst();
        told.named.note(EntryNote::File(at("/w/c4")));
        start(&mut watch, ActiveBurst::PreFire(Box::new(told)));
        watch.park_burst_evidence();
        let drained = watch.take_owed();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c0"), Path::new("/w/c3"), Path::new("/w/c4"), Path::new("/w/d"),
            ]),
            "consecutive parks union: {drained:?}",
        );
        assert!(watch.take_owed().is_empty(), "taken, nothing is owed");

        // Post-fire: what the run absorbed, beside what is parked already; the residual stays.
        let mut owing = batching_burst();
        owing.owed = PathScope::Paths(path_set(&["/w/c5"]));
        start(&mut watch, ActiveBurst::PreFire(Box::new(owing)));
        watch.park_burst_evidence();
        let mut residual = EntryNotes::default();
        residual.note(EntryNote::File(at("/w/c2")));
        let mut burst = rebasing_post(residual);
        burst.owe(&EntryNote::File(at("/w/c6")), Instant::now());
        start(&mut watch, ActiveBurst::PostFire(Box::new(burst)));
        watch.park_burst_evidence();
        assert!(
            watch.post_fire_burst().is_some_and(|burst| {
                burst.absorbed.as_ref().is_some_and(PathScope::is_empty)
                    && !burst.residual.is_empty()
            }),
            "what the run absorbed is taken; the residual stays for the burst a rebase restarts",
        );
        let drained = watch.take_owed();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c5"), Path::new("/w/c6"),
            ]),
            "a rebase that could not read parks what its run absorbed: {drained:?}",
        );
    }

    /// A watch in no burst has nothing to leave owed.
    #[test]
    fn park_burst_evidence_at_rest_leaves_nothing_owed() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.park_burst_evidence();
        assert!(watch.take_owed().is_empty());
    }

    // -----------------------------------------------------------------------
    // absorb window: what it takes in, and what a fold leaves of it
    // -----------------------------------------------------------------------

    /// A burst before its fire folds by a window that ends past what woke it: one live then, or one
    /// armed since, were it of no width. One woken as its window ends runs, as one with no window
    /// does; and a watch at rest, or past its fire, has no burst to fold.
    #[test]
    fn a_burst_folds_by_a_window_that_ends_past_what_woke_it() {
        let before = Instant::now();
        let armed = before + SETTLE;
        let ends = armed + SETTLE;
        let folds = |burst: Option<ActiveBurst>, expiry: Option<Instant>| {
            let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
            watch.held_mut().expect("at rest").burst = burst;
            if let Some(expiry) = expiry {
                watch.arm_absorb(expiry, AbsorbMode::ConsumeOnFirst);
            }
            watch.folds()
        };
        let woken = |woken| {
            let burst = PreFireBurst { woken, ..batching_burst() };
            Some(ActiveBurst::PreFire(Box::new(burst)))
        };

        assert!(folds(woken(armed), Some(ends)), "woken inside it");
        assert!(folds(woken(before), Some(ends)), "met by its arming");
        assert!(folds(woken(before), Some(armed)), "met by one of no width");
        assert!(!folds(woken(ends), Some(ends)), "woken as it ends");
        assert!(!folds(woken(armed), None), "no window");
        for burst in [None, Some(awaiting(run(1, 1)))] {
            assert!(!folds(burst, Some(ends)), "no burst before its fire");
        }
    }

    /// `note_absorb_fold` bumps `absorb_count` **unconditionally** (the fold happened), then retires
    /// the window only when the current window is a `ConsumeOnFirst`. `PersistUntil` survives the
    /// bump; an unarmed (`None`) window stays `None` while the count still advances.
    #[test]
    fn note_absorb_fold_bumps_count_and_consumes_only_consume_on_first() {
        let resource = ResourceId::default();
        let base = std::time::Instant::now();

        // ConsumeOnFirst: count bumps, window retires.
        let mut consume = at_rest(resource, ResourceKind::Dir);
        consume.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        consume.note_absorb_fold();
        assert_eq!(spawn_state(&consume).absorb_count(), 1);
        assert!(
            consume.absorb_window_if_live(base).is_none(),
            "ConsumeOnFirst retires on the first fold",
        );

        // PersistUntil: count bumps, window stands.
        let mut persist = at_rest(resource, ResourceKind::Dir);
        persist.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        persist.note_absorb_fold();
        assert_eq!(spawn_state(&persist).absorb_count(), 1);
        assert!(persist.absorb_window_if_live(base).is_some(), "PersistUntil survives the fold");

        // No window: count still bumps unconditionally, stays None.
        let mut unarmed = at_rest(resource, ResourceKind::Dir);
        unarmed.note_absorb_fold();
        assert_eq!(
            spawn_state(&unarmed).absorb_count(),
            1,
            "the bump is unconditional — the fold happened even with no live window",
        );
        assert!(unarmed.absorb_window_if_live(base).is_none());
    }

    /// A conclusion that owed no run counts where something asked its burst for quiet, and nowhere
    /// else: a cold read's pin asked nothing.
    #[test]
    fn note_suppressed_counts_only_a_burst_asked_for_quiet() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        start(&mut watch, batching());
        watch.note_suppressed();
        assert_eq!(
            spawn_state(&watch).suppressed_count(),
            0,
            "nothing asked a cold read for quiet"
        );

        let asked = opened(Instant::now(), WindowTrigger::Event);
        watch.pre_fire_burst_mut().expect("a pre-fire burst").opened = Some(asked);
        watch.note_suppressed();
        assert_eq!(spawn_state(&watch).suppressed_count(), 1, "an event asked");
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
    /// whatever the request says; it stamps the request's knobs.
    #[test]
    fn a_dynamic_watch_reads_its_chain_under_its_own_mask() {
        let request = discovery_request("disc", "/srv/*/log");
        let watch = Watch::requested(ResourceId::default(), &request);
        let specter_core::WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a pattern's request");
        };
        assert_eq!(&**watch.scan_config(), &ScanConfig::MatchChain(Arc::clone(&pattern.chain)));
        assert_eq!(watch.events(), ClassSet::STRUCTURE);
        let Reaction::Mint { spec, .. } = watch.reaction() else {
            panic!("a pattern's watch is a dynamic watch");
        };
        assert_eq!((spec.events(), spec.parameters()), (request.events, &request.parameters));
    }

    /// A watch a request declared holds the request's program as it is: the config's lowered `Arc`
    /// flows through its founding without a new allocation.
    #[test]
    fn requested_does_not_rewrap_program_arc() {
        let request = anchor_request("w", "/w");
        let watch = Watch::requested(ResourceId::default(), &request);
        let Reaction::Spawn { origin: WatchOrigin::Declared(parameters), .. } = watch.reaction()
        else {
            panic!("a declared watch runs its own parameters");
        };
        assert!(
            Arc::ptr_eq(parameters.spawn.program(), request.parameters.spawn.program()),
            "Watch::requested must not allocate a new ActionProgram",
        );
    }

    /// A rebind replaces the parameters and keeps what the watch's runs left: a program swap changes
    /// *what runs*, not what ran.
    #[test]
    fn rebind_replaces_the_parameters_and_preserves_the_run_history() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        let fired_at = Instant::now();
        watch.record_fired(NonZeroU32::new(7).expect("seven"), fired_at);

        let program = anchor_request("w", "/w").parameters.spawn.program().clone();
        let settle = SettleSpec { settle: SETTLE * 2, max_settle: MAX_SETTLE * 2 };
        let rebound = watch.rebind(&WatchParameters {
            settle,
            spawn: SpawnSpec::new(Arc::clone(&program), EffectScope::PerStableFile),
        });

        assert!(rebound, "the parameters moved");
        let Reaction::Spawn { origin: WatchOrigin::Declared(parameters), state } = watch.reaction()
        else {
            panic!("the rebound watch runs its own parameters");
        };
        let history = state.history();
        assert_eq!(history.last_fired_at, Some(fired_at), "last_fired_at preserved");
        assert_eq!(history.fire_count, 7, "fire_count preserved across rebind");
        assert_eq!(&**watch.name(), "w", "name preserved");
        assert!(watch.minted_by().is_none(), "origin preserved");
        let spec = &parameters.spawn;
        assert_eq!(spec.scope(), EffectScope::PerStableFile, "scope replaced");
        assert_eq!(parameters.settle, settle, "settle and max_settle replaced");
        assert!(Arc::ptr_eq(spec.program(), &program), "program Arc replaced (no rewrap)");
        assert!(
            spec.needs_diff(),
            "needs_diff travels with the sealed spec — PerStableFile alone sets it true",
        );
    }

    /// A rebind to the parameters a watch runs moves nothing, its program lowered again equal by
    /// its ops.
    #[test]
    fn rebind_of_the_parameters_it_runs_moves_nothing() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        // A request's program is lowered anew each time, its `Arc` another.
        let lowered_again = anchor_request("w", "/w").parameters;
        assert!(!watch.rebind(&lowered_again), "the parameters it runs");
    }

    /// A dynamic watch's edge aimed at a watch that runs is a routing error: loud in a debug build,
    /// and in a release build no line is made.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "a watch that runs mints nothing"))]
    fn narrate_once_on_a_watch_that_runs_is_loud_in_debug_and_makes_no_line() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        assert!(!watch.narrate_once(MintNarration::FanoutThreshold));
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
        watch.replace_prefix(dir);
        let tree = TreeSnapshot::Dir(listing([("a", file(1, 10))]));
        watch.install_view(tree.clone());
        let kept = Baseline::Snapshot(tree.clone());

        let lost = watch.lose_anchor().expect("it held its anchor");
        assert_eq!(lost.view(), Some(&tree), "handed back");
        assert!(watch.held().is_none());
        assert_eq!(watch.state().finding(), None, "it has come to rest on nothing");
        assert_eq!(watch.prefix(), Some(dir), "it stands where it stood");
        assert_eq!(watch.baseline(), &kept, "the loss leaves the baseline");
        assert!(watch.lose_anchor().is_none(), "it holds none");

        let WatchState::Pending(ended) = watch.hold_anchor(ResourceKind::File) else {
            panic!("it held no anchor");
        };
        assert_eq!(ended.witness(), DescentWitness::Unobserved, "a loss sees nothing of its path");
        let leaf =
            LeafEntry::synthetic(EntryKind::File, 0, UNIX_EPOCH, FsIdentity::synthetic(0, 0));
        watch.install_view(TreeSnapshot::File(leaf));
        assert_eq!(watch.baseline(), &kept, "the return is no first read");
        assert!(watch.differs());
        let diff = watch.net_diff();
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
            let _ = watch.wait_on(met);
            if witness == DescentWitness::Appeared {
                watch.note_incomplete();
            }

            let WatchState::Pending(ended) = watch.hold_anchor(kind) else {
                panic!("it held no anchor");
            };

            assert_eq!((ended.finding(), ended.witness()), (Some(met), witness));
            assert_eq!(watch.state().label(), StateLabel::Idle);
            assert_eq!(watch.held().map(HeldAnchor::kind), Some(kind));
            assert!(watch.view().is_none(), "held, not yet read");
            assert_eq!(watch.baseline(), &baseline);
            watch.note_incomplete();
            assert_eq!(watch.state().label(), StateLabel::Idle, "nothing where it holds one");
        }
    }

    /// While its run is awaited a watch gives up nothing: asked for its anchor then, it is a breach,
    /// loud in a debug build, and in a release one it keeps its burst and what it holds.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "lose_anchor: the watch awaits its run"))]
    fn lose_anchor_on_a_watch_that_awaits_its_run_is_loud_in_debug_and_leaves_it() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        start(&mut watch, awaiting(run(1, 1)));
        assert!(watch.lose_anchor().is_none());
        assert!(watch.state().awaits_run(), "its run stands");
    }
}
