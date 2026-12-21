//! The unit: one watch — what the operator asked of a tree, where it stands, what the daemon knows
//! of that tree, and what it is doing about it — and the state machine it runs.
//!
//! A watch is founded at its anchor's slot, by one attach or one mint ([`Watch::requested`],
//! [`Watch::minted`]), and filed under its number by the registry ([`crate::model::Watches`]).

use crate::model::burst::{
    ActiveBurst, AwaitVerdict, PathScope, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    Residual, RunEnd, TimerKind,
};
use crate::model::reaction::{
    AbsorbWindow, MintNarration, MintSpec, MintState, Reaction, SpawnState, WatchOrigin,
};
use crate::model::snapshot::TreeSnapshot;
use crate::model::watches::OrphanRun;
use specter_core::{
    AbsorbMode, ClassSet, CorrelationId, DescentWitness, Diff, EffectOutcome, ProbeCorrelation,
    ProbeFailure, ResourceId, ResourceKind, ScanConfig, StateLabel, TimerId, UnwatchableKind,
    WatchId, WatchParameters, WatchRef, WatchRequest, WatchStateDiscriminant, WatchTarget,
};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Watch state machine.
///
/// At most one read is in flight a watch, by representation: its correlation lives in the one
/// [`ProbeSlot`] of the phase that sent it, `Active(PreFire(Verifying))` or
/// `Active(PostFire(Rebasing))`, and a watch is in one phase. The response handler routes by state,
/// gates on [`Self::probe_correlation`], and consumes by disarming that slot once
/// ([`Self::take_probe`]).
///
/// [`ProbeSlot`]: crate::model::ProbeSlot
#[derive(Debug)]
pub(crate) enum WatchState {
    /// It holds its anchor and rests, with no burst and no read in flight.
    Idle,
    /// It holds no anchor. Between steps it rests where its path stopped; inside a step's round it
    /// may hold a claim on its anchor that awaits its answer.
    Pending(DescentState),
    /// It holds its anchor and a burst runs.
    Active(ActiveBurst),
}

impl WatchState {
    /// Variant-tag projection used by diagnostics that need to name "what state was the watch
    /// actually in" without copying the payload. The four discriminants line up with the routing
    /// classes burst helpers care about: `Idle` (pre-burst), `Pending` (no anchor), `ActivePreFire`
    /// (batching / verifying / draining), `ActivePostFire` (awaiting / rebasing). Readers that need
    /// the *phase* (operator display vs routing) call [`Self::label`].
    #[must_use]
    pub(crate) const fn discriminant(&self) -> WatchStateDiscriminant {
        match self {
            Self::Idle => WatchStateDiscriminant::Idle,
            Self::Pending(_) => WatchStateDiscriminant::Pending,
            Self::Active(ActiveBurst::PreFire(_)) => WatchStateDiscriminant::ActivePreFire,
            Self::Active(ActiveBurst::PostFire(_)) => WatchStateDiscriminant::ActivePostFire,
        }
    }

    /// Operator-display projection — one [`StateLabel`] per visible phase. Distinct from
    /// [`Self::discriminant`]: the discriminant names the *routing classes* the burst helpers branch
    /// on (collapsing `Batching | Verifying | Draining` to `ActivePreFire` and `Awaiting | Rebasing`
    /// to `ActivePostFire`), whereas this projection names the eight *phases* an operator reads on
    /// `list` and `show` — every leaf of the [`PreFirePhase`] / [`PostFirePhase`] split, plus `Idle`
    /// and the two words of a watch without its anchor ([`DescentState::label`]).
    #[must_use]
    pub(crate) const fn label(&self) -> StateLabel {
        match self {
            Self::Idle => StateLabel::Idle,
            Self::Pending(descent) => descent.label(),
            Self::Active(ActiveBurst::PreFire(burst)) => match &burst.phase {
                PreFirePhase::Batching { .. } => StateLabel::Batching,
                PreFirePhase::Verifying { .. } => StateLabel::Verifying,
                PreFirePhase::Draining => StateLabel::Draining,
            },
            Self::Active(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Awaiting { .. } => StateLabel::Awaiting,
                PostFirePhase::Rebasing { .. } => StateLabel::Rebasing,
            },
        }
    }

    /// The live `TimerId` for the requested `kind` slot, or `None` if the state owns no timer of
    /// that kind right now.
    ///
    /// Only [`Self::Active`] watches schedule timers — [`Self::Idle`] and [`Self::Pending`] own none
    /// and return `None` for every kind. The `Active` arm delegates to [`ActiveBurst::timer_token`],
    /// which in turn routes to whichever burst-side type ([`PreFireBurst`] or [`PostFireBurst`])
    /// actually carries the field. Each layer only enumerates the kinds its data shape can carry,
    /// so type-impossible pairs fold to `None` at the leaf without an explicit wildcard arm.
    ///
    /// Consumed by the engine's `pop_expired` and `on_timer_expired` gates to distinguish a live
    /// timer from a stale one (cancelled because the watch's burst was reset between `schedule` and
    /// pop).
    #[must_use]
    pub(crate) const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::Active(burst) => burst.timer_token(kind),
            Self::Idle | Self::Pending(_) => None,
        }
    }

    /// Delegate to the active burst's post-fire run; `Idle` / `Pending` own none and fold to
    /// [`AwaitVerdict::Unawaited`]. Same layered, wildcard-free delegation as [`Self::timer_token`].
    #[must_use]
    fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, base: &Path,
    ) -> AwaitVerdict {
        match self {
            Self::Active(burst) => burst.note_effect_completion(correlation, outcome, base),
            Self::Idle | Self::Pending(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Take the live burst's evidence store — the state layer of the park cascade
    /// ([`Watch::park_burst_evidence`]). `Active ⇒` delegate to [`ActiveBurst::take_evidence`];
    /// `Idle | Pending ⇒` an empty take (no burst, no evidence — the "nothing to park" shape).
    /// Wildcard-free, same layered shape as the other burst-carrier delegates.
    #[must_use]
    fn take_burst_evidence(&mut self) -> PathScope {
        match self {
            Self::Active(burst) => burst.take_evidence(),
            Self::Idle | Self::Pending(_) => PathScope::default(),
        }
    }

    /// Take what the live burst leaves the burst it restarts — the state layer of the end's cascade
    /// ([`Watch::take_burst_residual`]). `Active ⇒` delegate to [`ActiveBurst::take_residual`];
    /// `Idle | Pending ⇒` an empty take. Wildcard-free, as [`Self::take_burst_evidence`] is.
    #[must_use]
    fn take_burst_residual(&mut self) -> Residual {
        match self {
            Self::Active(burst) => burst.take_residual(),
            Self::Idle | Self::Pending(_) => Residual::default(),
        }
    }

    /// Drive the fold latch onto an in-flight pre-fire burst — the state layer of the retro-latch
    /// cascade, the entry [`Watch::arm_absorb`] calls. `Active ⇒` delegate to
    /// [`ActiveBurst::latch_fold`] (itself a PreFire-set / PostFire-no-op); `Idle | Pending ⇒` no-op
    /// — there is no burst whose terminal consequence the window could override, so an arm in those
    /// states only sets the window for the *next* burst's birth consult. Wildcard-free, same layered
    /// shape as [`Self::note_effect_completion`].
    const fn latch_fold(&mut self) {
        match self {
            Self::Active(burst) => burst.latch_fold(),
            Self::Idle | Self::Pending(_) => {}
        }
    }

    /// True iff the state is `Active(PreFire(Draining))`.
    #[must_use]
    pub(crate) const fn is_draining(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Idle | Self::Pending(_) | Self::Active(ActiveBurst::PostFire(_)) => false,
        }
    }

    /// True iff the state holds a burst past its conclusion: one held in `Draining`, which concluded
    /// and holds its fire back, or one past its fire.
    #[must_use]
    pub(crate) const fn has_concluded(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Active(ActiveBurst::PostFire(_)) => true,
            Self::Idle | Self::Pending(_) => false,
        }
    }

    /// True iff the live pre-fire burst carries the fold latch — the read side of the cascade, the
    /// engine's verdict-time override consult (`PreFireBurst::fold_latched`). Read via `.state()`,
    /// exactly as [`Self::is_draining`] (no `Watch` delegate — the accessor convention is
    /// `.state().<predicate>()`).
    ///
    /// `Active(PreFire) ⇒` the burst's latch; every other state ⇒ `false`. The latch lives on
    /// [`PreFireBurst`] only, so post-fire folds to `false` structurally — and the sole consult site
    /// (`Engine::conclude`) only ever resolves this on `Active(PreFire(Verifying))`, a probe response
    /// having just arrived. Wildcard-free: a future variant is a compile error, not a silent `false`.
    #[must_use]
    pub(crate) const fn is_fold_latched(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => burst.fold_latched.is_latched(),
            Self::Idle | Self::Pending(_) | Self::Active(ActiveBurst::PostFire(_)) => false,
        }
    }

    /// Whether the watch holds its anchor: in every state but [`Self::Pending`].
    #[must_use]
    pub(crate) const fn holds_anchor(&self) -> bool {
        match self {
            Self::Idle | Self::Active(_) => true,
            Self::Pending(_) => false,
        }
    }

    /// What the watch last came to rest on and has seen of its path, while it holds no anchor: for
    /// the watch's edges that write it.
    const fn descent_state_mut(&mut self) -> Option<&mut DescentState> {
        match self {
            Self::Pending(descent) => Some(descent),
            Self::Idle | Self::Active(_) => None,
        }
    }

    /// What stopped the watch's path where it last came to rest; `None` where it has not, or holds
    /// its anchor.
    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        match self {
            Self::Pending(descent) => descent.finding,
            Self::Idle | Self::Active(_) => None,
        }
    }

    /// How many commands of the run this state awaits have not ended; `None` where it awaits none.
    /// A removal leaves them running, in the run [`Watch::into_orphan_run`] keeps by these arms. An
    /// awaited run has one out: its last completion moves its burst on in the step that counts it
    /// ([`crate::model::burst::Run::outstanding`]).
    #[must_use]
    pub(crate) const fn outstanding(&self) -> Option<NonZeroU32> {
        match self {
            Self::Active(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Awaiting(run) => NonZeroU32::new(run.outstanding()),
                PostFirePhase::Rebasing { .. } => None,
            },
            Self::Active(ActiveBurst::PreFire(_)) | Self::Idle | Self::Pending(_) => None,
        }
    }

    /// The correlation of this state's read in flight, or `None` where it holds none. A total
    /// projection over the state space: the two phases that send a read —
    /// `Active(PreFire(Verifying))` and `Active(PostFire(Rebasing))` — answer from their armed slot;
    /// every other state (and a disarmed slot) yields `None`.
    #[must_use]
    pub(crate) const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => match &burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.correlation(),
                PostFirePhase::Awaiting { .. } => None,
            },
            Self::Idle | Self::Pending(_) => None,
        }
    }

    /// Disarm the slot of the phase that holds this state's read and return its correlation — the
    /// single state-level consume. Total: the two phases that send a read disarm their slot; every
    /// other state (and an already-disarmed slot) is a `None` no-op. The disarm leaves the phase
    /// intact — only the slot empties — so a route computed before this call stays valid after it.
    #[must_use]
    const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => match &mut burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.disarm(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst)) => match &mut burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.disarm(),
                PostFirePhase::Awaiting { .. } => None,
            },
            Self::Idle | Self::Pending(_) => None,
        }
    }
}

/// What a watch without its anchor last came to rest on, and what it has seen of its path.
///
/// Nothing of a look down its path is kept: a descent is a step's, and between steps the watch rests.
#[derive(Debug)]
pub(crate) struct DescentState {
    /// What stopped its path where it last came to rest: none until it has, since the watch was
    /// founded or lost its anchor. A prefix that moves or goes leaves it, so a watch that finds its
    /// anchor after it rested says so wherever it stood since.
    finding: Option<DescentFinding>,
    /// `Appeared` once its path was seen incomplete: an anchor found after that appeared. Never back,
    /// and never by an event: a listing's note names no entry, so it cannot tell the awaited name
    /// from a sibling's.
    witness: DescentWitness,
}

impl DescentState {
    /// The state of a watch that has not come to rest, having seen `witness` of its path.
    const fn new(witness: DescentWitness) -> Self {
        Self { finding: None, witness }
    }

    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        self.finding
    }

    #[must_use]
    pub(crate) const fn witness(&self) -> DescentWitness {
        self.witness
    }

    /// The word the watch reads: `parked` where it rests on a refusal, `pending` where it waits for
    /// a name, or has not come to rest.
    #[must_use]
    pub(crate) const fn label(&self) -> StateLabel {
        match self.finding {
            Some(finding) if finding.is_refusal() => StateLabel::Parked,
            Some(_) | None => StateLabel::Pending,
        }
    }
}

/// What stopped a watch's path, and the slot of the path it was met at: the watch stands on the
/// directory above that slot, or on the nearest above it whose watch binds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum DescentFinding {
    /// Nothing is at the name, or what is there the path cannot run through.
    Absent(ResourceId),
    /// The anchor's own name holds what no watch is put on.
    Unwatchable(ResourceId, UnwatchableKind),
    /// The lookup of the name failed.
    Failed(ResourceId, ProbeFailure),
    /// The slot refused its watch, or, the anchor's, its read.
    Refused(ResourceId),
}

impl DescentFinding {
    /// The slot it was met at.
    #[must_use]
    pub(crate) const fn resource(self) -> ResourceId {
        match self {
            Self::Absent(resource)
            | Self::Unwatchable(resource, _)
            | Self::Failed(resource, _)
            | Self::Refused(resource) => resource,
        }
    }

    /// Whether it is a refusal, which says nothing of the path and which no new registration puts
    /// in doubt; any other is an absence, the path seen incomplete.
    #[must_use]
    pub(crate) const fn is_refusal(self) -> bool {
        match self {
            Self::Failed(..) | Self::Refused(_) => true,
            Self::Absent(_) | Self::Unwatchable(..) => false,
        }
    }
}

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
    fn rebase(&mut self, view: TreeSnapshot, kept: &PathScope, base: &Path) {
        let PathScope::Paths(kept) = kept else {
            return;
        };
        if kept.is_empty() {
            *self = Self::Snapshot(view);
            return;
        }
        // A path is kept where an Effect was handed it, and none is handed before a first view pins.
        if matches!(self, Self::Unset) {
            debug_assert!(false, "a path kept over a baseline never set: {kept:?}");
            return;
        }
        let rebased = match view {
            TreeSnapshot::File(_) if kept.contains(base) => return,
            view @ TreeSnapshot::File(_) => view,
            TreeSnapshot::Dir(listing) => {
                let prior = match &*self {
                    Self::Snapshot(TreeSnapshot::Dir(prior)) => Some(prior),
                    Self::Snapshot(TreeSnapshot::File(_)) | Self::Absent | Self::Unset => None,
                };
                match specter_core::keeping(&listing, prior, kept.iter().map(AsRef::as_ref), base) {
                    Some(listing) => TreeSnapshot::Dir(listing),
                    None => return,
                }
            }
        };
        *self = Self::Snapshot(rebased);
    }
}

/// The anchor's kind and its view, as one sum.
///
/// The discriminant *is* the anchor kind: there is no separately stored `kind` to disagree with the
/// view's variant, and an unclassified anchor holds no view. So the engine's typed probe-dispatch
/// chain is the *only* place kind agreement is decided, and a clear / install sequence cannot leave
/// the pair half-written.
///
/// **`Dir.view` is dual-purpose.** Besides the drift-comparison snapshot, its entries *are* the
/// covered-descendant watch-claim membership set: [`Watch::take_view`] hands the live `Dir` snapshot
/// to the release that gives back each listed entry's claim. A parallel descendant-id collection
/// would duplicate exactly what the snapshot already encodes (and re-introduce the drift surface
/// this sum removes); the live `Dir` snapshot is the single source of that membership.
#[derive(Debug)]
enum AnchorClassification {
    /// The watch holds no anchor: none found yet, or the one it held lost.
    Unclassified,
    File {
        view: Option<specter_core::LeafEntry>,
    },
    Dir {
        view: Option<Arc<specter_core::DirSnapshot>>,
    },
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
    /// The anchor's kind and its view as one sum; the discriminant *is* the kind, and "no view while
    /// unclassified" holds by construction. The anchor's slot holds the kind its watch was placed
    /// on ([`crate::model::Resource::kind`]), which no reader takes for the anchor's.
    classification: AnchorClassification,
    /// What owes a fresh read before the next fire — what a verdict terminal that read nothing
    /// (`Abandon`, a rebase that could not read) parked of what its burst owed a read, surviving
    /// the burst. Without the park, the terminal's evidence dies with the burst and the region it
    /// named mtime-skips against the stale baseline on every later burst: loud once at the terminal,
    /// then silent forever. Written by [`Self::park_burst_evidence`] (consecutive parks union),
    /// drained by [`Self::take_standing_obligation`] at every pre-fire burst birth, which owes it:
    /// every closing read of the next burst reads it, and what that burst is told of it again is
    /// its own announcement. Every park ends its burst and every constructor drains, so it is
    /// non-empty only between a parking terminal and the next burst's birth. Outlives anchor loss
    /// deliberately: what was parked testifies to witnessed-but-unfired activity, so it rightly asks
    /// the recovery Seed for quiet.
    ///
    /// **Recovery rides the next signal, never a poll.** A parked residue still never fires if no
    /// in-mask event ever arrives again — parking converts "lost forever" into "lost until the next
    /// signal". That is the deliberate trade: it is event-driven (no probe drumbeat against a
    /// permanently unreadable region), it preserves the terminal's stop-burning-probes intent, and
    /// it is the posture of a watch that rests on a refusal ([`DescentFinding::is_refusal`]).
    standing_obligation: PathScope,
    /// What the view is measured against; it outlives the anchor's loss, which takes the view.
    /// Written by the installs (a first view pins it), [`Self::note_appeared`] and
    /// [`Self::rebase_baseline`].
    baseline: Baseline,
    /// Its state machine: the variants' payloads carry every burst invariant, the [`ActiveBurst`]
    /// split keeping each field on the side of the fire that holds it. What holds a `Draining` burst
    /// back is kept nowhere: it is asked of the live tree and the registry at each consult
    /// ([`crate::coverage::is_held`]).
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
    fn new(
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
            classification: AnchorClassification::Unclassified,
            standing_obligation: PathScope::default(),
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

    /// Install `snapshot` as the Dir view — the sole writer of a Dir view. A first view, over a
    /// baseline never set ([`Baseline::Unset`]), is the baseline too: what the watch attached over
    /// is never run on.
    ///
    /// A watch that holds no directory anchor receiving a Dir view is a dispatcher routing breach:
    /// a walk answers the watch that holds its anchor, and the certifier's kind guard routes another
    /// kind through the anchor's loss before any commit. `debug_assert!` flags a future bypass, and
    /// release builds re-classify rather than construct an illegal pair.
    pub(crate) fn install_view_dir(&mut self, snapshot: Arc<specter_core::DirSnapshot>) {
        debug_assert!(
            matches!(self.classification, AnchorClassification::Dir { .. }),
            "install_view_dir: a Dir view on a watch that holds no directory anchor — \
             dispatcher boundary bypassed",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&snapshot)));
        }
        self.classification = AnchorClassification::Dir { view: Some(snapshot) };
    }

    /// Install `leaf` as the File view — the file twin of [`Self::install_view_dir`], a first view
    /// pinning as the baseline, a watch that holds no file anchor the dead dispatcher breach.
    pub(crate) fn install_view_file(&mut self, leaf: specter_core::LeafEntry) {
        debug_assert!(
            matches!(self.classification, AnchorClassification::File { .. }),
            "install_view_file: a File view on a watch that holds no file anchor — \
             dispatcher boundary bypassed",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::File(leaf.clone()));
        }
        self.classification = AnchorClassification::File { view: Some(leaf) };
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
        let kept = match &self.state {
            WatchState::Active(ActiveBurst::PostFire(burst)) => burst.kept(),
            WatchState::Active(ActiveBurst::PreFire(_))
            | WatchState::Idle
            | WatchState::Pending(_) => Cow::Owned(PathScope::default()),
        };
        let Some(view) = self.view() else {
            debug_assert!(false, "rebase_baseline: no view to move the baseline to");
            return;
        };
        self.baseline.rebase(view, &kept, &self.path);
    }

    /// The anchor was seen to appear, its path seen incomplete before the watch held it: a baseline
    /// never set is absence ([`Baseline::Absent`]), so all the anchor holds is new, and a dynamic
    /// watch holds a certified set, the empty one, so a match its pass finds in a branch that stood
    /// appeared ([`MintState::close_enumeration`]). A baseline that was set stands: an anchor that
    /// returns is measured against what it left.
    pub(crate) fn note_appeared(&mut self) {
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Absent;
        }
        // Its pass could not read this off its Seed: a cold Seed an event interrupts has its window
        // opened too.
        if let Reaction::Mint { state, .. } = &mut self.reaction {
            state.close_enumeration();
        }
    }

    /// Hold the anchor its watch's answer found as `kind`: `Pending → Idle`, classified, with no
    /// view yet; the baseline stands. Hands back the state it ends, what the watch had come to rest
    /// on and seen of its path, or `None` where the watch holds its anchor already, which it leaves
    /// as it is: every caller reaches a `Pending` watch, so that is a breach, loud in a debug build.
    /// Inverse of [`Self::discard_anchor`].
    pub(crate) fn materialize_anchor(&mut self, kind: ResourceKind) -> Option<DescentState> {
        let Some(descent) = self.map_state(|prior| match prior {
            WatchState::Pending(descent) => (WatchState::Idle, Some(descent)),
            held @ (WatchState::Idle | WatchState::Active(_)) => (held, None),
        }) else {
            debug_assert!(
                false,
                "materialize_anchor: the watch holds its anchor already ({:?})",
                self.state.discriminant(),
            );
            return None;
        };
        self.classification = match kind {
            ResourceKind::Dir => AnchorClassification::Dir { view: None },
            ResourceKind::File => AnchorClassification::File { view: None },
            ResourceKind::Unknown => {
                debug_assert!(false, "materialize_anchor: a look, a listing and a stat say a kind");
                AnchorClassification::Unclassified
            }
        };
        Some(descent)
    }

    /// Hold the anchor no longer: `Idle → Pending`, unclassified, having seen `witness` of its path
    /// and come to rest on nothing. The baseline stands, for the anchor's return to be measured
    /// against, and so does the prefix: the watch stands where it stood. A burst is ended first, by
    /// the edge that ends one, and the view, which goes with the kind, is taken first, its claims
    /// let go ([`Self::take_view`]): a watch not at rest, or holding its view, is left as it is, a
    /// breach, loud in a debug build. Inverse of [`Self::materialize_anchor`].
    pub(crate) fn discard_anchor(&mut self, witness: DescentWitness) {
        if !matches!(self.state, WatchState::Idle) || self.has_view() {
            debug_assert!(
                false,
                "discard_anchor: its burst ended and its view taken first ({:?})",
                self.state.discriminant(),
            );
            return;
        }
        self.classification = AnchorClassification::Unclassified;
        self.state = WatchState::Pending(DescentState::new(witness));
    }

    /// The watch comes to rest on `finding`; returns whether that is news, and writes it where it
    /// is: `false` where it rested on `finding` already, and where it holds its anchor, which rests
    /// on nothing.
    pub(crate) fn wait_on(&mut self, finding: DescentFinding) -> bool {
        self.state
            .descent_state_mut()
            .is_some_and(|descent| descent.finding.replace(finding) != Some(finding))
    }

    /// Its path was seen incomplete: an anchor it finds from now on appeared. Nothing where it holds
    /// its anchor.
    pub(crate) const fn note_incomplete(&mut self) {
        if let Some(descent) = self.state.descent_state_mut() {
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

    /// The **push** `state` writer: installs `new` and returns the prior. Its **transform** dual,
    /// which computes the new state from the consumed prior, is [`Self::map_state`]. The registry's
    /// edges to a burst move a watch that holds its anchor between rest and its burst through both,
    /// each filing it by what it then holds ([`crate::model::Watches::start_burst`] and its
    /// siblings); [`Self::materialize_anchor`] and [`Self::discard_anchor`] are the two writes that
    /// leave and enter `Pending`, each with the classification that goes with it. It writes over
    /// any state: each caller says which it is of.
    pub(super) const fn transition_state(&mut self, new: WatchState) -> WatchState {
        std::mem::replace(&mut self.state, new)
    }

    /// Transform `state` in place: extract the prior by value, hand it to `transform`, and install
    /// the [`WatchState`] `transform` returns (alongside its auxiliary `R`, threaded back out). The
    /// **transform** dual of [`Self::transition_state`]'s **push**, for a new state computed from
    /// the consumed prior.
    ///
    /// The `Idle` the `mem::replace` parks while `transform` runs is never observed: the engine step
    /// is synchronous and single-threaded, and `transform`'s returned state overwrites it before
    /// this returns. A panic inside `transform` would leave `state == Idle` with the prior burst
    /// dropped; in release the typed moves don't panic, so there is no `catch_unwind`.
    ///
    /// Not `const` — it invokes `transform`, which `const fn` cannot; `transition_state` stays
    /// `const`.
    pub(super) fn map_state<R>(
        &mut self, transform: impl FnOnce(WatchState) -> (WatchState, R),
    ) -> R {
        let prior = std::mem::replace(&mut self.state, WatchState::Idle);
        let (new, auxiliary) = transform(prior);
        self.state = new;
        auxiliary
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_))` — the `&self` mirror of
    /// [`Self::pre_fire_burst_mut`]. A read of the state's structural shape, never a transition;
    /// the engine's pre-fire dispatch reads (what a [`PreFirePhase::Verifying`] walk covers, the
    /// window a conclusion counts by) route through this instead of re-matching `state()` inline.
    #[must_use]
    pub(crate) const fn pre_fire_burst(&self) -> Option<&PreFireBurst> {
        match &self.state {
            WatchState::Active(ActiveBurst::PreFire(burst)) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_))` — a read of the state's
    /// structural shape, *not* a variant transition (the variant-level move is
    /// [`Self::transition_state`]'s).
    pub(crate) const fn pre_fire_burst_mut(&mut self) -> Option<&mut PreFireBurst> {
        match &mut self.state {
            WatchState::Active(ActiveBurst::PreFire(burst)) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the post-fire burst payload iff `state == Active(PostFire(_))` — the `&self` mirror
    /// of [`Self::post_fire_burst_mut`], symmetric with [`Self::pre_fire_burst`].
    #[must_use]
    pub(crate) const fn post_fire_burst(&self) -> Option<&PostFireBurst> {
        match &self.state {
            WatchState::Active(ActiveBurst::PostFire(burst)) => Some(burst),
            _ => None,
        }
    }

    /// Symmetric with [`Self::pre_fire_burst_mut`] for the post-fire payload.
    pub(crate) const fn post_fire_burst_mut(&mut self) -> Option<&mut PostFireBurst> {
        match &mut self.state {
            WatchState::Active(ActiveBurst::PostFire(burst)) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the state machine: the read path of every `&self` [`WatchState`] projection.
    #[must_use]
    pub(crate) const fn state(&self) -> &WatchState {
        &self.state
    }

    /// Whether this watch holds its covering ancestors' fire back: its burst runs a command, or may.
    /// Past its fire it does, whatever fired it, until the burst ends. Before its fire it does where
    /// something asked it for quiet ([`PreFireBurst::opened`]) and what it concludes can run one:
    /// it is a watch that runs ([`Reaction::Spawn`]), and it is not latched to fold, born under
    /// `absorb` or met by one while it settles ([`WatchState::is_fold_latched`]).
    #[must_use]
    pub(crate) fn holds_ancestors(&self) -> bool {
        match &self.state {
            WatchState::Active(ActiveBurst::PostFire(_)) => true,
            WatchState::Active(ActiveBurst::PreFire(burst)) => {
                burst.opened.is_some()
                    && !burst.fold_latched.is_latched()
                    && matches!(self.reaction, Reaction::Spawn { .. })
            }
            WatchState::Idle | WatchState::Pending(_) => false,
        }
    }

    /// Anchor kind discriminant — the sum's variant projected back to the engine's
    /// `Option<ResourceKind>` shape. `Unclassified ⇒ None`; `File ⇒ Some(File)`; `Dir ⇒ Some(Dir)`.
    #[must_use]
    pub(crate) const fn kind(&self) -> Option<ResourceKind> {
        match &self.classification {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { .. } => Some(ResourceKind::File),
            AnchorClassification::Dir { .. } => Some(ResourceKind::Dir),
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
        match &self.baseline {
            Baseline::Absent => self.has_view(),
            Baseline::Snapshot(tree) => {
                self.view_hash().is_some_and(|view_hash| view_hash != tree.hash())
            }
            Baseline::Unset => false,
        }
    }

    /// The view's diff against the baseline: against a tree, [`crate::model::snapshot::diff_tree`]'s;
    /// against absence, every entry the view holds, created. A watch with no view has nothing to
    /// diff.
    #[must_use]
    pub(crate) fn net_diff(&self) -> Diff {
        let Some(view) = self.view() else {
            return Diff::default();
        };
        match (&self.baseline, &view) {
            (Baseline::Snapshot(tree), view) => crate::model::snapshot::diff_tree(tree, view),
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::Dir(listing)) => {
                Diff::all_created(listing)
            }
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::File(leaf)) => {
                specter_core::diff_leaf(None, leaf)
            }
        }
    }

    /// The live view as an owned [`TreeSnapshot`]. Minted on demand (Arc bump for Dir, copy for File)
    /// — the sum cannot lend a `&TreeSnapshot` it does not store in that shape. Hot Dir readers that
    /// only need the inner `Arc` should prefer [`Self::view_dir`] (no re-wrap); presence-only readers
    /// [`Self::has_view`]; hash-only readers [`Self::view_hash`].
    #[must_use]
    pub(crate) fn view(&self) -> Option<TreeSnapshot> {
        match &self.classification {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { view } => view.clone().map(TreeSnapshot::File),
            AnchorClassification::Dir { view } => view.clone().map(TreeSnapshot::Dir),
        }
    }

    /// Borrow the live Dir view's `Arc` directly — the reconcile / probe hot path that wants
    /// `Arc::clone`, not an owned `TreeSnapshot` re-wrap. `None` for File-kinded, Unclassified, or
    /// view-less anchors.
    #[must_use]
    pub(crate) const fn view_dir(&self) -> Option<&Arc<specter_core::DirSnapshot>> {
        match &self.classification {
            AnchorClassification::Dir { view: Some(listing) } => Some(listing),
            _ => None,
        }
    }

    /// Borrow the live File view — the [`Self::view_dir`] of a file anchor. `None` for Dir-kinded,
    /// Unclassified, or view-less anchors.
    #[must_use]
    pub(crate) const fn view_file(&self) -> Option<&specter_core::LeafEntry> {
        match &self.classification {
            AnchorClassification::File { view: Some(leaf) } => Some(leaf),
            _ => None,
        }
    }

    /// The live view's anchor-rooted hash — the hash-only complement of [`Self::view`] (no
    /// `TreeSnapshot` re-wrap). `Unclassified` and a view-less anchor both yield `None`.
    #[must_use]
    fn view_hash(&self) -> Option<u128> {
        match &self.classification {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { view } => {
                view.as_ref().map(specter_core::LeafEntry::leaf_hash)
            }
            AnchorClassification::Dir { view } => view.as_ref().map(|listing| listing.dir_hash()),
        }
    }

    /// Whether a live view is present, without minting (or `Arc`-bumping) one. The zero-cost presence
    /// check for readers that branch on "has the anchor been read yet?" rather than consuming the
    /// snapshot.
    #[must_use]
    pub(crate) const fn has_view(&self) -> bool {
        matches!(
            &self.classification,
            AnchorClassification::File { view: Some(_) }
                | AnchorClassification::Dir { view: Some(_) }
        )
    }

    /// Disarm this watch's in-flight probe and return its prior correlation — thin delegator to
    /// [`WatchState::take_probe`].
    #[must_use]
    pub(crate) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        self.state.take_probe()
    }

    /// Count the completion of the Effect minted `correlation`, which ended as `outcome` says, toward
    /// the run the watch awaits — pure delegation through the state machine to the [`PostFireBurst`]
    /// whose [`crate::model::Run`] is the count's one writer. What a failed Effect was handed is
    /// read under the watch's path.
    #[must_use]
    pub(crate) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome,
    ) -> AwaitVerdict {
        self.state.note_effect_completion(correlation, outcome, &self.path)
    }

    /// Park what the live burst owes a read in the standing obligation, unioned onto what is already
    /// parked; outside an active burst there is none. The cat-(b) edge of the verdict terminals that
    /// read nothing (`Abandon`, a rebase that could not read): the next pre-fire burst drains it
    /// ([`Self::take_standing_obligation`]) and re-proves it.
    pub(crate) fn park_burst_evidence(&mut self) {
        let evidence = self.state.take_burst_evidence();
        self.standing_obligation.union(evidence);
    }

    /// Take what the live burst leaves the burst it restarts ([`crate::model::burst::Residual`]);
    /// outside an active burst there is none. The edge of the end of a burst a walk or a conclusion
    /// ended, which restarts from it or finishes, so the emptied burst feeds no other read.
    #[must_use]
    pub(crate) fn take_burst_residual(&mut self) -> Residual {
        self.state.take_burst_residual()
    }

    /// What owes a fresh read before the next fire — see the field doc.
    #[must_use]
    pub(crate) const fn standing_obligation(&self) -> &PathScope {
        &self.standing_obligation
    }

    /// Drain the standing obligation, leaving it empty — called at every pre-fire burst birth
    /// (`start_standard_burst`, `start_seed_burst`, a restart), whose burst owes it. Draining into
    /// a Seed is a semantic feature, not defensive padding: what was parked is the witnessed-activity
    /// testimony that opens a post-loss recovery Seed's window at its birth, so it proves quiet
    /// before it concludes — a genuinely cold attach has nothing parked by construction (fresh
    /// watch).
    #[must_use]
    pub(crate) fn take_standing_obligation(&mut self) -> PathScope {
        std::mem::take(&mut self.standing_obligation)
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

    /// Arm (or re-arm) the operator `absorb` window **and** retro-latch any in-flight pre-fire burst
    /// — one operation for one operator event. Arming while a pre-fire burst is already batching
    /// the replication's events must fold that burst too (the reverse race: events arrive before
    /// the signal), so the set and the retro-latch are inseparable. The latch delegates through
    /// [`WatchState::latch_fold`] — a no-op unless `Active(PreFire)`, since `Idle` / `Pending` /
    /// post-fire have no pre-fire consequence to override; the window still stands for the next
    /// burst's birth consult.
    ///
    /// **Last-writer-wins, idempotent latch.** A re-arm overwrites the window wholesale and re-drives
    /// the set-only latch; a burst born under the prior window stays latched and folds per the
    /// *current* window's mode at fold time ([`Self::note_absorb_fold`] reads the live mode). A
    /// dynamic watch holds no window: one handed here is a breach, loud in a debug build.
    pub(crate) fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        match &mut self.reaction {
            Reaction::Spawn { state, .. } => {
                state.arm_absorb(expiry, mode);
                self.state.latch_fold();
            }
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

    /// Borrow the armed window **iff it is live** at `now` (`now < expiry`): both the burst-birth
    /// consult ([`Self::is_absorb_window_live`]) and the `show` projection derive from this. A
    /// dynamic watch, which runs nothing, holds none, so its bursts are born under none.
    #[must_use]
    pub(crate) fn absorb_window_if_live(&self, now: Instant) -> Option<&AbsorbWindow> {
        match &self.reaction {
            Reaction::Spawn { state, .. } => state.absorb_window_if_live(now),
            Reaction::Mint { .. } => None,
        }
    }

    /// The burst-birth consult: `true` iff a window is live at `now` — the boolean projection of
    /// [`Self::absorb_window_if_live`]. The single read that freezes `PreFireBurst::fold_latched`
    /// at construction.
    #[must_use]
    pub(crate) fn is_absorb_window_live(&self, now: Instant) -> bool {
        self.absorb_window_if_live(now).is_some()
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

    /// Take the live view, leaving the baseline untouched.
    pub(crate) fn take_view(&mut self) -> Option<TreeSnapshot> {
        match &mut self.classification {
            AnchorClassification::Dir { view } => view.take().map(TreeSnapshot::Dir),
            AnchorClassification::File { view } => view.take().map(TreeSnapshot::File),
            AnchorClassification::Unclassified => None,
        }
    }

    /// What is kept of the watch as it leaves under its number `id`: the run it awaits, at its anchor
    /// and as the kind it holds of it, said as the watch was. Nothing where it awaits none. Its arms
    /// are [`WatchState::outstanding`]'s, which the removal's line reads before this keeps the run.
    pub(super) fn into_orphan_run(self, id: WatchId) -> Option<OrphanRun> {
        // A watch that awaits a run holds its anchor, so it has a kind; a directory is the side that
        // holds, a `pattern` passing what it would refuse as a file.
        let kind = self.kind().unwrap_or(ResourceKind::Dir);
        match self.state {
            WatchState::Active(ActiveBurst::PostFire(burst)) => match burst.phase {
                PostFirePhase::Awaiting(run) => {
                    // Its name moved, where a line's reference clones it ([`Self::reference`]).
                    let watch =
                        WatchRef { name: self.name, id, minted_by: self.reaction.minted_by() };
                    Some(OrphanRun { watch, anchor: self.anchor, kind, run })
                }
                PostFirePhase::Rebasing { .. } => None,
            },
            WatchState::Active(ActiveBurst::PreFire(_))
            | WatchState::Idle
            | WatchState::Pending(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnchorClassification, Baseline, ClassSet, DescentFinding, DescentState, MintNarration,
        Reaction, SpawnState, Watch, WatchOrigin, WatchState,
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
        let _ = watch.materialize_anchor(kind);
        watch
    }

    /// A watch is founded holding no anchor, having come to rest on nothing and standing nowhere.
    #[test]
    fn a_new_watch_holds_no_anchor() {
        let resource = ResourceId::default();
        let watch = founded(resource);
        assert!(!watch.state().holds_anchor());
        assert_eq!(watch.state().finding(), None);
        assert_eq!((watch.kind(), watch.prefix()), (None, None));
        assert_eq!(watch.baseline(), &Baseline::Unset);
        assert!(!watch.has_view());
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

    fn empty_dir_snapshot() -> Arc<DirSnapshot> {
        Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
            BTreeMap::new(),
        ))
    }

    fn empty_leaf_entry() -> LeafEntry {
        LeafEntry::synthetic(EntryKind::File, 0, UNIX_EPOCH, FsIdentity::synthetic(0, 0))
    }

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
        let first = listing([("a", file(1, 10))]);
        watch.install_view_dir(Arc::clone(&first));
        assert_eq!(watch.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&first))));
        assert!(!watch.differs());

        let second = listing([("a", file(2, 10))]);
        watch.install_view_dir(Arc::clone(&second));
        assert_eq!(
            watch.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(first)),
            "a view stands"
        );
        assert!(watch.differs());

        watch.rebase_baseline();
        assert_eq!(watch.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(second)));
        assert!(!watch.differs());
    }

    /// `watch` holding a post-fire burst whose run failed `failed`.
    fn run_failed(watch: &mut Watch, failed: PathScope) {
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        burst.failed = failed;
        watch.transition_state(WatchState::Active(ActiveBurst::PostFire(Box::new(burst))));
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
        watch.install_view_dir(listing(leaf(1, 10), leaf(1, 11)));
        watch.install_view_dir(listing(leaf(2, 10), leaf(2, 11)));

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
        watch.install_view_file(leaf(1));
        watch.install_view_file(leaf(2));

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
    /// A baseline that is a tree stands through an appearance.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.note_appeared();
        assert_eq!(watch.baseline(), &Baseline::Absent);
        watch.install_view_dir(listing([("a", file(1, 10)), ("b", file(1, 11))]));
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

        watch.note_appeared();
        assert!(matches!(watch.baseline(), Baseline::Snapshot(_)), "a tree stands");
    }

    // -----------------------------------------------------------------------
    // install_view_dir / install_view_file
    // -----------------------------------------------------------------------

    #[test]
    fn install_view_dir_sets_a_directory_anchors_view() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        assert!(!watch.has_view(), "held, and not read yet");

        watch.install_view_dir(empty_dir_snapshot());

        assert_eq!(watch.kind(), Some(ResourceKind::Dir));
        assert!(watch.view_dir().is_some(), "Dir view borrowable");
        assert!(matches!(watch.view(), Some(TreeSnapshot::Dir(_))));
    }

    #[test]
    fn install_view_file_sets_a_file_anchors_view() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::File);

        watch.install_view_file(empty_leaf_entry());

        assert_eq!(watch.kind(), Some(ResourceKind::File));
        assert!(matches!(watch.view(), Some(TreeSnapshot::File(_))));
        assert!(watch.view_dir().is_none(), "File has no Dir borrow");
    }

    /// Cross-arm misuse: a `Dir` view on a watch that holds a file anchor panics in debug builds.
    /// Production paths never reach this branch — the certifier's inline kind guard catches the
    /// routing breach at the verdict floor first.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_dir: a Dir view on a watch that holds no directory")]
    fn install_view_dir_panics_on_a_file_anchor_in_debug() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::File);
        watch.install_view_dir(empty_dir_snapshot());
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_file: a File view on a watch that holds no file")]
    fn install_view_file_panics_on_a_directory_anchor_in_debug() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.install_view_file(empty_leaf_entry());
    }

    // -----------------------------------------------------------------------
    // WatchState projections: timer_token / is_draining / the read in flight
    // -----------------------------------------------------------------------

    use super::{AbsorbMode, AbsorbWindow};
    use crate::model::burst::{
        ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PostFireBurst,
        PostFirePhase, PreFireBurst, PreFirePhase, Reach, Residual, TimerKind, WindowOpening,
    };
    use crate::testkit::{awaiting, batching_burst, held, path_set, rebasing, run, timer};
    use specter_core::{
        CorrelationId, EffectOutcome, ProbeCorrelation, ProofObligation, WindowTrigger,
    };
    use std::num::NonZeroU32;
    use std::path::Path;

    /// `WatchState::Idle` owns no timers.
    #[test]
    fn watch_state_timer_token_idle_returns_none_for_every_kind() {
        let state = WatchState::Idle;
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `WatchState::Pending` owns no timers: a watch without its anchor waits for news.
    #[test]
    fn watch_state_timer_token_pending_returns_none_for_every_kind() {
        let state = pending();
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `WatchState::Active` delegates to the held `ActiveBurst`.
    #[test]
    fn watch_state_timer_token_active_delegates_to_burst() {
        let state = WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst(
            timer(11),
            timer(12),
        ))));
        assert_eq!(state.timer_token(TimerKind::Settle), Some(timer(11)));
        assert_eq!(state.timer_token(TimerKind::BurstDeadline), Some(timer(12)));
    }

    /// `is_draining` is true exactly on `Active(PreFire(Draining))`.
    #[test]
    fn is_draining_is_true_only_on_active_pre_fire_draining() {
        // Active PreFire Draining — true.
        let draining = WatchState::Active(ActiveBurst::PreFire(Box::new(PreFireBurst {
            phase: PreFirePhase::Draining,
            ..batching_burst(timer(1), timer(1))
        })));
        assert!(draining.is_draining());

        // Every other shape — false.
        for state in [
            WatchState::Idle,
            pending(),
            WatchState::Active(ActiveBurst::PreFire(Box::new(PreFireBurst {
                phase: PreFirePhase::Verifying {
                    reach: Reach::Close,
                    slot: ProbeSlot::default(),
                    root: EntryPath::BASE,
                    covers: EntryNotes::default(),
                    obligation: ProofObligation::WholeSubtree,
                    sent: Instant::now(),
                },
                ..batching_burst(timer(1), timer(1))
            }))),
            WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2))))),
            WatchState::Active(ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                PostFirePhase::Awaiting(run(1, 1)),
                Residual::default(),
            )))),
            WatchState::Active(ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                rebasing(),
                Residual::default(),
            )))),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
    }

    /// [`Watch::holds_ancestors`], an arm a row: a burst past its fire holds, whatever it is; one
    /// before its fire holds where something asked it for quiet, but for one born to fold and a
    /// pattern's; a watch at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let resource = ResourceId::default();
        let subtree = || at_rest(resource, ResourceKind::Dir);
        let chain = || {
            let mut watch = Watch::requested(resource, &discovery_request("disc", "/srv/*/log"));
            let _ = watch.materialize_anchor(ResourceKind::Dir);
            watch
        };
        let asked = || PreFireBurst {
            opened: Some(WindowOpening {
                at: Instant::now(),
                by: WindowTrigger::Event,
                path: None,
            }),
            ..batching_burst(timer(1), timer(2))
        };
        let folding = || {
            let mut burst = asked();
            burst.latch_fold();
            burst
        };
        let pre_fire =
            |burst: PreFireBurst| WatchState::Active(ActiveBurst::PreFire(Box::new(burst)));
        let holds = |mut watch: Watch, state| {
            watch.transition_state(state);
            watch.holds_ancestors()
        };

        assert!(holds(subtree(), awaiting(run(1, 1))), "a run in flight holds");
        assert!(holds(subtree(), pre_fire(asked())), "a burst asked for quiet holds");
        assert!(
            !holds(subtree(), pre_fire(batching_burst(timer(1), timer(2)))),
            "a cold one does not"
        );
        assert!(!holds(subtree(), pre_fire(folding())), "a burst born to fold runs nothing");
        assert!(!holds(chain(), pre_fire(asked())), "a pattern's burst runs no command");
        assert!(!subtree().holds_ancestors(), "a watch at rest holds no one");
    }

    /// `probe_correlation` projects the slot of the phase that sent a read; `take_probe` consumes
    /// it once and idles it. Both are total over the state space: a watch at rest, one without its
    /// anchor and a resting burst hold no slot.
    #[test]
    fn probe_correlation_and_take_probe_track_the_slot_of_the_phase_that_reads() {
        let correlation = ProbeCorrelation::from(42);
        let mut reading = WatchState::Active(ActiveBurst::PreFire(Box::new(PreFireBurst {
            phase: PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::armed(correlation),
                root: EntryPath::BASE,
                covers: EntryNotes::default(),
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            ..batching_burst(timer(1), timer(1))
        })));
        assert_eq!(reading.probe_correlation(), Some(correlation));

        // take_probe consumes exactly once and idles the slot.
        assert_eq!(reading.take_probe(), Some(correlation));
        assert_eq!(reading.probe_correlation(), None, "slot idled after take");
        assert_eq!(reading.take_probe(), None, "second take is a None no-op");

        for mut state in [WatchState::Idle, pending(), active_pre_fire()] {
            assert_eq!(state.probe_correlation(), None, "{state:?}");
            assert_eq!(state.take_probe(), None, "{state:?}");
        }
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

        let _ = watch.materialize_anchor(ResourceKind::Dir);
        assert!(!watch.wait_on(DescentFinding::Refused(name)), "it holds its anchor");
        assert_eq!(watch.state().finding(), None);
    }

    /// A watch without its anchor reads `parked` where it rests on a refusal, a lookup's or a
    /// watch's, and `pending` where it waits for a name, or has not come to rest.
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
    // State-machine setter / accessor API (materialize_anchor, discard_anchor, transition_state,
    // burst projections, read accessors, delegators, take_view)
    // -----------------------------------------------------------------------

    fn pending() -> WatchState {
        WatchState::Pending(DescentState::new(DescentWitness::Unobserved))
    }

    fn active_pre_fire() -> WatchState {
        WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))))
    }

    fn active_post_fire() -> WatchState {
        WatchState::Active(ActiveBurst::PostFire(Box::new(PostFireBurst::new(
            rebasing(),
            Residual::default(),
        ))))
    }

    /// `Watch` delegates through the state machine: `Unawaited` for every non-Awaiting state, the
    /// run's verdict on `Active(Awaiting)`.
    #[test]
    fn note_effect_completion_delegates_through_watch() {
        let correlation = CorrelationId::from;
        let resource = ResourceId::default();
        let mut watch = founded(resource);
        let outcome = EffectOutcome::Ok;

        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);
        watch.transition_state(active_pre_fire());
        assert_eq!(watch.note_effect_completion(correlation(1), outcome), AwaitVerdict::Unawaited);

        watch.transition_state(awaiting(run(1, 2)));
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
        PostFireBurst::new(rebasing(), residual)
    }

    /// The standing-obligation park edge parks what the live burst owes a read, unioned onto what
    /// is parked: pre-fire, what it was told, what a walk in flight covers and what it owes, taken
    /// from it; post-fire, what its run absorbed, taken, its residual staying for the burst it
    /// restarts. The drain ([`Watch::take_standing_obligation`]) empties it. Engine integration
    /// covers the terminal routing; this pins the cat-(b) cascade's own contract.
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
            ..batching_burst(timer(2), timer(2))
        };
        burst.named.note(EntryNote::Gone(at("/w/d/x")));
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        watch.transition_state(WatchState::Active(ActiveBurst::PreFire(Box::new(burst))));
        watch.park_burst_evidence();
        let parked = watch.pre_fire_burst().expect("still PreFire");
        assert!(parked.named.is_empty() && parked.owed.is_empty(), "the park empties the burst");

        // A second pre-fire park unions onto the first.
        let mut told = batching_burst(timer(1), timer(2));
        told.named.note(EntryNote::File(at("/w/c4")));
        watch.transition_state(WatchState::Active(ActiveBurst::PreFire(Box::new(told))));
        watch.park_burst_evidence();
        let drained = watch.take_standing_obligation();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c0"), Path::new("/w/c3"), Path::new("/w/c4"), Path::new("/w/d"),
            ]),
            "consecutive parks union: {drained:?}",
        );
        assert!(
            watch.take_standing_obligation().is_empty(),
            "the drain empties the standing obligation",
        );

        // Post-fire: what the run absorbed, beside what is parked already; the residual stays.
        let mut owing = batching_burst(timer(1), timer(2));
        owing.owed = PathScope::Paths(path_set(&["/w/c5"]));
        watch.transition_state(WatchState::Active(ActiveBurst::PreFire(Box::new(owing))));
        watch.park_burst_evidence();
        let mut residual = EntryNotes::default();
        residual.note(EntryNote::File(at("/w/c2")));
        let mut burst = rebasing_post(residual);
        burst.absorb(&EntryNote::File(at("/w/c6")));
        watch.transition_state(WatchState::Active(ActiveBurst::PostFire(Box::new(burst))));
        watch.park_burst_evidence();
        assert!(
            watch
                .post_fire_burst()
                .is_some_and(|burst| burst.absorbed.is_empty() && !burst.residual.is_empty()),
            "what the run absorbed is taken; the residual stays for the burst a rebase restarts",
        );
        let drained = watch.take_standing_obligation();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c5"), Path::new("/w/c6"),
            ]),
            "a rebase that could not read parks what its run absorbed: {drained:?}",
        );
    }

    /// A park on a non-Active state takes nothing — there is no burst, hence no evidence carrier;
    /// the empty take is absorbed as a no-op.
    #[test]
    fn park_burst_evidence_on_non_active_state_parks_nothing() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.park_burst_evidence();
        assert!(watch.take_standing_obligation().is_empty(), "Idle parks nothing");
    }

    // -----------------------------------------------------------------------
    // absorb window + fold-latch cascade
    // -----------------------------------------------------------------------

    /// `latch_fold` is a set-only monotone latch that reaches its target only through
    /// `Active(PreFire)`; `is_fold_latched` reads it back. The cascade is asymmetric by construction:
    /// `PostFire` has no latch (no-op), and `Idle` / `Pending` have no in-flight burst to override
    /// (no-op). An unlatched `Active(PreFire)` reads `false` — the latch is the only thing that flips
    /// it.
    #[test]
    fn latch_fold_cascade_reaches_only_active_pre_fire() {
        // Active(PreFire): latch flips the read.
        let mut pre_fire =
            WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))));
        assert!(!pre_fire.is_fold_latched(), "fresh PreFire reads unlatched");
        pre_fire.latch_fold();
        assert!(pre_fire.is_fold_latched(), "latch flips the PreFire read");

        // Active(PostFire): no latch field — latch is a no-op.
        let mut post_fire = WatchState::Active(ActiveBurst::PostFire(Box::new(rebasing_post(
            EntryNotes::default(),
        ))));
        post_fire.latch_fold();
        assert!(!post_fire.is_fold_latched(), "PostFire has no latch — the cascade no-ops");

        // Idle / Pending: no in-flight burst — latch is a no-op.
        for mut state in [WatchState::Idle, pending()] {
            state.latch_fold();
            assert!(
                !state.is_fold_latched(),
                "no in-flight pre-fire burst ⇒ latch no-ops, read stays false",
            );
        }
    }

    /// `arm_absorb` is set-plus-retro-latch in one operation: it sets the window unconditionally
    /// AND drives the latch cascade. On `Active(PreFire)` the in-flight burst retro-latches; on a
    /// state with no in-flight pre-fire burst (`Idle`) the window still stands for the next burst's
    /// birth consult but nothing latches. Re-arm is last-writer-wins over the whole window (mode
    /// AND expiry).
    #[test]
    fn arm_absorb_sets_window_and_retro_latches_active_pre_fire() {
        let resource = ResourceId::default();
        let base = std::time::Instant::now();

        // (i) Active(PreFire): window set AND in-flight burst retro-latched.
        let mut active = at_rest(resource, ResourceKind::Dir);
        active.transition_state(active_pre_fire());
        assert!(!active.state().is_fold_latched(), "unlatched before arm");
        active.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        assert_eq!(
            active.absorb_window_if_live(base),
            Some(&AbsorbWindow { expiry: base + SETTLE, mode: AbsorbMode::ConsumeOnFirst }),
        );
        assert!(active.state().is_fold_latched(), "arm retro-latches the in-flight PreFire burst");

        // (ii) Idle: window stands for the next birth, nothing latches.
        let mut idle = at_rest(resource, ResourceKind::Dir);
        idle.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(idle.absorb_window_if_live(base).is_some(), "window armed on Idle");
        assert!(
            !idle.state().is_fold_latched(),
            "Idle has no in-flight burst — nothing retro-latches",
        );

        // (iii) Re-arm: last-writer-wins over mode AND expiry.
        let mut rearmed = at_rest(resource, ResourceKind::Dir);
        rearmed.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        rearmed.arm_absorb(base + MAX_SETTLE, AbsorbMode::PersistUntil);
        assert_eq!(
            rearmed.absorb_window_if_live(base),
            Some(&AbsorbWindow { expiry: base + MAX_SETTLE, mode: AbsorbMode::PersistUntil }),
            "re-arm overwrites the window wholesale",
        );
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
        watch.transition_state(active_pre_fire());
        watch.note_suppressed();
        assert_eq!(
            spawn_state(&watch).suppressed_count(),
            0,
            "nothing asked a cold read for quiet"
        );

        let asked = crate::model::burst::WindowOpening {
            at: Instant::now(),
            by: specter_core::WindowTrigger::Event,
            path: None,
        };
        watch.pre_fire_burst_mut().expect("a pre-fire burst").opened = Some(asked);
        watch.note_suppressed();
        assert_eq!(spawn_state(&watch).suppressed_count(), 1, "an event asked");
    }

    /// `is_absorb_window_live` live-gates on `now < expiry`: `None` is never live; an armed window
    /// is live strictly before its expiry and inert at-or-after it (lazy expiry — the read never
    /// clears the window).
    #[test]
    fn is_absorb_window_live_gates_on_expiry() {
        let resource = ResourceId::default();
        let base = std::time::Instant::now();

        let mut watch = at_rest(resource, ResourceKind::Dir);
        assert!(!watch.is_absorb_window_live(base), "no window armed ⇒ never live");

        watch.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(watch.is_absorb_window_live(base), "before expiry ⇒ live");
        assert!(
            !watch.is_absorb_window_live(base + SETTLE),
            "at expiry ⇒ inert (now < expiry is strict)"
        );
        assert!(!watch.is_absorb_window_live(base + SETTLE + SETTLE), "beyond expiry ⇒ inert");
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

    #[test]
    fn read_accessors_project_the_sum() {
        let resource = ResourceId::default();
        let mut watch = founded(resource);

        // Founded: Unclassified — every anchor projection empty.
        assert_eq!(watch.kind(), None);
        assert_eq!(watch.baseline(), &Baseline::Unset);
        assert!(watch.view().is_none());
        assert!(!watch.has_view());
        assert!(watch.view_dir().is_none());
        assert!(watch.baseline_dir().is_none());

        // Held, then a first view: Dir, the baseline pinned to it.
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        watch.install_view_dir(empty_dir_snapshot());

        assert_eq!(watch.kind(), Some(ResourceKind::Dir));
        assert!(matches!(watch.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))));
        assert!(matches!(watch.view(), Some(TreeSnapshot::Dir(_))));
        assert!(watch.has_view());
        assert!(watch.view_dir().is_some(), "Dir view borrowable");
        assert!(watch.baseline_dir().is_some(), "Dir baseline borrowable");
    }

    #[test]
    fn transition_state_replaces_and_returns_prior() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);

        let prior = watch.transition_state(active_pre_fire());
        assert!(matches!(prior, WatchState::Idle));
        assert!(matches!(watch.state(), WatchState::Active(_)));

        let prior = watch.transition_state(WatchState::Idle);
        assert!(matches!(prior, WatchState::Active(_)));
        assert!(matches!(watch.state(), WatchState::Idle));
    }

    /// An anchor's loss takes its kind and view and leaves the baseline and the prefix, whatever
    /// kind of object takes the name again: the watch has come to rest on nothing, the return is
    /// measured against the baseline, and a view over it is no first read.
    #[test]
    fn the_baseline_and_the_prefix_outlive_the_anchors_loss() {
        let mut tree = Tree::default();
        let dir = tree.ensure_root();
        let resource = tree.ensure_child(dir, "a").expect("a live /");
        let mut watch = at_rest(resource, ResourceKind::Dir);
        watch.replace_prefix(dir);
        let held = listing([("a", file(1, 10))]);
        watch.install_view_dir(Arc::clone(&held));
        let kept = Baseline::Snapshot(TreeSnapshot::Dir(held));

        let _ = watch.take_view();
        watch.discard_anchor(DescentWitness::Appeared);
        assert!(!watch.state().holds_anchor());
        assert_eq!((watch.kind(), watch.has_view()), (None, false));
        assert_eq!(watch.state().finding(), None, "it has come to rest on nothing");
        assert_eq!(watch.prefix(), Some(dir), "it stands where it stood");
        assert_eq!(watch.baseline(), &kept, "the loss leaves the baseline");

        let ended = watch.materialize_anchor(ResourceKind::File).expect("it held no anchor");
        assert_eq!(ended.witness(), DescentWitness::Appeared, "as its loss saw its path");
        watch.install_view_file(empty_leaf_entry());
        assert_eq!(watch.baseline(), &kept, "the return is no first read");
        assert!(watch.differs());
        let diff = watch.net_diff();
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!((deleted, created), (vec!["a"], vec![""]));
    }

    /// Holding the anchor ends the wait: the watch rests classified by the kind it is handed, a
    /// file's or a directory's, with no view yet, and what the watch had come to rest on and seen
    /// of its path is handed back.
    #[test]
    fn materialize_anchor_classifies_and_hands_back_what_the_watch_met() {
        let resource = ResourceId::default();
        let met = DescentFinding::Absent(resource);
        for kind in [ResourceKind::Dir, ResourceKind::File] {
            let mut watch = founded(resource);
            let _ = watch.wait_on(met);
            watch.note_incomplete();

            let ended = watch.materialize_anchor(kind).expect("it held no anchor");

            assert_eq!((ended.finding(), ended.witness()), (Some(met), DescentWitness::Appeared));
            assert!(matches!(watch.state(), WatchState::Idle));
            assert_eq!(watch.kind(), Some(kind));
            assert!(!watch.has_view(), "held, not yet read");
            assert_eq!(watch.baseline(), &Baseline::Unset);
            watch.note_incomplete();
            assert!(matches!(watch.state(), WatchState::Idle), "nothing where it holds one");
        }
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "the watch holds its anchor already")]
    fn materialize_anchor_panics_where_the_anchor_is_held() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        let _ = watch.materialize_anchor(ResourceKind::Dir);
    }

    /// `ResourceKind::Unknown` is defensively dead: a look, a listing and a stat each say a file or
    /// a directory, and a debug build trips the `debug_assert!`.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "a look, a listing and a stat say a kind")]
    fn materialize_anchor_unknown_kind_is_defensively_dead() {
        let resource = ResourceId::default();
        let mut watch = founded(resource);
        let _ = watch.materialize_anchor(ResourceKind::Unknown);
    }

    /// A burst is ended by its own edge, never by the anchor's discard: a watch in one is a breach,
    /// loud in a debug build, and in a release one it keeps its burst and the kind it holds.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "discard_anchor: its burst ended and its view taken first")
    )]
    fn discard_anchor_on_a_watch_in_a_burst_is_loud_in_debug_and_leaves_it() {
        let mut watch = at_rest(ResourceId::default(), ResourceKind::Dir);
        watch.transition_state(active_pre_fire());
        watch.discard_anchor(DescentWitness::Appeared);
        assert!(matches!(watch.state(), WatchState::Active(_)), "the burst stands");
        assert_eq!(watch.kind(), Some(ResourceKind::Dir), "and the kind it holds");
    }

    #[test]
    fn pre_fire_burst_mut_some_only_on_pre_fire_and_mutation_persists() {
        let resource = ResourceId::default();
        let mut watch = founded(resource);

        assert!(watch.pre_fire_burst_mut().is_none(), "Pending has no pre-fire");
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        assert!(watch.pre_fire_burst_mut().is_none(), "Idle has no pre-fire");
        watch.transition_state(active_post_fire());
        assert!(watch.pre_fire_burst_mut().is_none(), "PostFire has no pre-fire");

        watch.transition_state(active_pre_fire());
        let burst = watch.pre_fire_burst_mut().expect("PreFire carries the payload");
        burst.deadline = Deadline::Reached;
        assert_eq!(
            watch.pre_fire_burst_mut().expect("still PreFire").deadline,
            Deadline::Reached,
            "mutation through the projection persists",
        );
    }

    #[test]
    fn post_fire_burst_mut_some_only_on_post_fire_and_mutation_persists() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);

        assert!(watch.post_fire_burst_mut().is_none(), "Idle has no post-fire");
        watch.transition_state(active_pre_fire());
        assert!(watch.post_fire_burst_mut().is_none(), "PreFire has no post-fire");

        watch.transition_state(active_post_fire());
        let burst = watch.post_fire_burst_mut().expect("PostFire carries the payload");
        burst.residual.named.note(EntryNote::File(Arc::from(Path::new("/w/anchor"))));
        assert_eq!(
            held(&watch.post_fire_burst_mut().expect("still PostFire").residual.named.files),
            [Path::new("/w/anchor")],
            "mutation through the projection persists",
        );
    }

    /// [`Watch::take_probe`] delegates to [`WatchState::take_probe`]: taking the slot of the read
    /// after a run idles it, the take being the linear consume, so the slot is never dropped armed.
    #[test]
    fn take_probe_takes_the_read_after_a_run_once() {
        let resource = ResourceId::default();
        let mut watch = at_rest(resource, ResourceKind::Dir);
        let correlation = ProbeCorrelation::from(7);
        watch.transition_state(WatchState::Active(ActiveBurst::PostFire(Box::new(
            PostFireBurst::new(
                PostFirePhase::Rebasing {
                    slot: ProbeSlot::armed(correlation),
                    root: EntryPath::BASE,
                    obligation: ProofObligation::WholeSubtree,
                    sent: Instant::now(),
                },
                Residual::default(),
            ),
        ))));
        assert_eq!(watch.take_probe(), Some(correlation));
        assert_eq!(watch.take_probe(), None, "delegate idled the slot");
    }

    #[test]
    fn take_view_takes_leaves_the_baseline_and_is_idempotent() {
        let resource = ResourceId::default();
        let mut classified = at_rest(resource, ResourceKind::Dir);
        classified.install_view_dir(empty_dir_snapshot());
        let baseline = classified.baseline().clone();

        let taken = classified.take_view();
        assert!(matches!(taken, Some(TreeSnapshot::Dir(_))));
        assert!(!classified.has_view(), "take leaves the view None");
        assert_eq!(classified.baseline(), &baseline, "take_view does not disturb the baseline");
        assert!(classified.take_view().is_none(), "second take is idempotent");

        // Unclassified short-circuits to None.
        let mut unclassified = founded(resource);
        assert!(unclassified.take_view().is_none(), "Unclassified has no view");
    }

    /// Guarded random walk over the public anchor mutators, asserting after every op that the
    /// projection surface stays consistent with the underlying sum, that a view implies a baseline,
    /// and that a watch is classified exactly while it holds its anchor. The snapshot-shape invariant
    /// is *structural* (no representable `AnchorClassification` violates it) — these assertions are
    /// the defense-in-depth tripwire that would catch a future flat-field regression or a projection
    /// bug. Guards respect each mutator's documented precondition so a step trips the consistency
    /// check, never a precondition `debug_assert!`. Deterministic xorshift64 PRNG, seed pinned in
    /// the fn name; 16 fresh watches.
    #[test]
    fn anchor_projection_consistent_under_random_api_walk_seed_0x5eed_f00d() {
        struct XorShift64(u64);
        impl XorShift64 {
            fn next_u64(&mut self) -> u64 {
                let mut state = self.0;
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                self.0 = state;
                state
            }
            fn below(&mut self, bound: u64) -> u64 {
                self.next_u64() % bound
            }
        }

        fn is_dir(snapshot: &TreeSnapshot) -> bool {
            matches!(snapshot, TreeSnapshot::Dir(_))
        }

        // Every public projection must agree with the underlying sum, and a view implies a baseline.
        fn assert_invariants(watch: &Watch, op: &str) {
            let view = watch.view();
            if let (Some(kind), Some(snapshot)) = (watch.kind(), &view) {
                assert_eq!(
                    matches!(kind, ResourceKind::Dir),
                    is_dir(snapshot),
                    "kind/view variant after {op}",
                );
            }
            assert_eq!(
                watch.has_view(),
                view.is_some(),
                "has_view disagrees with view() after {op}"
            );
            assert_eq!(
                watch.view_dir().is_some(),
                matches!(&view, Some(TreeSnapshot::Dir(_))),
                "view_dir disagrees with view() after {op}",
            );
            assert_eq!(
                watch.baseline_dir().is_some(),
                matches!(watch.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))),
                "baseline_dir disagrees with baseline() after {op}",
            );
            assert!(
                !(watch.has_view() && matches!(watch.baseline(), Baseline::Unset)),
                "a view with no baseline after {op}",
            );
            if matches!(watch.classification, AnchorClassification::Unclassified) {
                assert_eq!(watch.kind(), None, "Unclassified ⇒ kind None after {op}");
                assert!(view.is_none(), "Unclassified ⇒ no view after {op}");
            }
            assert_eq!(
                watch.kind().is_some(),
                watch.state().holds_anchor(),
                "classified exactly while it holds its anchor, after {op}",
            );
        }

        let mut master = XorShift64(0x5EED_F00D_D1CE_C0DE);
        let resource = ResourceId::default();

        for _ in 0..16 {
            let mut watch = founded(resource);
            let mut generator = XorShift64(master.next_u64() | 1);
            assert_invariants(&watch, "construction");

            for _ in 0..512 {
                // Ops 0..=5 are the six anchor mutators (install_dir / install_file / discard /
                // materialize / rebase / take_view); ops 6..=8 move a watch that holds its anchor
                // between rest and its burst.
                let holds = watch.state().holds_anchor();
                match generator.below(9) {
                    0 => {
                        // Precondition: it holds a directory anchor.
                        if watch.kind() == Some(ResourceKind::Dir) {
                            watch.install_view_dir(empty_dir_snapshot());
                            assert_invariants(&watch, "install_view_dir");
                        }
                    }
                    1 => {
                        if watch.kind() == Some(ResourceKind::File) {
                            watch.install_view_file(empty_leaf_entry());
                            assert_invariants(&watch, "install_view_file");
                        }
                    }
                    2 => {
                        // Precondition: at rest, its view taken.
                        if matches!(watch.state(), WatchState::Idle) {
                            let _ = watch.take_view();
                            watch.discard_anchor(DescentWitness::Appeared);
                            assert_invariants(&watch, "discard_anchor");
                        }
                    }
                    3 => {
                        // Precondition: it holds no anchor.
                        if !holds {
                            let kind = if generator.below(2) == 0 {
                                ResourceKind::Dir
                            } else {
                                ResourceKind::File
                            };
                            let _ = watch.materialize_anchor(kind);
                            assert_invariants(&watch, "materialize_anchor");
                        }
                    }
                    4 => {
                        // Precondition: a live view to settle.
                        if watch.has_view() {
                            watch.rebase_baseline();
                            assert_invariants(&watch, "rebase_baseline");
                        }
                    }
                    5 => {
                        // Total across the sum, no precondition: Unclassified ⇒ no-op `None`;
                        // File/Dir ⇒ takes the view, leaving the baseline untouched.
                        watch.take_view();
                        assert_invariants(&watch, "take_view");
                    }
                    6 if holds => {
                        watch.transition_state(WatchState::Idle);
                        assert_invariants(&watch, "transition_state(Idle)");
                    }
                    7 if holds => {
                        watch.transition_state(active_pre_fire());
                        assert_invariants(&watch, "transition_state(PreFire)");
                    }
                    8 if holds => {
                        watch.transition_state(active_post_fire());
                        assert_invariants(&watch, "transition_state(PostFire)");
                    }
                    _ => {}
                }
            }
        }
    }
}
