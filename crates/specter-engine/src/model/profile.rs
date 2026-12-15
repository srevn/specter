//! `Profile`, `ProfileMap`, and the state machine a Profile runs.
//!
//! `Profile.config_hash` is sealed onto the [`ProfileIdentity`] at its construction (one fold over
//! `(config, max_settle, events)`) and is the lifetime-stable identity of the Profile. A Profile is
//! one per `(resource, config_hash)`, the pair its anchor's slot records ([`Tree::find_profile`]):
//! `ProfileMap::attach` and `ProfileMap::detach` are that record's only writers.

use crate::model::burst::{
    ActiveBurst, AwaitVerdict, PathScope, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    Residual, TimerKind,
};
use crate::model::identity::ProfileIdentity;
use crate::model::snapshot::TreeSnapshot;
use crate::model::tree::Tree;
use compact_str::CompactString;
use slotmap::SlotMap;
use specter_core::{
    AbsorbMode, ClassSet, CorrelationId, DescentWitness, Diff, ProbeCorrelation, ProbeFailure,
    ProfileId, ProfileStateDiscriminant, ResourceId, ResourceKind, ScanConfig, StateLabel,
    Termination, TimerId, UnwatchableKind,
};
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What the Profile does when its burst finishes.
///
/// It means something only while a burst runs, so it rides beside the burst in
/// [`ProfileState::Active`], where no idle Profile can carry one, and holds across every phase of
/// the burst and its fire.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum BurstFinish {
    /// The Profile rests at [`ProfileState::Idle`].
    ReturnToIdle,
    /// The burst's last Sub left while it ran: the burst runs to its end, so the Draining sweep at
    /// its finish runs before the Profile leaves the map, and the Profile is then reaped, unless a
    /// Sub joins first ([`ProfileState::clear_deferred_reap`]). `settle` is the departed Sub's: the
    /// floor the burst's windows open for, with no Sub on the Profile to fold one from.
    Reap { settle: Duration },
}

/// Where should a Profile land when its last Sub detaches?
///
/// Computed by [`ProfileState::detach_lifecycle`] at the moment the last Sub is removed. The two
/// arms encode the only paths that preserve the burst-end drain ordering:
///
/// - [`Self::ReapNow`]: the Profile is [`ProfileState::Idle`] or [`ProfileState::Pending`] — there
///   is no burst to drain, and `reap_profile` runs at once.
/// - [`Self::DeferToBurstEnd`]: the Profile is [`ProfileState::Active`] — a burst is in flight whose
///   burst-end Draining-sweep reconfirm must run before reap. The caller flips [`BurstFinish::Reap`]
///   (via [`ProfileState::mark_deferred_reap`]) so `finish_burst_to_idle` routes through
///   `reap_profile` once the burst converges.
///
/// Declared beside [`ProfileState`] because the classification is a projection over it — the state
/// knows what its last-Sub-detached outcome must be.
#[derive(Debug)]
pub(crate) enum DetachLifecycle {
    /// Profile has no burst — reap synchronously.
    ReapNow,
    /// Profile has an Active burst — mark for reap, drain runs first.
    DeferToBurstEnd,
}

/// Profile state machine: three states, mutually exclusive by construction.
///
/// - `Idle`: it holds its anchor and rests, with no burst and no read in flight.
/// - `Pending(DescentState)`: it holds no anchor. Between steps it rests where its path stopped;
///   inside a step's round it may hold a claim on its anchor that awaits its answer.
/// - `Active(ActiveBurst, BurstFinish)`: it holds its anchor and a burst runs. The second payload
///   is what the Profile does at the burst's end ([`BurstFinish`]): carried here, no Profile at rest
///   holds a reap directive.
///
/// At most one read is in flight a Profile, by representation: its correlation lives in the one
/// [`ProbeSlot`] of the phase that sent it, `Active(PreFire(Verifying))` or
/// `Active(PostFire(Rebasing))`, and a Profile is in one phase. The response handler routes by state,
/// gates on [`Self::probe_correlation`], and consumes by disarming that slot once
/// ([`Self::take_probe`]).
///
/// [`ProbeSlot`]: crate::model::ProbeSlot
#[derive(Debug)]
pub(crate) enum ProfileState {
    Idle,
    /// The watch holds no anchor.
    Pending(DescentState),
    /// A burst runs, with what the Profile does at its end: a burst launches with
    /// [`BurstFinish::ReturnToIdle`], and [`Self::mark_deferred_reap`] flips it where the Profile
    /// loses its last Sub mid-burst.
    Active(ActiveBurst, BurstFinish),
}

impl ProfileState {
    /// Variant-tag projection used by diagnostics that need to name "what state was the Profile
    /// actually in" without copying the payload. The four discriminants line up with the routing
    /// classes burst helpers care about: `Idle` (pre-burst), `Pending` (no anchor), `ActivePreFire`
    /// (batching / verifying / draining), `ActivePostFire` (awaiting / rebasing). The fire transition
    /// (`PreFire → PostFire`) is the only edge that crosses the pre-vs-post-fire discriminator, which
    /// is exactly the same boundary the [`ActiveBurst`] type split enforces.
    ///
    /// [`BurstFinish`] is intentionally collapsed at this projection — zombie and live bursts share
    /// routing class because every burst-helper that consults the discriminant routes identically
    /// for both. Readers that need to distinguish call [`Self::burst_finish`]; readers that need
    /// the *phase* (operator display vs routing) call [`Self::label`].
    #[must_use]
    pub(crate) const fn discriminant(&self) -> ProfileStateDiscriminant {
        match self {
            Self::Idle => ProfileStateDiscriminant::Idle,
            Self::Pending(_) => ProfileStateDiscriminant::Pending,
            Self::Active(ActiveBurst::PreFire(_), _) => ProfileStateDiscriminant::ActivePreFire,
            Self::Active(ActiveBurst::PostFire(_), _) => ProfileStateDiscriminant::ActivePostFire,
        }
    }

    /// Operator-display projection — one [`StateLabel`] per visible phase. Distinct from
    /// [`Self::discriminant`]: the discriminant names the *routing classes* the burst helpers branch
    /// on (collapsing `Batching | Verifying | Draining` to `ActivePreFire` and `Awaiting | Rebasing`
    /// to `ActivePostFire`), whereas this projection names the eight *phases* an operator reads on
    /// `list` and `show` — every leaf of the [`PreFirePhase`] / [`PostFirePhase`] split, plus `Idle`
    /// and the two words of a watch without its anchor ([`DescentState::label`]).
    ///
    /// [`BurstFinish`] is collapsed (a zombie burst displays the same label as a live one — the
    /// directive is operationally irrelevant to the phase name).
    #[must_use]
    pub(crate) const fn label(&self) -> StateLabel {
        match self {
            Self::Idle => StateLabel::Idle,
            Self::Pending(descent) => descent.label(),
            Self::Active(ActiveBurst::PreFire(burst), _) => match &burst.phase {
                PreFirePhase::Batching { .. } => StateLabel::Batching,
                PreFirePhase::Verifying { .. } => StateLabel::Verifying,
                PreFirePhase::Draining => StateLabel::Draining,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &burst.phase {
                PostFirePhase::Awaiting { .. } => StateLabel::Awaiting,
                PostFirePhase::Rebasing { .. } => StateLabel::Rebasing,
            },
        }
    }

    /// Read the burst-finish directive. `Some(_)` only when the Profile is in an Active burst; `None`
    /// for Idle and Pending (where the directive is structurally meaningless).
    #[must_use]
    pub(crate) const fn burst_finish(&self) -> Option<BurstFinish> {
        match self {
            Self::Active(_, finish) => Some(*finish),
            Self::Idle | Self::Pending(_) => None,
        }
    }

    /// Classify the reap path when a Profile's last Sub detaches. Called by `detach_sub` once no
    /// Subs remain on the Profile — the result chooses between immediate `reap_profile` and
    /// deferred-to-burst-end via [`Self::mark_deferred_reap`].
    ///
    /// Lives on [`ProfileState`] because the choice is a pure projection over the variant — the
    /// engine has no other input that influences the decision.
    #[must_use]
    pub(crate) const fn detach_lifecycle(&self) -> DetachLifecycle {
        match self {
            Self::Idle | Self::Pending(_) => DetachLifecycle::ReapNow,
            Self::Active(_, _) => DetachLifecycle::DeferToBurstEnd,
        }
    }

    /// Mark the Active burst its last Sub left, `settle` being that Sub's ([`BurstFinish::Reap`]).
    /// Returns `true` iff the state was [`Self::Active`]: the caller has established that it is (via
    /// [`Self::detach_lifecycle`]), and the `bool` lets it `debug_assert!` against a routing breach.
    #[must_use]
    const fn mark_deferred_reap(&mut self, settle: Duration) -> bool {
        if let Self::Active(_, finish) = self {
            *finish = BurstFinish::Reap { settle };
            true
        } else {
            false
        }
    }

    /// Flip an Active burst's [`BurstFinish`] back from [`BurstFinish::Reap`] to
    /// [`BurstFinish::ReturnToIdle`]: a Sub joined the zombie, whose floor is its Subs' again.
    /// Returns `true` iff a zombie was revived, so a revival alone narrates
    /// [`specter_core::Diagnostic::ReapPendingCancelled`]; a normal join, Idle and Pending are
    /// `false`.
    #[must_use]
    const fn clear_deferred_reap(&mut self) -> bool {
        if let Self::Active(_, finish @ BurstFinish::Reap { .. }) = self {
            *finish = BurstFinish::ReturnToIdle;
            true
        } else {
            false
        }
    }

    /// The live `TimerId` for the requested `kind` slot, or `None` if the state owns no timer of
    /// that kind right now.
    ///
    /// Only [`Self::Active`] Profiles schedule timers — [`Self::Idle`] and [`Self::Pending`] own
    /// none and return `None` for every kind. The `Active` arm delegates to
    /// [`ActiveBurst::timer_token`], which in turn routes to whichever burst-side type
    /// ([`PreFireBurst`] or [`PostFireBurst`]) actually carries the field. Each layer only enumerates
    /// the kinds its data shape can carry, so type-impossible pairs fold to `None` at the leaf
    /// without an explicit wildcard arm.
    ///
    /// Consumed by the engine's `pop_expired` and `on_timer_expired` gates to distinguish a live
    /// timer from a stale heap orphan (cancelled because the Profile's burst was reset between
    /// `schedule` and pop).
    #[must_use]
    pub(crate) const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::Active(burst, _) => burst.timer_token(kind),
            Self::Idle | Self::Pending(_) => None,
        }
    }

    /// Delegate to the active burst's post-fire run; `Idle` / `Pending` own none and fold to
    /// [`AwaitVerdict::Unawaited`]. Same layered, wildcard-free delegation as [`Self::timer_token`].
    #[must_use]
    fn note_effect_completion(
        &mut self, correlation: CorrelationId, failure: Option<(Termination, PathScope)>,
    ) -> AwaitVerdict {
        match self {
            Self::Active(burst, _) => burst.note_effect_completion(correlation, failure),
            Self::Idle | Self::Pending(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Take the live burst's evidence store — the state layer of the park cascade
    /// ([`Profile::park_burst_evidence`]). `Active ⇒` delegate to [`ActiveBurst::take_evidence`];
    /// `Idle | Pending ⇒` an empty take (no burst, no evidence — the "nothing to park" shape).
    /// Wildcard-free, same layered shape as the other burst-carrier delegates.
    #[must_use]
    fn take_burst_evidence(&mut self) -> PathScope {
        match self {
            Self::Active(burst, _) => burst.take_evidence(),
            Self::Idle | Self::Pending(_) => PathScope::default(),
        }
    }

    /// Take what the live burst leaves the burst it restarts — the state layer of the end's cascade
    /// ([`Profile::take_burst_residual`]). `Active ⇒` delegate to [`ActiveBurst::take_residual`];
    /// `Idle | Pending ⇒` an empty take. Wildcard-free, as [`Self::take_burst_evidence`] is.
    #[must_use]
    fn take_burst_residual(&mut self) -> Residual {
        match self {
            Self::Active(burst, _) => burst.take_residual(),
            Self::Idle | Self::Pending(_) => Residual::default(),
        }
    }

    /// Drive the fold latch onto an in-flight pre-fire burst — the state layer of the retro-latch
    /// cascade, the entry [`Profile::arm_absorb`] calls. `Active ⇒` delegate to
    /// [`ActiveBurst::latch_fold`] (itself a PreFire-set / PostFire-no-op); `Idle | Pending ⇒` no-op
    /// — there is no burst whose terminal consequence the window could override, so an arm in those
    /// states only sets the window for the *next* burst's birth consult. Wildcard-free, same layered
    /// shape as [`Self::note_effect_completion`].
    const fn latch_fold(&mut self) {
        match self {
            Self::Active(burst, _) => burst.latch_fold(),
            Self::Idle | Self::Pending(_) => {}
        }
    }

    /// True iff the state is `Active(PreFire(Draining))`. The reconfirm cascade (the `Draining →
    /// Verifying` re-probe) keys off this predicate: at every `finish_burst_to_idle` the engine
    /// sweeps the Draining Profiles and reconfirms each whose covered-descendant query has gone
    /// false. `Idle` and `Pending` are structurally not-Draining; the post-fire arm and the other
    /// pre-fire phases (Batching, Verifying) also return `false`.
    #[must_use]
    pub(crate) const fn is_draining(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Idle | Self::Pending(_) | Self::Active(ActiveBurst::PostFire(_), _) => false,
        }
    }

    /// True iff the state holds a burst past its conclusion: one held in `Draining`, which concluded
    /// and holds its fire back, or one past its fire.
    #[must_use]
    pub(crate) const fn has_concluded(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Active(ActiveBurst::PostFire(_), _) => true,
            Self::Idle | Self::Pending(_) => false,
        }
    }

    /// True iff the live pre-fire burst carries the fold latch — the read side of the cascade, the
    /// engine's verdict-time override consult (`PreFireBurst::fold_latched`). Read via `.state()`,
    /// exactly as [`Self::is_draining`] (no `Profile` delegate — the accessor convention is
    /// `.state().<predicate>()`).
    ///
    /// `Active(PreFire) ⇒` the burst's latch; every other state ⇒ `false`. The latch lives on
    /// [`PreFireBurst`] only, so post-fire folds to `false` structurally — and the sole consult site
    /// (`Engine::conclude`) only ever resolves this on `Active(PreFire(Verifying))`, a probe response
    /// having just arrived. Wildcard-free: a future variant is a compile error, not a silent `false`.
    #[must_use]
    pub(crate) const fn is_fold_latched(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => burst.fold_latched.is_latched(),
            Self::Idle | Self::Pending(_) | Self::Active(ActiveBurst::PostFire(_), _) => false,
        }
    }

    /// Whether the watch holds its anchor: in every state but [`Self::Pending`].
    #[must_use]
    pub(crate) const fn holds_anchor(&self) -> bool {
        match self {
            Self::Idle | Self::Active(_, _) => true,
            Self::Pending(_) => false,
        }
    }

    /// What the watch last came to rest on and has seen of its path, while it holds no anchor: for
    /// the Profile's edges that write it.
    const fn descent_state_mut(&mut self) -> Option<&mut DescentState> {
        match self {
            Self::Pending(descent) => Some(descent),
            Self::Idle | Self::Active(_, _) => None,
        }
    }

    /// What stopped the watch's path where it last came to rest; `None` where it has not, or holds
    /// its anchor.
    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        match self {
            Self::Pending(descent) => descent.finding,
            Self::Idle | Self::Active(_, _) => None,
        }
    }

    /// The correlation of this state's read in flight, or `None` where it holds none. A total
    /// projection over the state space: the two phases that send a read —
    /// `Active(PreFire(Verifying))` and `Active(PostFire(Rebasing))` — answer from their armed slot;
    /// every other state (and a disarmed slot) yields `None`.
    #[must_use]
    pub(crate) const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => match &burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &burst.phase {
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
            Self::Active(ActiveBurst::PreFire(burst), _) => match &mut burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.disarm(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &mut burst.phase {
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
/// The tree the last Ok run finished on, its own writes in, or the tree a pin found. The Profile's,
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
/// covered-descendant watch-claim membership set: [`Profile::take_view`] hands the live `Dir`
/// snapshot to the wholesale-deletion walk that releases every per-descendant contribution. A
/// parallel descendant-id collection would duplicate exactly what the snapshot already encodes (and
/// re-introduce the drift surface this sum removes); the live `Dir` snapshot is the single source
/// of that membership.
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

/// Frozen config identity plus the two caches that are *total functions* of it. Private fields and
/// a sole constructor make "derived once from a frozen identity, never independently writable" a
/// structural property rather than a documented convention. The partition hash is not cached here:
/// the identity arrives already sealed over it ([`ProfileIdentity::config_hash`] is a field read),
/// so a Profile-side mirror would be a second copy of the same key.
///
/// `identity` ([`ProfileIdentity`] = `{config, max_settle, events, hash}`) is the Profile partition
/// key's config half; `exclude_strings` and `has_per_file_fds` are each a pure projection of it,
/// materialised once at [`Self::new`].
#[derive(Debug)]
struct ProfileConfig {
    identity: ProfileIdentity,
    exclude_strings: Arc<[CompactString]>,
    has_per_file_fds: bool,
}

impl ProfileConfig {
    /// Derive both caches from a frozen [`ProfileIdentity`]: `exclude_strings` projects
    /// [`ScanConfig::exclude_globs`](specter_core::ScanConfig::exclude_globs) in the
    /// builder-canonical order (already sorted by source, so no re-sort; the empty slice for shapes
    /// that carry no excludes); `has_per_file_fds` is true iff the event mask carries CONTENT or
    /// METADATA (covered regular files then need their own FDs).
    fn new(identity: ProfileIdentity) -> Self {
        let has_per_file_fds = identity.events().intersects(ClassSet::CONTENT | ClassSet::METADATA);
        let exclude_strings: Arc<[CompactString]> = identity
            .config()
            .exclude_globs()
            .iter()
            .map(|g| CompactString::from(g.source()))
            .collect();
        Self { identity, exclude_strings, has_per_file_fds }
    }
}

/// Operator `absorb` window — the per-Profile record of intent that *outlives* individual bursts (a
/// long replication transfer can outlast many settle windows).
///
/// Plain data: a window past its `expiry` is inert, and lent only while live. No timer backs it —
/// an un-consumed window needs no wake-up to go inert.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AbsorbWindow {
    /// The instant at or past which the window is inert.
    pub expiry: Instant,
    /// Retirement discipline — see [`AbsorbMode`].
    pub mode: AbsorbMode,
}

/// One stability state machine per `(Resource, ProfileIdentity)`, decomposed into single-concern
/// substructures.
///
/// Every concern is module-private, exposing a typed accessor / transition API — the engine writes
/// through `Profile`'s methods, never a field assignment. The substructures that own a cross-field
/// invariant: `ProfileConfig` (frozen identity ⇒ derived caches) and `AnchorClassification` (the
/// kind ⊕ the view). The burst state machine needs no such wrapper: it is the plain module-private
/// [`ProfileState`] field `state`, read via [`Self::state`] and transitioned via
/// [`Self::transition_state`], [`Self::map_state`] and the typed-move accessors — its variants and
/// their payloads (`DescentState`, the `ActiveBurst` split) are themselves the single source of every
/// burst invariant. What releases a `Draining` burst is a *fresh query* ([`Self::holds_ancestors`]
/// over the live tree), not a cached counter. A Sub's runs are counted on the Sub
/// ([`crate::model::FireHistory`]); what a burst decides for every Sub of the Profile — a fold, a
/// conclusion that owed no run — is counted here.
#[derive(Debug)]
pub(crate) struct Profile {
    /// The Tree slot this Profile's stability machine anchors at — the slot axis of the `(resource,
    /// config_hash)` partition key.
    ///
    /// **Write-once** at [`Profile::new`]: re-assigning this would desynchronise the anchor slot's
    /// record of the Profile ([`Tree::find_profile`]) and every reader of [`Self::resource`]. The
    /// invariant is held by encapsulation — module-private with no setter — matching the discipline
    /// on [`Self::config`] (`config_hash` is the other half of the partition key, frozen the same
    /// way).
    resource: ResourceId,
    /// Frozen config identity and its derived caches. Read via [`Self::config`] /
    /// [`Self::config_hash`] / [`Self::exclude_strings`] / [`Self::max_settle`] / [`Self::events`]
    /// / [`Self::has_per_file_fds`]; never independently writable (sole constructor
    /// [`ProfileConfig::new`]).
    config: ProfileConfig,
    /// The anchor's kind and its view as one sum; the discriminant *is* the kind, and "no view while
    /// unclassified" holds by construction. `Resource.kind` is a separate Tree-side parallel cache
    /// the engine never consults for the anchor's own kind in any post-attach path.
    anchor: AnchorClassification,
    /// What the view is measured against; it outlives the anchor's loss, which takes the view.
    /// Written by the installs (a first view pins it), [`Self::note_appeared`] and
    /// [`Self::rebase_baseline`].
    baseline: Baseline,
    /// Burst state machine. Module-private; the variant payloads carry every burst invariant by
    /// construction (the [`ActiveBurst`] split type-bans cross-phase field leaks), so no wrapper or
    /// sidecar counter is needed. Read via [`Self::state`], transitioned via
    /// [`Self::transition_state`] / the typed-move accessors. What releases a `Draining` burst is a
    /// fresh query over the live tree ([`Self::holds_ancestors`]), not cached here.
    state: ProfileState,
    /// The directory of its path its one claim above its anchor stands on
    /// ([`crate::model::ContribKey::Prefix`]): where it waits, or, while it holds its anchor, the
    /// nearest directory above it that bound, by an answer, when it last came to stand. `None` where
    /// its anchor is `/`, and where no directory it would stand on has bound. Written with its
    /// claim's edge on the Tree, by [`Self::replace_prefix`] and [`Self::leave_prefix`]; a claim
    /// under its key on any other slot awaits an answer, inside a step's round alone.
    prefix: Option<ResourceId>,
    /// Operator `absorb` window, or `None` when no fold is armed. The per-Profile *intent* that
    /// drives each burst's per-burst fold latch: a burst consults it once at birth
    /// ([`Self::is_absorb_window_live`]) to freeze [`PreFireBurst::fold_latched`]. Private — the
    /// lazy-expiry invariant lives here, not on the plain-data [`AbsorbWindow`]. Written only by
    /// [`Self::arm_absorb`] (set + retro-latch the in-flight burst) and [`Self::note_absorb_fold`]
    /// (consume-on-first); read live-gated via [`Self::absorb_window_if_live`] (and its boolean
    /// [`Self::is_absorb_window_live`]).
    absorb: Option<AbsorbWindow>,
    /// Count of folds this Profile has absorbed — the per-Profile mirror of per-Sub fire history
    /// ([`crate::model::FireHistory::fire_count`]). A fold is per-Profile *by construction* (every
    /// Sub on a Profile folds together), so the count lives where its identity is and shares the
    /// window's lifetime (both reset when a config-hash change rebuilds the Profile). Bumped by
    /// [`Self::note_absorb_fold`]; read via [`Self::absorb_count`] and projected per-Sub at the
    /// `show` boundary.
    absorb_count: u64,
    /// Count of bursts something asked for quiet that concluded on the baseline, owing no run —
    /// `absorb_count`'s twin, the decision being the Profile's as a fold is. Bumped by
    /// [`Self::note_suppressed`]; read via [`Self::suppressed_count`].
    suppressed_count: u64,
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
}

impl Profile {
    /// Found a Profile at `resource`: it holds no anchor and has not looked for it, having seen
    /// `witness` of its path — nothing, for a watch a request asks, and its listing's word for a
    /// match. No view, a baseline never set, no prefix.
    ///
    /// `identity` ([`ProfileIdentity`] = `{config, max_settle, events, hash}`) is the Profile
    /// partition key's config half, taken by value: it arrives already sealed over its canonical
    /// hash, and `ProfileConfig::new` derives the `exclude_strings` / `has_per_file_fds` projections
    /// from it. There is no path to a Profile with an unset or stale hash.
    #[must_use]
    pub(crate) fn new(
        resource: ResourceId, identity: ProfileIdentity, witness: DescentWitness,
    ) -> Self {
        Self {
            resource,
            config: ProfileConfig::new(identity),
            anchor: AnchorClassification::Unclassified,
            baseline: Baseline::Unset,
            state: ProfileState::Pending(DescentState::new(witness)),
            prefix: None,
            absorb: None,
            absorb_count: 0,
            suppressed_count: 0,
            standing_obligation: PathScope::default(),
        }
    }

    /// Install `snapshot` as the Dir view — the sole writer of a Dir view. A first view, over a
    /// baseline never set ([`Baseline::Unset`]), is the baseline too: what the watch attached over
    /// is never run on.
    ///
    /// A Profile that holds no directory anchor receiving a Dir view is a dispatcher routing breach:
    /// a walk answers the Profile that holds its anchor, and the certifier's kind guard routes
    /// another kind through the anchor's loss before any commit. `debug_assert!` flags a future
    /// bypass, and release builds re-classify rather than construct an illegal pair.
    pub(crate) fn install_view_dir(&mut self, snapshot: Arc<specter_core::DirSnapshot>) {
        debug_assert!(
            matches!(self.anchor, AnchorClassification::Dir { .. }),
            "install_view_dir: a Dir view on a Profile that holds no directory anchor — \
             dispatcher boundary bypassed",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&snapshot)));
        }
        self.anchor = AnchorClassification::Dir { view: Some(snapshot) };
    }

    /// Install `leaf` as the File view — the file twin of [`Self::install_view_dir`], a first view
    /// pinning as the baseline, a Profile that holds no file anchor the dead dispatcher breach.
    pub(crate) fn install_view_file(&mut self, leaf: specter_core::LeafEntry) {
        debug_assert!(
            matches!(self.anchor, AnchorClassification::File { .. }),
            "install_view_file: a File view on a Profile that holds no file anchor — \
             dispatcher boundary bypassed",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::File(leaf.clone()));
        }
        self.anchor = AnchorClassification::File { view: Some(leaf) };
    }

    /// Move the baseline to the view, but for what the live burst keeps of it: a post-fire burst
    /// keeps what its run failed and, at its rebase's answer, every path its residual holds
    /// ([`PostFireBurst::residual`]), each such path keeping the state the baseline holds there,
    /// and the whole subtree kept leaving the baseline as it is; at any other moment — a pin —
    /// nothing is kept. `base` is the anchor's path, which those paths are read under.
    ///
    /// The anchor holds a view wherever it is called, and it is never called on a looping arm: an
    /// anchor's return keeps what it is measured against until a burst concludes.
    pub(crate) fn rebase_baseline(&mut self, base: &Path) {
        let kept = match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => burst.kept(),
            ProfileState::Active(ActiveBurst::PreFire(_), _)
            | ProfileState::Idle
            | ProfileState::Pending(_) => Cow::Owned(PathScope::default()),
        };
        let Some(view) = self.view() else {
            debug_assert!(false, "rebase_baseline: no view to move the baseline to");
            return;
        };
        self.baseline.rebase(view, &kept, base);
    }

    /// The anchor was seen to appear: a baseline never set is absence ([`Baseline::Absent`]), so
    /// all the anchor holds is new. Any other stands: an anchor that returns is measured against
    /// what it left.
    pub(crate) fn note_appeared(&mut self) {
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Absent;
        }
    }

    /// Hold the anchor a look, a listing or its watch's answer found as `kind`: `Pending → Idle`,
    /// classified, with no view yet; the baseline stands. Hands back the state it ends, what the
    /// watch had come to rest on and seen of its path, or `None` where the Profile holds its anchor
    /// already, which it leaves as it is: every caller reaches a `Pending` Profile, so that is a
    /// breach, loud in a debug build. Inverse of [`Self::discard_anchor`].
    pub(crate) fn materialize_anchor(&mut self, kind: ResourceKind) -> Option<DescentState> {
        let Some(descent) = self.map_state(|prior| match prior {
            ProfileState::Pending(descent) => (ProfileState::Idle, Some(descent)),
            held @ (ProfileState::Idle | ProfileState::Active(_, _)) => (held, None),
        }) else {
            debug_assert!(
                false,
                "materialize_anchor: the Profile holds its anchor already ({:?})",
                self.state.discriminant(),
            );
            return None;
        };
        self.anchor = match kind {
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
    /// against, and so does the prefix: the watch stands where it stood. The view goes with the kind,
    /// so its claims are let go first ([`Self::take_view`]). Inverse of [`Self::materialize_anchor`].
    pub(crate) fn discard_anchor(&mut self, witness: DescentWitness) {
        debug_assert!(
            matches!(self.state, ProfileState::Idle) && !self.has_view(),
            "discard_anchor: its burst ended and its view taken first ({:?})",
            self.state.discriminant(),
        );
        self.anchor = AnchorClassification::Unclassified;
        self.state = ProfileState::Pending(DescentState::new(witness));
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
    /// which computes the new state from the consumed prior, is [`Self::map_state`]. The engine moves
    /// a Profile that holds its anchor between rest and its burst through both:
    /// [`Self::materialize_anchor`] and [`Self::discard_anchor`] are the two writes that leave and
    /// enter `Pending`, each with the classification that goes with it. Preconditions live at the
    /// engine boundary (its `require` gate), not here.
    pub(crate) const fn transition_state(&mut self, new: ProfileState) -> ProfileState {
        std::mem::replace(&mut self.state, new)
    }

    /// Transform `state` in place: extract the prior by value, hand it to `transform`, and install
    /// the [`ProfileState`] `transform` returns (alongside its auxiliary `R`, threaded back out).
    /// The **transform** dual of [`Self::transition_state`]'s **push**, for a new state computed
    /// from the consumed prior.
    ///
    /// The `Idle` the `mem::replace` parks while `transform` runs is never observed: the engine step
    /// is synchronous and single-threaded, and `transform`'s returned state overwrites it before
    /// this returns. A panic inside `transform` would leave `state == Idle` with the prior burst
    /// dropped; in release the typed moves don't panic, so there is no `catch_unwind`.
    ///
    /// Not `const` — it invokes `transform`, which `const fn` cannot; `transition_state` stays
    /// `const`. Preconditions live at the engine boundary, not here.
    pub(crate) fn map_state<R>(
        &mut self, transform: impl FnOnce(ProfileState) -> (ProfileState, R),
    ) -> R {
        let prior = std::mem::replace(&mut self.state, ProfileState::Idle);
        let (new, auxiliary) = transform(prior);
        self.state = new;
        auxiliary
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_), _)` — the `&self` mirror
    /// of [`Self::pre_fire_burst_mut`]. A read of the state's structural shape, never a transition;
    /// the engine's pre-fire dispatch reads (the [`PreFirePhase::Verifying`] target, the window a
    /// conclusion counts by) route through this instead of re-matching `state()` inline.
    #[must_use]
    pub(crate) const fn pre_fire_burst(&self) -> Option<&PreFireBurst> {
        match &self.state {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_), _)` — a read of the state's
    /// structural shape, *not* a variant transition (the variant-level move is
    /// [`Self::transition_state`]'s). Sole production caller surface: `burst.rs` named helpers —
    /// the single-source-of-mutation rule for `Active(_)` phase fields, inherited by the symmetric
    /// [`Self::post_fire_burst_mut`].
    pub(crate) const fn pre_fire_burst_mut(&mut self) -> Option<&mut PreFireBurst> {
        match &mut self.state {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the post-fire burst payload iff `state == Active(PostFire(_), _)` — the `&self` mirror
    /// of [`Self::post_fire_burst_mut`], symmetric with [`Self::pre_fire_burst`].
    #[must_use]
    pub(crate) const fn post_fire_burst(&self) -> Option<&PostFireBurst> {
        match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Symmetric with [`Self::pre_fire_burst_mut`] for the post-fire payload.
    pub(crate) const fn post_fire_burst_mut(&mut self) -> Option<&mut PostFireBurst> {
        match &mut self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the state machine: the read path of every `&self` [`ProfileState`] projection.
    #[must_use]
    pub(crate) const fn state(&self) -> &ProfileState {
        &self.state
    }

    /// Whether this Profile holds its covering ancestors' fire back: its burst runs a command, or
    /// may. Past its fire it does, whatever fired it, until the burst ends; a restart is in place,
    /// so the hold carries into it. Before its fire it does where something asked it for quiet
    /// ([`PreFireBurst::opened`]), unless nothing it concludes can run one: a pattern's burst
    /// reconciles its matches, a zombie's ([`BurstFinish::Reap`]) has no Sub, and one born under
    /// `absorb` ([`ProfileState::is_fold_latched`]) folds.
    ///
    /// A hold that drops before its burst ends — its last Sub detached, or `absorb` armed while it
    /// settles — is swept by nothing: an ancestor already draining for it is released at that burst's
    /// end, as while it held.
    #[must_use]
    pub(crate) fn holds_ancestors(&self) -> bool {
        match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(_), _) => true,
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle) => {
                burst.opened.is_some()
                    && !burst.fold_latched.is_latched()
                    && self.config().match_chain().is_none()
            }
            ProfileState::Active(ActiveBurst::PreFire(_), BurstFinish::Reap { .. })
            | ProfileState::Idle
            | ProfileState::Pending(_) => false,
        }
    }

    /// Anchor kind discriminant — the sum's variant projected back to the engine's
    /// `Option<ResourceKind>` shape. `Unclassified ⇒ None`; `File ⇒ Some(File)`; `Dir ⇒ Some(Dir)`.
    #[must_use]
    pub(crate) const fn kind(&self) -> Option<ResourceKind> {
        match &self.anchor {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { .. } => Some(ResourceKind::File),
            AnchorClassification::Dir { .. } => Some(ResourceKind::Dir),
        }
    }

    /// The Profile's user-declared event-class mask. Invariant for the Profile's lifetime (folds
    /// into `config_hash`). Stable read seam over the frozen identity.
    #[must_use]
    pub(crate) const fn events(&self) -> ClassSet {
        self.config.identity.events()
    }

    /// The frozen identity, whole: the scan, the ceiling and the mask the Profile is keyed under.
    #[must_use]
    pub(crate) const fn identity(&self) -> &ProfileIdentity {
        &self.config.identity
    }

    /// The frozen [`ScanConfig`] half of the Profile identity. Borrow for the named scope predicates
    /// (`accepts*` / `descends_into` coverage reads, the witness-class requirement) — consumers never
    /// destructure the shape. Not `const`: the read derefs through the identity's `Arc`. The probe
    /// wire takes the sharing handle via [`Self::config_shared`] instead.
    #[must_use]
    pub(crate) fn config(&self) -> &ScanConfig {
        self.config.identity.config()
    }

    /// The same frozen [`ScanConfig`] behind its sharing handle — for the probe-emission choke, which
    /// ships the config cross-thread on `ProbeRequest::Subtree` as a refcount bump. Every in-engine
    /// reader borrows through [`Self::config`] instead.
    #[must_use]
    pub(crate) const fn config_shared(&self) -> &Arc<ScanConfig> {
        self.config.identity.config_shared()
    }

    /// The Tree slot this Profile anchors at — the slot axis of the `(resource, config_hash)`
    /// partition key. Write-once at [`Self::new`]; see the field rustdoc for the load-bearing
    /// invariant.
    #[must_use]
    pub(crate) const fn resource(&self) -> ResourceId {
        self.resource
    }

    /// The lifetime-stable canonical config hash — the config axis of the `(resource, config_hash)`
    /// partition key. A read through the frozen identity, which seals the hash when it is built.
    #[must_use]
    const fn config_hash(&self) -> u64 {
        self.config.identity.config_hash()
    }

    /// The settle-deadline ceiling — the identity half of the burst timings (folds into
    /// `config_hash`; invariant for the Profile's lifetime, in deliberate contrast to the mutable
    /// `settle`).
    #[must_use]
    pub(crate) const fn max_settle(&self) -> Duration {
        self.config.identity.max_settle()
    }

    /// True iff covered Leaves need their own FDs (the event mask carries CONTENT or METADATA).
    /// Invariant for the Profile's lifetime — the reconciler reads it to decide per-file watch
    /// installation.
    #[must_use]
    pub(crate) const fn has_per_file_fds(&self) -> bool {
        self.config.has_per_file_fds
    }

    /// The classes of the shape's proof object ([`ScanConfig::proof_classes`]) the events mask does
    /// not announce: none where a watch speaks for each entry it is on. In each it holds, no watch
    /// speaks for any entry — every leaf, without `content`; every listing, without `structure`.
    /// The composition of the two frozen identity halves; it holds no shape knowledge itself. Not
    /// `const`: reads the shape through [`Self::config`]'s `Arc` deref.
    #[must_use]
    pub(crate) fn unannounced(&self) -> ClassSet {
        self.config().proof_classes() - self.events()
    }

    /// The substitution-side projection of `ScanConfig.exclude` (source strings, builder-canonical
    /// order). Returned by reference so the effect emitter `Arc::clone`s it rather than rebuilding.
    #[must_use]
    pub(crate) const fn exclude_strings(&self) -> &Arc<[CompactString]> {
        &self.config.exclude_strings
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
    /// against absence, every entry the view holds, created. A Profile with no view has nothing to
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
        match &self.anchor {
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
        match &self.anchor {
            AnchorClassification::Dir { view: Some(listing) } => Some(listing),
            _ => None,
        }
    }

    /// Borrow the live File view — the [`Self::view_dir`] of a file anchor. `None` for Dir-kinded,
    /// Unclassified, or view-less anchors.
    #[must_use]
    pub(crate) const fn view_file(&self) -> Option<&specter_core::LeafEntry> {
        match &self.anchor {
            AnchorClassification::File { view: Some(leaf) } => Some(leaf),
            _ => None,
        }
    }

    /// The live view's anchor-rooted hash — the hash-only complement of [`Self::view`] (no
    /// `TreeSnapshot` re-wrap). `Unclassified` and a view-less anchor both yield `None`.
    #[must_use]
    fn view_hash(&self) -> Option<u128> {
        match &self.anchor {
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
            &self.anchor,
            AnchorClassification::File { view: Some(_) }
                | AnchorClassification::Dir { view: Some(_) }
        )
    }

    /// Disarm this Profile's in-flight probe and return its prior correlation — thin delegator to
    /// [`ProfileState::take_probe`], joining the in-place state-mutator family beside
    /// [`Self::mark_deferred_reap`].
    #[must_use]
    pub(crate) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        self.state.take_probe()
    }

    /// Mark the Active burst its last Sub left, `settle` being that Sub's. `true` iff the mark landed
    /// (Active). Delegates to [`ProfileState::mark_deferred_reap`].
    #[must_use]
    pub(crate) const fn mark_deferred_reap(&mut self, settle: Duration) -> bool {
        self.state.mark_deferred_reap(settle)
    }

    /// Revive a zombie burst (`Reap → ReturnToIdle`). `true` iff a zombie was revived. Delegates to
    /// [`ProfileState::clear_deferred_reap`].
    #[must_use]
    pub(crate) const fn clear_deferred_reap(&mut self) -> bool {
        self.state.clear_deferred_reap()
    }

    /// Count the completion of the Effect minted `correlation`, which failed as `failure` says or
    /// exited Ok, toward the run the Profile awaits — pure delegation through the state machine to
    /// the [`PostFireBurst`] whose [`crate::model::Run`] is the count's one writer.
    #[must_use]
    pub(crate) fn note_effect_completion(
        &mut self, correlation: CorrelationId, failure: Option<(Termination, PathScope)>,
    ) -> AwaitVerdict {
        self.state.note_effect_completion(correlation, failure)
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
    /// Profile).
    #[must_use]
    pub(crate) fn take_standing_obligation(&mut self) -> PathScope {
        std::mem::take(&mut self.standing_obligation)
    }

    /// Arm (or re-arm) the operator `absorb` window **and** retro-latch any in-flight pre-fire burst
    /// — one operation for one operator event. Arming while a pre-fire burst is already batching
    /// the replication's events must fold that burst too (the reverse race: events arrive before
    /// the signal), so the set and the retro-latch are inseparable. The latch delegates through
    /// [`ProfileState::latch_fold`] — a no-op unless `Active(PreFire)`, since `Idle` / `Pending` /
    /// post-fire have no pre-fire consequence to override; the window still stands for the next
    /// burst's birth consult.
    ///
    /// **Last-writer-wins, idempotent latch.** A re-arm overwrites the window wholesale and re-drives
    /// the set-only latch; a burst born under the prior window stays latched and folds per the
    /// *current* window's mode at fold time ([`Self::note_absorb_fold`] reads the live mode).
    pub(crate) const fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        self.absorb = Some(AbsorbWindow { expiry, mode });
        self.state.latch_fold();
    }

    /// Record one absorbed fold: bump the per-Profile count and, for a live
    /// [`AbsorbMode::ConsumeOnFirst`] window, retire it. One operation for one fold event — the
    /// consolidation mirroring `SubRegistry::record_fired`'s bump-and-stamp.
    ///
    /// The count bumps **unconditionally**: the fold happened, even if the window already went inert
    /// by time between the burst's birth consult and this fold (the latch, frozen at birth, still
    /// folds). The consume guards on a live `ConsumeOnFirst` window and reads the **current** mode,
    /// so a burst born under an old mode retires per the operator's latest intent. Saturating, to
    /// bound at `u64::MAX` rather than wrap.
    pub(crate) const fn note_absorb_fold(&mut self) {
        self.absorb_count = self.absorb_count.saturating_add(1);
        if matches!(self.absorb, Some(AbsorbWindow { mode: AbsorbMode::ConsumeOnFirst, .. })) {
            self.absorb = None;
        }
    }

    /// Borrow the armed window **iff it is live** at `now` (`now < expiry`) — the lone owner of the
    /// liveness predicate. Both the burst-birth consult ([`Self::is_absorb_window_live`]) and the
    /// `show` projection derive from this, so `now < expiry` is written in exactly one place, not
    /// re-implemented at the projection site. An expired window reads `None` without being cleared
    /// — lazy expiry, no `&mut`, so the read composes inside the shared immutable birth borrow.
    #[must_use]
    pub(crate) fn absorb_window_if_live(&self, now: Instant) -> Option<&AbsorbWindow> {
        self.absorb.as_ref().filter(|w| now < w.expiry)
    }

    /// The burst-birth consult: `true` iff a window is live at `now` — the boolean projection of
    /// [`Self::absorb_window_if_live`]. The single read that freezes `PreFireBurst::fold_latched`
    /// at construction.
    #[must_use]
    pub(crate) fn is_absorb_window_live(&self, now: Instant) -> bool {
        self.absorb_window_if_live(now).is_some()
    }

    /// Count of folds this Profile has absorbed — projected per-Sub at the `show` boundary alongside
    /// the per-Sub fire counters.
    #[must_use]
    pub(crate) const fn absorb_count(&self) -> u64 {
        self.absorb_count
    }

    /// The live burst concluded on the baseline and ran nothing: where something asked it for quiet
    /// — an event, an appearance, evidence an earlier burst parked — count it. A first read's pin,
    /// a reseed over an unchanged tree and a join asked nothing, and count nothing.
    pub(crate) fn note_suppressed(&mut self) {
        if self.pre_fire_burst().is_some_and(|burst| burst.opened.is_some()) {
            self.suppressed_count = self.suppressed_count.saturating_add(1);
        }
    }

    /// Count of bursts that something asked for quiet and that owed no run — projected per-Sub at
    /// the `list` and `show` boundaries, as [`Self::absorb_count`] is.
    #[must_use]
    pub(crate) const fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    /// Take the live view, leaving the arm's `view` `None` and the baseline untouched — the
    /// covered-descendant claim-release primitive. The returned `Dir` snapshot's entries *are* the
    /// descendant membership set its caller walks via wholesale deletion
    /// (`crate::graft::release_view`). Idempotent (a second call finds `None`); `File` has no
    /// descendants and `Unclassified` has no snapshot.
    pub(crate) fn take_view(&mut self) -> Option<TreeSnapshot> {
        match &mut self.anchor {
            AnchorClassification::Dir { view } => view.take().map(TreeSnapshot::Dir),
            AnchorClassification::File { view } => view.take().map(TreeSnapshot::File),
            AnchorClassification::Unclassified => None,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ProfileMap {
    profiles: SlotMap<ProfileId, Profile>,
}

impl ProfileMap {
    /// Insert a fresh Profile and record it on its anchor's slot ([`Tree::attach_profile`]), where
    /// [`Tree::find_profile`] finds it. Caller has verified that lookup returns `None` for
    /// `(profile.resource, profile.config_hash)`.
    ///
    /// Panics if `profile.resource` is stale (no live Tree slot). The Engine must construct the
    /// Resource before attaching a Profile to it.
    pub(crate) fn attach(&mut self, tree: &mut Tree, profile: Profile) -> ProfileId {
        let resource = profile.resource;
        let config_hash = profile.config_hash();
        let id = self.profiles.insert(profile);
        tree.attach_profile(resource, config_hash, id);
        id
    }

    /// Remove a Profile and its anchor slot's record of it ([`Tree::detach_profile`]). The caller
    /// is responsible for any subsequent `tree.try_reap(resource)` once it confirms no other anchors
    /// remain.
    pub(crate) fn detach(&mut self, tree: &mut Tree, id: ProfileId) -> Option<Profile> {
        let profile = self.profiles.remove(id)?;
        tree.detach_profile(profile.resource, id);
        Some(profile)
    }

    #[must_use]
    pub(crate) fn get(&self, id: ProfileId) -> Option<&Profile> {
        self.profiles.get(id)
    }

    pub(crate) fn get_mut(&mut self, id: ProfileId) -> Option<&mut Profile> {
        self.profiles.get_mut(id)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (ProfileId, &Profile)> {
        self.profiles.iter()
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.profiles.len()
    }

    /// Count of Profiles at work, by the word each reads: every one but those that read `idle` or
    /// `parked` — what `status` says is active, distinct from [`Self::len`] (the total). A watch
    /// that waits for a name of its path is counted, though nothing of it is in flight.
    ///
    /// O(N) over [`Self::iter`], which `specter status` can afford: it is operator-paced (single
    /// request, human latency tolerance).
    #[must_use]
    pub(crate) fn active_count(&self) -> usize {
        self.iter()
            .filter(|(_, profile)| {
                !matches!(profile.state().label(), StateLabel::Idle | StateLabel::Parked)
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnchorClassification, Baseline, ClassSet, DescentFinding, DescentState, Profile,
        ProfileIdentity, ProfileMap, ProfileState,
    };
    use crate::model::probe::ProbeSlot;
    use crate::model::snapshot::TreeSnapshot;
    use crate::model::tree::Tree;
    use compact_str::CompactString;
    use specter_core::{
        ChildEntry, DescentWitness, DirMetadata, DirSnapshot, EntryKind, FsIdentity, GlobPattern,
        LeafEntry, PatternSpec, ProbeFailure, ResourceId, ResourceKind, StateLabel, SubtreeScan,
        UnwatchableKind,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const SETTLE: Duration = Duration::from_millis(100);
    const MAX_SETTLE: Duration = Duration::from_secs(6);
    const NO_EVENTS: ClassSet = ClassSet::EMPTY;

    fn scan() -> SubtreeScan {
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()
    }

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

    /// A Profile at `resource` as it is founded, holding no anchor, its identity folded from `(scan,
    /// max_settle, events)`.
    fn make_profile(
        resource: ResourceId, scan: SubtreeScan, max_settle: Duration, events: ClassSet,
    ) -> Profile {
        let identity = ProfileIdentity::new(scan, max_settle, events);
        Profile::new(resource, identity, DescentWitness::Unobserved)
    }

    /// The fixtures' Profile at `resource`, at rest holding its anchor as `kind`.
    fn at_rest(resource: ResourceId, kind: ResourceKind) -> Profile {
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        let _ = profile.materialize_anchor(kind);
        profile
    }

    /// A Profile is founded holding no anchor, having come to rest on nothing and standing nowhere.
    #[test]
    fn a_new_profile_holds_no_anchor() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        assert!(!profile.state().holds_anchor());
        assert_eq!(profile.state().finding(), None);
        assert_eq!((profile.kind(), profile.prefix()), (None, None));
        assert_eq!(profile.baseline(), &Baseline::Unset);
        assert!(!profile.has_view());
        assert_eq!(profile.max_settle(), MAX_SETTLE);
        // Absorb state initialises empty: no window armed, zero folds.
        assert!(profile.absorb.is_none(), "fresh Profile has no absorb window");
        assert_eq!(profile.absorb_count(), 0, "fresh Profile has folded nothing");
    }

    /// `has_per_file_fds` defaults to false when `events` excludes both CONTENT and METADATA. The
    /// flag is invariant for the Profile's lifetime — set once at construction from the events mask.
    #[test]
    fn new_profile_initialises_has_per_file_fds_false_for_empty_events() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        assert!(!profile.has_per_file_fds());
        assert_eq!(profile.events(), ClassSet::EMPTY);
    }

    /// `has_per_file_fds` is true when CONTENT is in the mask (the `subtree-root` default), so
    /// in-place edits surface as events through per-file FDs instead of waiting for a probe.
    #[test]
    fn new_profile_has_per_file_fds_when_content_in_events() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::CONTENT);
        assert!(profile.has_per_file_fds());
        assert_eq!(profile.events(), ClassSet::CONTENT);
    }

    /// `has_per_file_fds` is also true when METADATA is in the mask (a metadata-only watch needs
    /// per-file FDs for chmod / nlink signals).
    #[test]
    fn new_profile_has_per_file_fds_when_metadata_in_events() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::METADATA);
        assert!(profile.has_per_file_fds());
    }

    /// STRUCTURE-only watch does not flip `has_per_file_fds` — directory entries are observed at
    /// the parent dir's FD, not at per-file FDs.
    #[test]
    fn new_profile_has_per_file_fds_false_for_structure_only() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::STRUCTURE);
        assert!(!profile.has_per_file_fds());
    }

    /// For the `Subtree` shape, [`Profile::unannounced`] is what [`ClassSet::SUBTREE_CHANGES`] holds
    /// beyond the mask: `metadata` is no class of the proof. (The shape dispatch — a `MatchChain`
    /// Profile under the identical masks — is pinned by [`unannounced_dispatches_on_scan_shape`].)
    #[test]
    fn unannounced_is_what_the_subtree_proof_holds_beyond_the_mask() {
        let resource = ResourceId::default();
        let unannounced = |events| make_profile(resource, scan(), MAX_SETTLE, events).unannounced();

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

    /// The classes are shape-owned: a `MatchChain` Profile's proof object is the match set, whose
    /// changes are all `structure` — so the STRUCTURE-only mask that leaves `content` unannounced
    /// on a `Subtree` (the sibling test above) is a chain's whole mask, and every watch on it speaks
    /// for the set.
    #[test]
    fn unannounced_dispatches_on_scan_shape() {
        let resource = ResourceId::default();
        let pattern = PatternSpec::parse("/srv/*/log").expect("test pattern parses");
        let identity = ProfileIdentity::discovery(pattern.chain);
        let chain = Profile::new(resource, identity, DescentWitness::Unobserved);
        assert_eq!(
            chain.unannounced(),
            ClassSet::EMPTY,
            "STRUCTURE covers MEMBERSHIP_CHANGES — every watch speaks for the match set",
        );
    }

    #[test]
    fn config_hash_matches_its_identity() {
        let resource = ResourceId::default();
        let identity = ProfileIdentity::new(scan(), MAX_SETTLE, NO_EVENTS);
        let expected = identity.config_hash();
        let profile = Profile::new(resource, identity, DescentWitness::Unobserved);
        assert_eq!(profile.config_hash(), expected);
    }

    /// Different `events` mask produces different `config_hash` (partition-by-mask).
    #[test]
    fn config_hash_partitions_by_events() {
        let resource = ResourceId::default();
        let content_profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::CONTENT);
        let metadata_profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::METADATA);
        assert_ne!(content_profile.config_hash(), metadata_profile.config_hash());
    }

    #[test]
    fn attach_records_the_profile_on_its_slot() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let resource = tree.ensure_root();
        let unattached = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        let hash = unattached.config_hash();
        let profile = profiles.attach(&mut tree, unattached);

        assert_eq!(tree.find_profile(resource, hash), Some(profile));
        assert!(tree.profiles(resource).eq([profile]));
    }

    #[test]
    fn attach_anchors_resource_against_reap() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let root = tree.ensure_root();
        let resource = tree.ensure_child(root, "a").expect("a live /");
        let _profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS));

        assert!(!tree.try_reap(resource), "Profile-anchored resource must not reap");
    }

    #[test]
    fn detach_clears_back_references() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let resource = tree.ensure_root();
        let unattached = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        let hash = unattached.config_hash();
        let profile = profiles.attach(&mut tree, unattached);

        let detached = profiles.detach(&mut tree, profile);
        assert!(detached.is_some(), "detach yields the removed Profile");
        assert!(tree.find_profile(resource, hash).is_none());
        assert_eq!(tree.profiles(resource).next(), None);
    }

    #[test]
    fn detach_then_reap_succeeds_when_no_other_anchors() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let root = tree.ensure_root();
        let resource = tree.ensure_child(root, "a").expect("a live /");
        let profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS));

        profiles.detach(&mut tree, profile);
        assert!(tree.try_reap(resource));
        assert!(tree.get(resource).is_none());
    }

    #[test]
    fn a_slot_lists_every_profile_attached_at_it() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let resource = tree.ensure_root();

        let profile_a = profiles
            .attach(&mut tree, make_profile(resource, scan(), Duration::from_secs(6), NO_EVENTS));
        // Different max_settle ⇒ different config_hash ⇒ distinct Profile.
        let profile_b = profiles
            .attach(&mut tree, make_profile(resource, scan(), Duration::from_secs(12), NO_EVENTS));

        let mut got: Vec<_> = tree.profiles(resource).collect();
        got.sort();
        let mut expected = vec![profile_a, profile_b];
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn distinct_resources_get_distinct_profiles() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let root = tree.ensure_root();
        let resource1 = tree.ensure_child(root, "a").expect("a live /");
        let resource2 = tree.ensure_child(root, "b").expect("a live /");

        let profile_a =
            profiles.attach(&mut tree, make_profile(resource1, scan(), MAX_SETTLE, NO_EVENTS));
        let profile_b =
            profiles.attach(&mut tree, make_profile(resource2, scan(), MAX_SETTLE, NO_EVENTS));
        assert_ne!(profile_a, profile_b);
        assert_eq!(profiles.len(), 2);
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "called twice")]
    fn attach_duplicate_panics_in_debug() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        let resource = tree.ensure_root();
        let _profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS));
        // Caller failed to `find_profile` first; second attach hits debug_assert.
        let _profile2 =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS));
    }

    /// [`ProfileMap::active_count`] counts a Profile by the word it reads: one that waits for a name
    /// of its path, and one in a burst; not one at rest, nor one that rests on a refusal.
    #[test]
    fn active_count_counts_a_profile_by_the_word_it_reads() {
        let mut tree = Tree::default();
        let mut profiles = ProfileMap::default();
        assert_eq!(profiles.active_count(), 0, "empty ⇒ 0");

        let resource = tree.ensure_root();
        let profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS));
        assert_eq!(profiles.active_count(), 1, "one that has not come to rest reads pending");
        assert_eq!(profiles.len(), 1, "len() counts every Profile");

        let live = profiles.get_mut(profile).expect("attached");
        let _ = live.wait_on(DescentFinding::Absent(resource));
        assert_eq!(profiles.active_count(), 1, "one waiting for a name reads pending");

        let live = profiles.get_mut(profile).expect("attached");
        let _ = live.wait_on(DescentFinding::Refused(resource));
        assert_eq!(profiles.active_count(), 0, "one resting on a refusal reads parked");

        let live = profiles.get_mut(profile).expect("attached");
        let _ = live.materialize_anchor(ResourceKind::Dir);
        assert_eq!(profiles.active_count(), 0, "one at rest is excluded");

        profiles.get_mut(profile).expect("attached").transition_state(active_pre_fire());
        assert_eq!(profiles.active_count(), 1, "one in a burst is counted");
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
        let mut profile = at_rest(resource, ResourceKind::Dir);
        let first = listing([("a", file(1, 10))]);
        profile.install_view_dir(Arc::clone(&first));
        assert_eq!(profile.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&first))));
        assert!(!profile.differs());

        let second = listing([("a", file(2, 10))]);
        profile.install_view_dir(Arc::clone(&second));
        assert_eq!(
            profile.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(first)),
            "a view stands"
        );
        assert!(profile.differs());

        profile.rebase_baseline(Path::new("/anchor"));
        assert_eq!(profile.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(second)));
        assert!(!profile.differs());
    }

    /// `profile` holding a post-fire burst whose run failed `failed`.
    fn run_failed(profile: &mut Profile, failed: PathScope) {
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        burst.failed = failed;
        profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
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
        let base = Path::new("/anchor");
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.install_view_dir(listing(leaf(1, 10), leaf(1, 11)));
        profile.install_view_dir(listing(leaf(2, 10), leaf(2, 11)));

        run_failed(&mut profile, PathScope::Whole);
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().expect("a baseline").entries(),
            listing(leaf(1, 10), leaf(1, 11)).entries(),
            "a run that failed whole leaves the baseline",
        );

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor/f"])));
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().expect("a baseline").entries(),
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
        let base = Path::new("/anchor");
        let mut profile = at_rest(resource, ResourceKind::File);
        profile.install_view_file(leaf(1));
        profile.install_view_file(leaf(2));

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor"])));
        profile.rebase_baseline(base);
        let kept = Baseline::Snapshot(TreeSnapshot::File(leaf(1)));
        assert_eq!(profile.baseline(), &kept, "its own path, kept");

        run_failed(&mut profile, PathScope::Paths(path_set(&["/elsewhere"])));
        profile.rebase_baseline(base);
        let moved = Baseline::Snapshot(TreeSnapshot::File(leaf(2)));
        assert_eq!(profile.baseline(), &moved, "a path elsewhere keys nothing");
    }

    /// An anchor seen to appear is measured against absence: every entry its view holds is created,
    /// and a run that failed for a file keeps that file out; the anchor itself kept leaves absence.
    /// A baseline that is a tree stands through an appearance.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let base = Path::new("/anchor");
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.note_appeared();
        assert_eq!(profile.baseline(), &Baseline::Absent);
        profile.install_view_dir(listing([("a", file(1, 10)), ("b", file(1, 11))]));
        assert_eq!(profile.baseline(), &Baseline::Absent, "a view over absence is no first read");
        assert!(profile.differs());
        let created: Vec<_> =
            profile.net_diff().created.iter().map(|e| e.relative.clone()).collect();
        assert_eq!(created, ["a", "b"]);

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor"])));
        profile.rebase_baseline(base);
        assert_eq!(profile.baseline(), &Baseline::Absent, "the anchor kept over absence");
        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor/a"])));
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().map(|l| l.entries().len()),
            Some(1),
            "`a` alone stays out"
        );

        profile.note_appeared();
        assert!(matches!(profile.baseline(), Baseline::Snapshot(_)), "a tree stands");
    }

    // -----------------------------------------------------------------------
    // install_view_dir / install_view_file
    // -----------------------------------------------------------------------

    #[test]
    fn install_view_dir_sets_a_directory_anchors_view() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);
        assert!(!profile.has_view(), "held, and not read yet");

        profile.install_view_dir(empty_dir_snapshot());

        assert_eq!(profile.kind(), Some(ResourceKind::Dir));
        assert!(profile.view_dir().is_some(), "Dir view borrowable");
        assert!(matches!(profile.view(), Some(TreeSnapshot::Dir(_))));
    }

    #[test]
    fn install_view_file_sets_a_file_anchors_view() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::File);

        profile.install_view_file(empty_leaf_entry());

        assert_eq!(profile.kind(), Some(ResourceKind::File));
        assert!(matches!(profile.view(), Some(TreeSnapshot::File(_))));
        assert!(profile.view_dir().is_none(), "File has no Dir borrow");
    }

    /// Cross-arm misuse: a `Dir` view on a Profile that holds a file anchor panics in debug builds.
    /// Production paths never reach this branch — the certifier's inline kind guard catches the
    /// routing breach at the verdict floor first.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_dir: a Dir view on a Profile that holds no directory")]
    fn install_view_dir_panics_on_a_file_anchor_in_debug() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::File);
        profile.install_view_dir(empty_dir_snapshot());
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_file: a File view on a Profile that holds no file")]
    fn install_view_file_panics_on_a_directory_anchor_in_debug() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.install_view_file(empty_leaf_entry());
    }

    // -----------------------------------------------------------------------
    // exclude_strings projection
    // -----------------------------------------------------------------------

    /// `Profile.exclude_strings` mirrors `ScanConfig.exclude` in source-string form, sorted
    /// lexicographically. The builder sorts at `build()`, so the projection inherits the canonical
    /// order regardless of insertion order.
    #[test]
    fn profile_new_projects_exclude_strings_in_canonical_order() {
        let resource = ResourceId::default();
        let scan = SubtreeScan::builder()
            .exclude(glob("z"))
            .exclude(glob("a"))
            .exclude(glob("m"))
            .max_depth(NonZeroU32::new(1))
            .build();

        let profile = make_profile(resource, scan, MAX_SETTLE, NO_EVENTS);

        let actual: Vec<&str> =
            profile.exclude_strings().iter().map(CompactString::as_str).collect();
        assert_eq!(actual, vec!["a", "m", "z"]);
    }

    /// `Profile.exclude_strings` is empty (zero-length slice) when the `ScanConfig` has no excludes
    /// — pin so consumers can rely on the projection always being populated.
    #[test]
    fn profile_new_exclude_strings_empty_for_no_excludes() {
        let resource = ResourceId::default();
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        assert!(profile.exclude_strings().is_empty());
    }

    /// The Arc on `Profile.exclude_strings` is the substitution-side handle shared across every Sub
    /// joined to this Profile. Two clones of the field point at the same allocation; the
    /// `bytes-per-Arc` cost is constant regardless of Sub fanout.
    #[test]
    fn profile_exclude_strings_arc_shared_across_siblings() {
        let resource = ResourceId::default();
        let scan = SubtreeScan::builder()
            .exclude(glob("*.tmp"))
            .exclude(glob("*.bak"))
            .max_depth(NonZeroU32::new(1))
            .build();

        let profile = make_profile(resource, scan, MAX_SETTLE, NO_EVENTS);

        let initial = Arc::strong_count(profile.exclude_strings());
        let sibling_a = Arc::clone(profile.exclude_strings());
        let sibling_b = Arc::clone(profile.exclude_strings());

        assert!(
            Arc::ptr_eq(&sibling_a, &sibling_b),
            "siblings reading exclude_strings observe one allocation",
        );
        assert_eq!(
            Arc::strong_count(profile.exclude_strings()),
            initial + 2,
            "each sibling clone bumps the strong count",
        );
    }

    // -----------------------------------------------------------------------
    // ProfileState projections: timer_token / is_draining / the read in flight
    // -----------------------------------------------------------------------

    use super::{AbsorbMode, AbsorbWindow, BurstFinish};
    use crate::model::burst::{
        ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PostFireBurst,
        PostFirePhase, PreFireBurst, PreFirePhase, Reach, Residual, TimerKind, WindowOpening,
    };
    use crate::testkit::{batching_burst, held, path_set, rebasing, run, timer, unit_pre};
    use specter_core::{CorrelationId, ProbeCorrelation, ProofObligation, WindowTrigger};
    use std::num::NonZeroU32;
    use std::path::Path;

    /// `ProfileState::Idle` owns no timers.
    #[test]
    fn profile_state_timer_token_idle_returns_none_for_every_kind() {
        let state = ProfileState::Idle;
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `ProfileState::Pending` owns no timers: a watch without its anchor waits for news.
    #[test]
    fn profile_state_timer_token_pending_returns_none_for_every_kind() {
        let state = pending();
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `ProfileState::Active` delegates to the held `ActiveBurst`.
    #[test]
    fn profile_state_timer_token_active_delegates_to_burst() {
        let state = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(11), timer(12)))),
            BurstFinish::ReturnToIdle,
        );
        assert_eq!(state.timer_token(TimerKind::Settle), Some(timer(11)));
        assert_eq!(state.timer_token(TimerKind::BurstDeadline), Some(timer(12)));
    }

    /// `is_draining` is true exactly on `Active(PreFire(Draining), _)`.
    #[test]
    fn is_draining_is_true_only_on_active_pre_fire_draining() {
        let resource = ResourceId::default();

        // Active PreFire Draining — true.
        let draining = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(unit_pre(PreFirePhase::Draining, timer(1)))),
            BurstFinish::ReturnToIdle,
        );
        assert!(draining.is_draining());

        // BurstFinish doesn't influence the predicate.
        let draining_reap = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(unit_pre(PreFirePhase::Draining, timer(1)))),
            BurstFinish::Reap { settle: SETTLE },
        );
        assert!(draining_reap.is_draining());

        // Every other shape — false.
        for state in [
            ProfileState::Idle,
            pending(),
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(unit_pre(
                    PreFirePhase::Verifying {
                        reach: Reach::Close,
                        slot: ProbeSlot::default(),
                        target: resource,
                        covers: EntryNotes::default(),
                        obligation: ProofObligation::WholeSubtree,
                        sent: Instant::now(),
                    },
                    timer(1),
                ))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                    PostFirePhase::Awaiting(run(1, 1)),
                    Residual::default(),
                ))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                    rebasing(),
                    Residual::default(),
                ))),
                BurstFinish::ReturnToIdle,
            ),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
    }

    /// [`Profile::holds_ancestors`], an arm a row: a burst past its fire holds, whatever it is; one
    /// before its fire holds where something asked it for quiet, but for a zombie's, one born to
    /// fold and a pattern's; a Profile at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let resource = ResourceId::default();
        let pattern = PatternSpec::parse("/srv/*/log").expect("test pattern parses");
        let subtree = || at_rest(resource, ResourceKind::Dir);
        let chain = || {
            let identity = ProfileIdentity::discovery(Arc::clone(&pattern.chain));
            let mut profile = Profile::new(resource, identity, DescentWitness::Unobserved);
            let _ = profile.materialize_anchor(ResourceKind::Dir);
            profile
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
        let pre_fire = |burst: PreFireBurst, finish| {
            ProfileState::Active(ActiveBurst::PreFire(Box::new(burst)), finish)
        };
        let post_fire = |finish| {
            let awaiting = PostFirePhase::Awaiting(run(1, 1));
            let burst = PostFireBurst::new(awaiting, Residual::default());
            ProfileState::Active(ActiveBurst::PostFire(Box::new(burst)), finish)
        };
        let (live, zombie) = (BurstFinish::ReturnToIdle, BurstFinish::Reap { settle: SETTLE });
        let holds = |mut profile: Profile, state| {
            profile.transition_state(state);
            profile.holds_ancestors()
        };

        assert!(holds(subtree(), post_fire(live)), "a run in flight holds");
        assert!(
            holds(subtree(), post_fire(zombie)),
            "a zombie's run in flight holds: its command runs"
        );
        assert!(holds(subtree(), pre_fire(asked(), live)), "a burst asked for quiet holds");
        assert!(
            !holds(subtree(), pre_fire(batching_burst(timer(1), timer(2)), live)),
            "a cold one does not"
        );
        assert!(!holds(subtree(), pre_fire(asked(), zombie)), "a zombie's burst runs nothing");
        assert!(!holds(subtree(), pre_fire(folding(), live)), "a burst born to fold runs nothing");
        assert!(!holds(chain(), pre_fire(asked(), live)), "a pattern's burst runs no command");
        assert!(!subtree().holds_ancestors(), "a Profile at rest holds no one");
    }

    /// `probe_correlation` projects the slot of the phase that sent a read; `take_probe` consumes
    /// it once and idles it. Both are total over the state space: a Profile at rest, one without
    /// its anchor and a resting burst hold no slot.
    #[test]
    fn probe_correlation_and_take_probe_track_the_slot_of_the_phase_that_reads() {
        let resource = ResourceId::default();
        let correlation = ProbeCorrelation::from(42);
        let mut reading = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(unit_pre(
                PreFirePhase::Verifying {
                    reach: Reach::Close,
                    slot: ProbeSlot::armed(correlation),
                    target: resource,
                    covers: EntryNotes::default(),
                    obligation: ProofObligation::WholeSubtree,
                    sent: Instant::now(),
                },
                timer(1),
            ))),
            BurstFinish::ReturnToIdle,
        );
        assert_eq!(reading.probe_correlation(), Some(correlation));

        // take_probe consumes exactly once and idles the slot.
        assert_eq!(reading.take_probe(), Some(correlation));
        assert_eq!(reading.probe_correlation(), None, "slot idled after take");
        assert_eq!(reading.take_probe(), None, "second take is a None no-op");

        for mut state in [ProfileState::Idle, pending(), active_pre_fire()] {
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
        let mut profile = make_profile(name, scan(), MAX_SETTLE, NO_EVENTS);

        assert!(profile.wait_on(DescentFinding::Absent(name)), "a first rest is news");
        assert!(!profile.wait_on(DescentFinding::Absent(name)), "the same rest is none");
        assert!(profile.wait_on(DescentFinding::Refused(name)), "another finding at the slot");
        assert!(profile.wait_on(DescentFinding::Refused(root)), "the same finding at another");
        assert_eq!(profile.state().finding(), Some(DescentFinding::Refused(root)));

        let _ = profile.materialize_anchor(ResourceKind::Dir);
        assert!(!profile.wait_on(DescentFinding::Refused(name)), "it holds its anchor");
        assert_eq!(profile.state().finding(), None);
    }

    /// A watch without its anchor reads `parked` where it rests on a refusal, a lookup's or a
    /// watch's, and `pending` where it waits for a name, or has not come to rest.
    #[test]
    fn a_watch_without_its_anchor_reads_by_what_it_rests_on() {
        let resource = ResourceId::default();
        let denied = ProbeFailure::Denied { errno: 13 };
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        assert_eq!(profile.state().label(), StateLabel::Pending, "not come to rest");
        for (finding, label) in [
            (DescentFinding::Absent(resource), StateLabel::Pending),
            (DescentFinding::Unwatchable(resource, UnwatchableKind::Special), StateLabel::Pending),
            (DescentFinding::Failed(resource, denied), StateLabel::Parked),
            (DescentFinding::Refused(resource), StateLabel::Parked),
        ] {
            let _ = profile.wait_on(finding);
            assert_eq!(profile.state().label(), label, "{finding:?}");
        }
    }

    /// A prefix is replaced, the directory it leaves handed back, and left only where the watch
    /// stands on the directory named.
    #[test]
    fn a_prefix_moves_and_goes_where_the_watch_stands() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let dir = tree.ensure_child(root, "a").expect("a live /");
        let mut profile = make_profile(dir, scan(), MAX_SETTLE, NO_EVENTS);

        assert_eq!(profile.replace_prefix(root), None, "it stood nowhere");
        assert_eq!(profile.replace_prefix(dir), Some(root), "the directory it leaves");
        assert!(!profile.leave_prefix(root), "it stands on another");
        assert_eq!(profile.prefix(), Some(dir));
        assert!(profile.leave_prefix(dir));
        assert_eq!(profile.prefix(), None);
    }

    // -----------------------------------------------------------------------
    // State-machine setter / accessor API (materialize_anchor, discard_anchor, transition_state,
    // burst projections, read accessors, delegators, take_view)
    // -----------------------------------------------------------------------

    fn pending() -> ProfileState {
        ProfileState::Pending(DescentState::new(DescentWitness::Unobserved))
    }

    fn active_pre_fire() -> ProfileState {
        ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        )
    }

    fn active_post_fire() -> ProfileState {
        ProfileState::Active(
            ActiveBurst::PostFire(Box::new(PostFireBurst::new(rebasing(), Residual::default()))),
            BurstFinish::ReturnToIdle,
        )
    }

    /// `Profile` delegates through the state machine: `Unawaited` for every non-Awaiting state, the
    /// run's verdict on `Active(Awaiting)`.
    #[test]
    fn note_effect_completion_delegates_through_profile() {
        let correlation = CorrelationId::from;
        let resource = ResourceId::default();
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);

        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);
        let _ = profile.materialize_anchor(ResourceKind::Dir);
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);
        profile.transition_state(active_pre_fire());
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);

        profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(
                batching_burst(timer(1), timer(1)).into_post_fire(run(1, 2)),
            )),
            BurstFinish::ReturnToIdle,
        ));
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Decremented);
        assert!(matches!(
            profile.note_effect_completion(correlation(2), None),
            AwaitVerdict::LastReached(..)
        ));
    }

    fn rebasing_post(named: EntryNotes) -> PostFireBurst {
        let residual = Residual { named, ..Residual::default() };
        PostFireBurst::new(rebasing(), residual)
    }

    /// The standing-obligation park edge parks what the live burst owes a read, unioned onto what
    /// is parked: pre-fire, what it was told, what a walk in flight covers and what it owes, taken
    /// from it; post-fire, what its run absorbed, taken, its residual staying for the burst it
    /// restarts. The drain ([`Profile::take_standing_obligation`]) empties it. Engine integration
    /// covers the terminal routing; this pins the cat-(b) cascade's own contract.
    #[test]
    fn park_burst_evidence_takes_live_carrier_and_unions_across_parks() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);
        let at = |path: &str| -> Arc<Path> { Arc::from(Path::new(path)) };

        // Pre-fire: a departure is owed at the listing that held it.
        let mut covers = EntryNotes::default();
        covers.note(EntryNote::File(at("/w/c3")));
        let mut burst = unit_pre(
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::default(),
                target: resource,
                covers,
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            timer(2),
        );
        burst.named.note(EntryNote::Gone(at("/w/d/x")));
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let parked = profile.pre_fire_burst().expect("still PreFire");
        assert!(parked.named.is_empty() && parked.owed.is_empty(), "the park empties the burst");

        // A second pre-fire park unions onto the first.
        let mut told = batching_burst(timer(1), timer(2));
        told.named.note(EntryNote::File(at("/w/c4")));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(told)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let drained = profile.take_standing_obligation();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c0"), Path::new("/w/c3"), Path::new("/w/c4"), Path::new("/w/d"),
            ]),
            "consecutive parks union: {drained:?}",
        );
        assert!(
            profile.take_standing_obligation().is_empty(),
            "the drain empties the standing obligation",
        );

        // Post-fire: what the run absorbed, beside what is parked already; the residual stays.
        let mut owing = batching_burst(timer(1), timer(2));
        owing.owed = PathScope::Paths(path_set(&["/w/c5"]));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(owing)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let mut residual = EntryNotes::default();
        residual.note(EntryNote::File(at("/w/c2")));
        let mut burst = rebasing_post(residual);
        burst.absorb(&EntryNote::File(at("/w/c6")));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        assert!(
            profile
                .post_fire_burst()
                .is_some_and(|burst| burst.absorbed.is_empty() && !burst.residual.is_empty()),
            "what the run absorbed is taken; the residual stays for the burst a rebase restarts",
        );
        let drained = profile.take_standing_obligation();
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
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.park_burst_evidence();
        assert!(profile.take_standing_obligation().is_empty(), "Idle parks nothing");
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
        let mut pre_fire = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        );
        assert!(!pre_fire.is_fold_latched(), "fresh PreFire reads unlatched");
        pre_fire.latch_fold();
        assert!(pre_fire.is_fold_latched(), "latch flips the PreFire read");

        // Active(PostFire): no latch field — latch is a no-op.
        let mut post_fire = ProfileState::Active(
            ActiveBurst::PostFire(Box::new(rebasing_post(EntryNotes::default()))),
            BurstFinish::ReturnToIdle,
        );
        post_fire.latch_fold();
        assert!(!post_fire.is_fold_latched(), "PostFire has no latch — the cascade no-ops");

        // Idle / Pending: no in-flight burst — latch is a no-op.
        for mut state in [ProfileState::Idle, pending()] {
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
            active.absorb,
            Some(AbsorbWindow { expiry: base + SETTLE, mode: AbsorbMode::ConsumeOnFirst }),
        );
        assert!(active.state().is_fold_latched(), "arm retro-latches the in-flight PreFire burst");

        // (ii) Idle: window stands for the next birth, nothing latches.
        let mut idle = at_rest(resource, ResourceKind::Dir);
        idle.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(idle.absorb.is_some(), "window armed on Idle");
        assert!(
            !idle.state().is_fold_latched(),
            "Idle has no in-flight burst — nothing retro-latches",
        );

        // (iii) Re-arm: last-writer-wins over mode AND expiry.
        let mut rearmed = at_rest(resource, ResourceKind::Dir);
        rearmed.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        rearmed.arm_absorb(base + MAX_SETTLE, AbsorbMode::PersistUntil);
        assert_eq!(
            rearmed.absorb,
            Some(AbsorbWindow { expiry: base + MAX_SETTLE, mode: AbsorbMode::PersistUntil }),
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
        assert_eq!(consume.absorb_count(), 1);
        assert!(consume.absorb.is_none(), "ConsumeOnFirst retires on the first fold");

        // PersistUntil: count bumps, window stands.
        let mut persist = at_rest(resource, ResourceKind::Dir);
        persist.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        persist.note_absorb_fold();
        assert_eq!(persist.absorb_count(), 1);
        assert!(persist.absorb.is_some(), "PersistUntil survives the fold");

        // No window: count still bumps unconditionally, stays None.
        let mut unarmed = at_rest(resource, ResourceKind::Dir);
        unarmed.note_absorb_fold();
        assert_eq!(
            unarmed.absorb_count(),
            1,
            "the bump is unconditional — the fold happened even with no live window",
        );
        assert!(unarmed.absorb.is_none());
    }

    /// A conclusion that owed no run counts where something asked its burst for quiet, and nowhere
    /// else: a cold read's pin asked nothing.
    #[test]
    fn note_suppressed_counts_only_a_burst_asked_for_quiet() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.transition_state(active_pre_fire());
        profile.note_suppressed();
        assert_eq!(profile.suppressed_count(), 0, "nothing asked a cold read for quiet");

        let asked = crate::model::burst::WindowOpening {
            at: Instant::now(),
            by: specter_core::WindowTrigger::Event,
            path: None,
        };
        profile.pre_fire_burst_mut().expect("a pre-fire burst").opened = Some(asked);
        profile.note_suppressed();
        assert_eq!(profile.suppressed_count(), 1, "an event asked");
    }

    /// `is_absorb_window_live` live-gates on `now < expiry`: `None` is never live; an armed window
    /// is live strictly before its expiry and inert at-or-after it (lazy expiry — the read never
    /// clears the window).
    #[test]
    fn is_absorb_window_live_gates_on_expiry() {
        let resource = ResourceId::default();
        let base = std::time::Instant::now();

        let mut profile = at_rest(resource, ResourceKind::Dir);
        assert!(!profile.is_absorb_window_live(base), "no window armed ⇒ never live");

        profile.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(profile.is_absorb_window_live(base), "before expiry ⇒ live");
        assert!(
            !profile.is_absorb_window_live(base + SETTLE),
            "at expiry ⇒ inert (now < expiry is strict)"
        );
        assert!(!profile.is_absorb_window_live(base + SETTLE + SETTLE), "beyond expiry ⇒ inert");
    }

    #[test]
    fn read_accessors_project_the_sum() {
        let resource = ResourceId::default();
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);

        // Founded: Unclassified — every anchor projection empty.
        assert_eq!(profile.kind(), None);
        assert_eq!(profile.baseline(), &Baseline::Unset);
        assert!(profile.view().is_none());
        assert!(!profile.has_view());
        assert!(profile.view_dir().is_none());
        assert!(profile.baseline_dir().is_none());

        // Held, then a first view: Dir, the baseline pinned to it.
        let _ = profile.materialize_anchor(ResourceKind::Dir);
        profile.install_view_dir(empty_dir_snapshot());

        assert_eq!(profile.kind(), Some(ResourceKind::Dir));
        assert!(matches!(profile.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))));
        assert!(matches!(profile.view(), Some(TreeSnapshot::Dir(_))));
        assert!(profile.has_view());
        assert!(profile.view_dir().is_some(), "Dir view borrowable");
        assert!(profile.baseline_dir().is_some(), "Dir baseline borrowable");
    }

    #[test]
    fn transition_state_replaces_and_returns_prior() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);

        let prior = profile.transition_state(active_pre_fire());
        assert!(matches!(prior, ProfileState::Idle));
        assert!(matches!(profile.state(), ProfileState::Active(..)));

        let prior = profile.transition_state(ProfileState::Idle);
        assert!(matches!(prior, ProfileState::Active(..)));
        assert!(matches!(profile.state(), ProfileState::Idle));
    }

    /// An anchor's loss takes its kind and view and leaves the baseline and the prefix, whatever
    /// kind of object takes the name again: the watch has come to rest on nothing, the return is
    /// measured against the baseline, and a view over it is no first read.
    #[test]
    fn the_baseline_and_the_prefix_outlive_the_anchors_loss() {
        let mut tree = Tree::default();
        let dir = tree.ensure_root();
        let resource = tree.ensure_child(dir, "a").expect("a live /");
        let mut profile = at_rest(resource, ResourceKind::Dir);
        profile.replace_prefix(dir);
        let held = listing([("a", file(1, 10))]);
        profile.install_view_dir(Arc::clone(&held));
        let kept = Baseline::Snapshot(TreeSnapshot::Dir(held));

        let _ = profile.take_view();
        profile.discard_anchor(DescentWitness::Appeared);
        assert!(!profile.state().holds_anchor());
        assert_eq!((profile.kind(), profile.has_view()), (None, false));
        assert_eq!(profile.state().finding(), None, "it has come to rest on nothing");
        assert_eq!(profile.prefix(), Some(dir), "it stands where it stood");
        assert_eq!(profile.baseline(), &kept, "the loss leaves the baseline");

        let ended = profile.materialize_anchor(ResourceKind::File).expect("it held no anchor");
        assert_eq!(ended.witness(), DescentWitness::Appeared, "as its loss saw its path");
        profile.install_view_file(empty_leaf_entry());
        assert_eq!(profile.baseline(), &kept, "the return is no first read");
        assert!(profile.differs());
        let diff = profile.net_diff();
        let relative_paths = |entries: &[specter_core::EntryRef]| -> Vec<CompactString> {
            entries.iter().map(|e| e.relative.clone()).collect()
        };
        assert_eq!(
            (relative_paths(&diff.deleted), relative_paths(&diff.created)),
            (vec!["a".into()], vec!["".into()])
        );
    }

    /// Holding the anchor ends the wait: the Profile rests classified by the kind it is handed, a
    /// file's or a directory's, with no view yet, and what the watch had come to rest on and seen
    /// of its path is handed back.
    #[test]
    fn materialize_anchor_classifies_and_hands_back_what_the_watch_met() {
        let resource = ResourceId::default();
        let met = DescentFinding::Absent(resource);
        for kind in [ResourceKind::Dir, ResourceKind::File] {
            let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
            let _ = profile.wait_on(met);
            profile.note_incomplete();

            let ended = profile.materialize_anchor(kind).expect("it held no anchor");

            assert_eq!((ended.finding(), ended.witness()), (Some(met), DescentWitness::Appeared));
            assert!(matches!(profile.state(), ProfileState::Idle));
            assert_eq!(profile.kind(), Some(kind));
            assert!(!profile.has_view(), "held, not yet read");
            assert_eq!(profile.baseline(), &Baseline::Unset);
            profile.note_incomplete();
            assert!(matches!(profile.state(), ProfileState::Idle), "nothing where it holds one");
        }
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "the Profile holds its anchor already")]
    fn materialize_anchor_panics_where_the_anchor_is_held() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);
        let _ = profile.materialize_anchor(ResourceKind::Dir);
    }

    /// `ResourceKind::Unknown` is defensively dead: a look, a listing and a stat each say a file or
    /// a directory, and a debug build trips the `debug_assert!`.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "a look, a listing and a stat say a kind")]
    fn materialize_anchor_unknown_kind_is_defensively_dead() {
        let resource = ResourceId::default();
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        let _ = profile.materialize_anchor(ResourceKind::Unknown);
    }

    #[test]
    fn pre_fire_burst_mut_some_only_on_pre_fire_and_mutation_persists() {
        let resource = ResourceId::default();
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);

        assert!(profile.pre_fire_burst_mut().is_none(), "Pending has no pre-fire");
        let _ = profile.materialize_anchor(ResourceKind::Dir);
        assert!(profile.pre_fire_burst_mut().is_none(), "Idle has no pre-fire");
        profile.transition_state(active_post_fire());
        assert!(profile.pre_fire_burst_mut().is_none(), "PostFire has no pre-fire");

        profile.transition_state(active_pre_fire());
        let burst = profile.pre_fire_burst_mut().expect("PreFire carries the payload");
        burst.deadline = Deadline::Reached;
        assert_eq!(
            profile.pre_fire_burst_mut().expect("still PreFire").deadline,
            Deadline::Reached,
            "mutation through the projection persists",
        );
    }

    #[test]
    fn post_fire_burst_mut_some_only_on_post_fire_and_mutation_persists() {
        let resource = ResourceId::default();
        let mut profile = at_rest(resource, ResourceKind::Dir);

        assert!(profile.post_fire_burst_mut().is_none(), "Idle has no post-fire");
        profile.transition_state(active_pre_fire());
        assert!(profile.post_fire_burst_mut().is_none(), "PreFire has no post-fire");

        profile.transition_state(active_post_fire());
        let burst = profile.post_fire_burst_mut().expect("PostFire carries the payload");
        burst.residual.named.note(EntryNote::File(Arc::from(Path::new("/w/anchor"))));
        assert_eq!(
            held(&profile.post_fire_burst_mut().expect("still PostFire").residual.named.files),
            [Path::new("/w/anchor")],
            "mutation through the projection persists",
        );
    }

    #[test]
    fn delegators_route_to_profile_state() {
        let resource = ResourceId::default();

        // take_probe delegates to ProfileState::take_probe: taking the slot of a walk in flight idles
        // the machine state (the take is the linear consume, so the slot is never dropped armed).
        let mut first = at_rest(resource, ResourceKind::Dir);
        let correlation = ProbeCorrelation::from(7);
        first.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                PostFirePhase::Rebasing {
                    slot: ProbeSlot::armed(correlation),
                    target: resource,
                    obligation: ProofObligation::WholeSubtree,
                    sent: Instant::now(),
                },
                Residual::default(),
            ))),
            BurstFinish::ReturnToIdle,
        ));
        assert_eq!(first.take_probe(), Some(correlation));
        assert_eq!(first.take_probe(), None, "delegate idled the slot");

        // mark/clear_active_for_reap delegate the bool semantics; the mark carries the floor.
        let mut second = at_rest(resource, ResourceKind::Dir);
        assert!(!second.mark_deferred_reap(SETTLE), "Idle cannot be marked");
        assert!(!second.clear_deferred_reap(), "Idle has nothing to clear");
        second.transition_state(active_pre_fire());
        assert!(second.mark_deferred_reap(SETTLE), "Active flips to Reap");
        assert_eq!(
            second.state().burst_finish(),
            Some(BurstFinish::Reap { settle: SETTLE }),
            "the zombie carries its departed Sub's settle",
        );
        assert!(second.clear_deferred_reap(), "zombie revived");
        assert!(!second.clear_deferred_reap(), "nothing left to clear");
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
        let mut unclassified = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
        assert!(unclassified.take_view().is_none(), "Unclassified has no view");
    }

    /// Guarded random walk over the public anchor mutators, asserting after every op that the
    /// projection surface stays consistent with the underlying sum, that a view implies a baseline,
    /// and that a Profile is classified exactly while it holds its anchor. The snapshot-shape
    /// invariant is *structural* (no representable `AnchorClassification` violates it) — these
    /// assertions are the defense-in-depth tripwire that would catch a future flat-field regression
    /// or a projection bug. Guards respect each mutator's documented precondition so a step trips
    /// the consistency check, never a precondition `debug_assert!`. Deterministic xorshift64 PRNG,
    /// seed pinned in the fn name; 16 fresh Profiles.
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
        fn assert_invariants(profile: &Profile, op: &str) {
            let view = profile.view();
            if let (Some(kind), Some(snapshot)) = (profile.kind(), &view) {
                assert_eq!(
                    matches!(kind, ResourceKind::Dir),
                    is_dir(snapshot),
                    "kind/view variant after {op}",
                );
            }
            assert_eq!(
                profile.has_view(),
                view.is_some(),
                "has_view disagrees with view() after {op}"
            );
            assert_eq!(
                profile.view_dir().is_some(),
                matches!(&view, Some(TreeSnapshot::Dir(_))),
                "view_dir disagrees with view() after {op}",
            );
            assert_eq!(
                profile.baseline_dir().is_some(),
                matches!(profile.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))),
                "baseline_dir disagrees with baseline() after {op}",
            );
            assert!(
                !(profile.has_view() && matches!(profile.baseline(), Baseline::Unset)),
                "a view with no baseline after {op}",
            );
            if matches!(profile.anchor, AnchorClassification::Unclassified) {
                assert_eq!(profile.kind(), None, "Unclassified ⇒ kind None after {op}");
                assert!(view.is_none(), "Unclassified ⇒ no view after {op}");
            }
            assert_eq!(
                profile.kind().is_some(),
                profile.state().holds_anchor(),
                "classified exactly while it holds its anchor, after {op}",
            );
        }

        let mut master = XorShift64(0x5EED_F00D_D1CE_C0DE);
        let resource = ResourceId::default();

        for _ in 0..16 {
            let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS);
            let mut generator = XorShift64(master.next_u64() | 1);
            assert_invariants(&profile, "construction");

            for _ in 0..512 {
                // Ops 0..=5 are the six anchor mutators (install_dir / install_file / discard /
                // materialize / rebase / take_view); ops 6..=8 move a Profile that holds its anchor
                // between rest and its burst.
                let holds = profile.state().holds_anchor();
                match generator.below(9) {
                    0 => {
                        // Precondition: it holds a directory anchor.
                        if profile.kind() == Some(ResourceKind::Dir) {
                            profile.install_view_dir(empty_dir_snapshot());
                            assert_invariants(&profile, "install_view_dir");
                        }
                    }
                    1 => {
                        if profile.kind() == Some(ResourceKind::File) {
                            profile.install_view_file(empty_leaf_entry());
                            assert_invariants(&profile, "install_view_file");
                        }
                    }
                    2 => {
                        // Precondition: at rest, its view taken.
                        if matches!(profile.state(), ProfileState::Idle) {
                            let _ = profile.take_view();
                            profile.discard_anchor(DescentWitness::Appeared);
                            assert_invariants(&profile, "discard_anchor");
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
                            let _ = profile.materialize_anchor(kind);
                            assert_invariants(&profile, "materialize_anchor");
                        }
                    }
                    4 => {
                        // Precondition: a live view to settle.
                        if profile.has_view() {
                            profile.rebase_baseline(Path::new("/anchor"));
                            assert_invariants(&profile, "rebase_baseline");
                        }
                    }
                    5 => {
                        // Total across the sum, no precondition: Unclassified ⇒ no-op `None`;
                        // File/Dir ⇒ takes the view, leaving the baseline untouched.
                        profile.take_view();
                        assert_invariants(&profile, "take_view");
                    }
                    6 if holds => {
                        profile.transition_state(ProfileState::Idle);
                        assert_invariants(&profile, "transition_state(Idle)");
                    }
                    7 if holds => {
                        profile.transition_state(active_pre_fire());
                        assert_invariants(&profile, "transition_state(PreFire)");
                    }
                    8 if holds => {
                        profile.transition_state(active_post_fire());
                        assert_invariants(&profile, "transition_state(PostFire)");
                    }
                    _ => {}
                }
            }
        }
    }
}
