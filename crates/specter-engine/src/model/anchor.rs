//! What a watch knows of its anchor: while it holds none, what stopped its path and what it has seen
//! of it; while it holds it, the tree as last read, what of it a burst that gave up left owed, and
//! the burst it is in.

use crate::model::burst::{ActiveBurst, PostFirePhase, PreFirePhase};
use crate::model::debt::PathScope;
use crate::model::snapshot::TreeSnapshot;
use specter_core::{
    DescentWitness, ProbeCorrelation, ProbeFailure, ResourceId, ResourceKind, StateLabel,
    UnwatchableKind, WatchStateDiscriminant,
};
use std::num::NonZeroU32;
use std::time::Instant;

/// Watch state machine.
///
/// At most one read is in flight a watch, by representation: its correlation lives in the one
/// [`ProbeSlot`] of the phase that sent it, a burst's `Verifying` before its fire or its `Rebasing`
/// past it, and a watch is in one phase. The response handler routes by that phase, gates on
/// [`Self::probe_correlation`], and consumes by disarming that slot once ([`Self::take_probe`]).
///
/// [`ProbeSlot`]: crate::model::ProbeSlot
#[derive(Debug)]
pub(crate) enum WatchState {
    /// It holds no anchor. Between steps it rests where its path stopped; inside a step's round it
    /// may hold a claim on its anchor that awaits its answer.
    Pending(DescentState),
    /// It holds its anchor.
    Held(HeldAnchor),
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
            Self::Pending(_) => WatchStateDiscriminant::Pending,
            Self::Held(held) => match held.burst() {
                None => WatchStateDiscriminant::Idle,
                Some(ActiveBurst::PreFire(_)) => WatchStateDiscriminant::ActivePreFire,
                Some(ActiveBurst::PostFire(_)) => WatchStateDiscriminant::ActivePostFire,
            },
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
            Self::Pending(descent) => descent.label(),
            Self::Held(held) => match held.burst() {
                None => StateLabel::Idle,
                Some(ActiveBurst::PreFire(burst)) => match &burst.phase {
                    PreFirePhase::Batching { .. } => StateLabel::Batching,
                    PreFirePhase::Verifying { .. } => StateLabel::Verifying,
                    PreFirePhase::Draining => StateLabel::Draining,
                },
                Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                    PostFirePhase::Awaiting(_) => StateLabel::Awaiting,
                    PostFirePhase::Rebasing { .. } => StateLabel::Rebasing,
                },
            },
        }
    }

    /// Whether the watch holds its anchor.
    #[must_use]
    pub(crate) const fn holds_anchor(&self) -> bool {
        matches!(self, Self::Held(_))
    }

    /// What stopped the watch's path where it last came to rest; `None` where it has not, or holds
    /// its anchor.
    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        match self {
            Self::Pending(descent) => descent.finding,
            Self::Held(_) => None,
        }
    }

    /// The burst the watch is in; `None` where it rests, or holds no anchor.
    #[must_use]
    pub(crate) const fn burst(&self) -> Option<&ActiveBurst> {
        match self {
            Self::Pending(_) => None,
            Self::Held(held) => held.burst(),
        }
    }

    /// The `&mut` mirror of [`Self::burst`], for the watch's edges that write inside its burst.
    pub(super) const fn burst_mut(&mut self) -> Option<&mut ActiveBurst> {
        match self {
            Self::Pending(_) => None,
            Self::Held(held) => held.burst.as_mut(),
        }
    }

    /// True iff the watch's burst is held in `Draining`.
    #[must_use]
    pub(crate) const fn is_draining(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => matches!(burst.phase, PreFirePhase::Draining),
            Some(ActiveBurst::PostFire(_)) | None => false,
        }
    }

    /// When the watch's burst before its fire is next due ([`crate::model::PreFireBurst::due`]);
    /// never past it, nor where it is in none.
    #[must_use]
    pub(crate) fn due(&self) -> Option<Instant> {
        match self.burst()? {
            ActiveBurst::PreFire(burst) => burst.due(),
            ActiveBurst::PostFire(_) => None,
        }
    }

    /// True iff the watch's burst is past its conclusion: held in `Draining`, where it concluded
    /// and holds its fire back, or past its fire.
    #[must_use]
    pub(crate) const fn has_concluded(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => matches!(burst.phase, PreFirePhase::Draining),
            Some(ActiveBurst::PostFire(_)) => true,
            None => false,
        }
    }

    /// How many commands of the run the watch awaits have not ended; `None` where it awaits none. A
    /// removal leaves them running, in the run [`crate::model::Watch::into_orphan_run`] keeps by
    /// these arms. An awaited run has one out: its last completion moves its burst on in the step
    /// that counts it ([`crate::model::burst::Run::outstanding`]).
    #[must_use]
    pub(crate) const fn outstanding(&self) -> Option<NonZeroU32> {
        match self.burst() {
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Awaiting(run) => NonZeroU32::new(run.outstanding()),
                PostFirePhase::Rebasing { .. } => None,
            },
            Some(ActiveBurst::PreFire(_)) | None => None,
        }
    }

    /// Whether the watch awaits its run, a command of it still out ([`Self::outstanding`]). Until
    /// its last completion the watch gives up nothing: what is found of its anchor meanwhile waits
    /// for the read after the run.
    #[must_use]
    pub(crate) const fn awaits_run(&self) -> bool {
        self.outstanding().is_some()
    }

    /// Whether the run the watch awaits absorbs what is said while its commands run, as one the
    /// deadline forced does not ([`crate::model::PostFireBurst::absorbed`]).
    #[must_use]
    pub(crate) const fn absorbs(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PostFire(burst)) => {
                matches!(burst.phase, PostFirePhase::Awaiting(_)) && burst.absorbed.is_some()
            }
            Some(ActiveBurst::PreFire(_)) | None => false,
        }
    }

    /// The correlation of the watch's read in flight, or `None` where it has none: the two phases
    /// that send a read, `Verifying` and `Rebasing`, answer from their armed slot; every other (and
    /// a disarmed slot) yields `None`.
    #[must_use]
    pub(crate) const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => match &burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.correlation(),
                PostFirePhase::Awaiting(_) => None,
            },
            None => None,
        }
    }

    /// Disarm the slot of the phase that holds the watch's read and return its correlation — the
    /// single state-level consume. Total: the two phases that send a read disarm their slot; every
    /// other (and an already-disarmed slot) is a `None` no-op. The disarm leaves the phase intact —
    /// only the slot empties — so a route computed before this call stays valid after it.
    #[must_use]
    pub(super) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        match self.burst_mut() {
            Some(ActiveBurst::PreFire(burst)) => match &mut burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.disarm(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Some(ActiveBurst::PostFire(burst)) => match &mut burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.disarm(),
                PostFirePhase::Awaiting(_) => None,
            },
            None => None,
        }
    }
}

/// What a watch holds of its anchor.
///
/// It is given up whole: the anchor's loss hands it back ([`crate::model::Watches::lose_anchor`]),
/// and another object under the name takes its place, its burst alone standing ([`Self::replace`]).
/// The baseline is no part of it ([`crate::model::Baseline`]).
#[derive(Debug)]
pub(crate) struct HeldAnchor {
    pub(super) view: AnchorView,
    /// What a burst that gave up left owed a read, its walk having read nothing: the next burst takes
    /// it at its birth ([`crate::model::Watch::take_owed`]), and each of its closing reads reads
    /// it. Dropped with the burst that ended, the region it names would be taken from the view, its
    /// mtime unmoved, at every read after: loud once, then never read again.
    ///
    /// Nothing polls for it: it waits for the next change the watch hears, as a watch that rests on
    /// a refusal does ([`DescentFinding::is_refusal`]), so a region that stays unreadable is asked
    /// for once a change.
    pub(super) owed: PathScope,
    /// The burst it is in; `None` where it rests. The registry's edges alone move it between the
    /// two, or across its fire, each filing the watch by the burst it then holds
    /// ([`crate::model::Watches`]). What holds a `Draining` one back is kept nowhere: it is asked
    /// of the live tree and the registry at each consult ([`crate::coverage::is_held`]).
    pub(super) burst: Option<ActiveBurst>,
}

impl HeldAnchor {
    /// An object of `kind`, as its kernel watch was put on it: nothing of it read, nothing owed,
    /// and at rest.
    pub(super) fn new(kind: ResourceKind) -> Self {
        Self { view: AnchorView::Unread(kind), owed: PathScope::default(), burst: None }
    }

    /// Hold another object in its place, of `kind`. The burst stands, but for what it was told of
    /// the last object ([`crate::model::PreFireBurst::forget`]); the rest of what was held of that
    /// one is handed back.
    pub(super) fn replace(&mut self, kind: ResourceKind) -> Self {
        let mut last = std::mem::replace(self, Self::new(kind));
        self.burst = last.burst.take();
        if let Some(ActiveBurst::PreFire(burst)) = &mut self.burst {
            burst.forget();
        }
        last
    }

    /// The anchor's kind: what its kernel watch was put on, then what was read there.
    #[must_use]
    pub(crate) const fn kind(&self) -> ResourceKind {
        match &self.view {
            AnchorView::Unread(kind) => *kind,
            AnchorView::Read(tree) => tree.kind(),
        }
    }

    /// The tree at the anchor as last read whole; `None` where no read has read it.
    #[must_use]
    pub(crate) const fn view(&self) -> Option<&TreeSnapshot> {
        match &self.view {
            AnchorView::Unread(_) => None,
            AnchorView::Read(tree) => Some(tree),
        }
    }

    /// What a burst that gave up left owed a read — see the field doc.
    #[must_use]
    pub(crate) const fn owed(&self) -> &PathScope {
        &self.owed
    }

    /// The burst the watch is in; `None` where it rests.
    #[must_use]
    pub(crate) const fn burst(&self) -> Option<&ActiveBurst> {
        self.burst.as_ref()
    }
}

/// The tree at an anchor a watch holds, by whether a read has read it. The anchor's kind is read
/// off either ([`HeldAnchor::kind`]), so none beside it can disagree.
#[derive(Debug)]
pub(super) enum AnchorView {
    /// No read has read it: it is of the kind its kernel watch was put on.
    Unread(ResourceKind),
    /// As the last read that read it whole hands it back. A directory's entries are also the
    /// membership of the claims the watch holds under it, which a view let go gives back by them
    /// ([`crate::graft::release_view`]).
    Read(TreeSnapshot),
}

/// What a watch without its anchor last came to rest on, and what it has seen of its path.
///
/// Nothing of a look down its path is kept: a descent is a step's, and between steps the watch rests.
#[derive(Debug)]
pub(crate) struct DescentState {
    /// What stopped its path where it last came to rest: none until it has, since the watch was
    /// founded or lost its anchor. A prefix that moves or goes leaves it, so a watch that finds its
    /// anchor after it rested says so wherever it stood since.
    pub(super) finding: Option<DescentFinding>,
    /// `Appeared` once its path was seen incomplete: an anchor found after that appeared. Never back,
    /// and never by an event: a listing's note names no entry, so it cannot tell the awaited name
    /// from a sibling's.
    pub(super) witness: DescentWitness,
}

impl DescentState {
    /// The state of a watch that has not come to rest, having seen `witness` of its path.
    pub(super) const fn new(witness: DescentWitness) -> Self {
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
    /// The slot refused its watch, as the Tree holds ([`crate::model::Tree::refusal`]).
    Refused(ResourceId),
    /// The anchor refused its read.
    Denied(ResourceId),
}

impl DescentFinding {
    /// The slot it was met at.
    #[must_use]
    pub(crate) const fn resource(self) -> ResourceId {
        match self {
            Self::Absent(resource)
            | Self::Unwatchable(resource, _)
            | Self::Failed(resource, _)
            | Self::Refused(resource)
            | Self::Denied(resource) => resource,
        }
    }

    /// Whether it is a refusal, which says nothing of the path and which no new registration puts
    /// in doubt; any other is an absence, the path seen incomplete.
    #[must_use]
    pub(crate) const fn is_refusal(self) -> bool {
        match self {
            Self::Failed(..) | Self::Refused(_) | Self::Denied(_) => true,
            Self::Absent(_) | Self::Unwatchable(..) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DescentState, HeldAnchor, WatchState};
    use crate::model::burst::{
        ActiveBurst, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase, Reach, Residual,
        StableReason,
    };
    use crate::model::debt::EntryNotes;
    use crate::model::probe::ProbeSlot;
    use crate::testkit::{awaiting, batching_burst, rebasing, run};
    use specter_core::{
        DescentWitness, EntryPath, ProbeCorrelation, ProofObligation, ResourceKind,
    };
    use std::time::Instant;

    fn pending() -> WatchState {
        WatchState::Pending(DescentState::new(DescentWitness::Unobserved))
    }

    /// At rest over a directory nothing has read.
    fn resting() -> WatchState {
        WatchState::Held(HeldAnchor::new(ResourceKind::Dir))
    }

    /// [`resting`]'s watch, in `burst`.
    fn in_burst(burst: ActiveBurst) -> WatchState {
        WatchState::Held(HeldAnchor { burst: Some(burst), ..HeldAnchor::new(ResourceKind::Dir) })
    }

    /// A burst before its fire, in `phase`.
    fn pre_fire(phase: PreFirePhase) -> ActiveBurst {
        ActiveBurst::PreFire(Box::new(PreFireBurst { phase, ..batching_burst() }))
    }

    /// A burst past its fire, in `phase`.
    fn post_fire(phase: PostFirePhase) -> ActiveBurst {
        let burst = PostFireBurst::new(phase, &StableReason::Natural, Residual::default());
        ActiveBurst::PostFire(Box::new(burst))
    }

    /// A closing read of the whole tree in flight, under `slot`.
    fn verifying(slot: ProbeSlot) -> PreFirePhase {
        PreFirePhase::Verifying {
            reach: Reach::Close,
            slot,
            root: EntryPath::BASE,
            covers: EntryNotes::default(),
            obligation: ProofObligation::WholeSubtree,
            sent: Instant::now(),
        }
    }

    /// `is_draining` is true of a burst in `Draining`, and of nothing else.
    #[test]
    fn is_draining_is_true_only_in_draining() {
        assert!(in_burst(pre_fire(PreFirePhase::Draining)).is_draining());
        for state in [
            pending(),
            resting(),
            in_burst(ActiveBurst::PreFire(Box::new(batching_burst()))),
            in_burst(pre_fire(verifying(ProbeSlot::default()))),
            in_burst(awaiting(run(1, 1))),
            in_burst(post_fire(rebasing())),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
    }

    /// `probe_correlation` projects the slot of the phase that sent a read, on either side of the
    /// fire; `take_probe` consumes it once and idles it. Both are total: a watch without its anchor,
    /// one at rest and a burst in any other phase hold no slot.
    #[test]
    fn probe_correlation_and_take_probe_track_the_slot_of_the_phase_that_reads() {
        let correlation = ProbeCorrelation::from(42);
        let rebase = PostFirePhase::Rebasing {
            slot: ProbeSlot::armed(correlation),
            root: EntryPath::BASE,
            obligation: ProofObligation::WholeSubtree,
            sent: Instant::now(),
        };
        let reads = [pre_fire(verifying(ProbeSlot::armed(correlation))), post_fire(rebase)];
        for mut reading in reads.map(in_burst) {
            assert_eq!(reading.probe_correlation(), Some(correlation));
            assert_eq!(reading.take_probe(), Some(correlation));
            assert_eq!(reading.probe_correlation(), None, "slot idled after take");
            assert_eq!(reading.take_probe(), None, "second take is a None no-op");
        }
        for mut state in [
            pending(),
            resting(),
            in_burst(ActiveBurst::PreFire(Box::new(batching_burst()))),
            in_burst(awaiting(run(1, 1))),
        ] {
            assert_eq!(state.probe_correlation(), None, "{state:?}");
            assert_eq!(state.take_probe(), None, "{state:?}");
        }
    }
}
