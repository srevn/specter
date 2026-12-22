//! Where a watch stands with its anchor: the states of its machine, and, while it holds none, what
//! stopped its path and what it has seen of it.

use crate::model::burst::{ActiveBurst, AwaitVerdict, PostFirePhase, PreFirePhase, Residual};
use crate::model::debt::PathScope;
use specter_core::{
    CorrelationId, DescentWitness, EffectOutcome, ProbeCorrelation, ProbeFailure, ResourceId,
    StateLabel, UnwatchableKind, WatchStateDiscriminant,
};
use std::num::NonZeroU32;
use std::path::Path;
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

    /// Delegate to the active burst's post-fire run; `Idle` / `Pending` own none and fold to
    /// [`AwaitVerdict::Unawaited`]. Layered and wildcard-free, as the other burst-carrier delegates
    /// are.
    #[must_use]
    pub(super) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, base: &Path,
    ) -> AwaitVerdict {
        match self {
            Self::Active(burst) => burst.note_effect_completion(correlation, outcome, base),
            Self::Idle | Self::Pending(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Take the live burst's evidence store — the state layer of the park cascade
    /// ([`crate::model::Watch::park_burst_evidence`]). `Active ⇒` delegate to
    /// [`ActiveBurst::take_evidence`]; `Idle | Pending ⇒` an empty take (no burst, no evidence —
    /// the "nothing to park" shape). Wildcard-free, same layered shape as the other burst-carrier
    /// delegates.
    #[must_use]
    pub(super) fn take_burst_evidence(&mut self) -> PathScope {
        match self {
            Self::Active(burst) => burst.take_evidence(),
            Self::Idle | Self::Pending(_) => PathScope::default(),
        }
    }

    /// Take what the live burst leaves the burst it restarts — the state layer of the end's cascade
    /// ([`crate::model::Watch::take_burst_residual`]). `Active ⇒` delegate to
    /// [`ActiveBurst::take_residual`]; `Idle | Pending ⇒` an empty take. Wildcard-free, as
    /// [`Self::take_burst_evidence`] is.
    #[must_use]
    pub(super) fn take_burst_residual(&mut self) -> Residual {
        match self {
            Self::Active(burst) => burst.take_residual(),
            Self::Idle | Self::Pending(_) => Residual::default(),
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

    /// When the state's burst before its fire is next due ([`crate::model::PreFireBurst::due`]);
    /// never in any other state.
    #[must_use]
    pub(crate) fn due(&self) -> Option<Instant> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst)) => burst.due(),
            Self::Idle | Self::Pending(_) | Self::Active(ActiveBurst::PostFire(_)) => None,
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
    pub(super) const fn descent_state_mut(&mut self) -> Option<&mut DescentState> {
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
    /// A removal leaves them running, in the run [`crate::model::Watch::into_orphan_run`] keeps by
    /// these arms. An awaited run has one out: its last completion moves its burst on in the step
    /// that counts it ([`crate::model::burst::Run::outstanding`]).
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
        match self {
            Self::Active(ActiveBurst::PostFire(burst)) => {
                matches!(burst.phase, PostFirePhase::Awaiting(_)) && burst.absorbed.is_some()
            }
            Self::Active(ActiveBurst::PreFire(_)) | Self::Idle | Self::Pending(_) => false,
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
    pub(super) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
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
    use super::{DescentState, WatchState};
    use crate::model::burst::{
        ActiveBurst, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase, Reach, Residual,
        StableReason,
    };
    use crate::model::debt::EntryNotes;
    use crate::model::probe::ProbeSlot;
    use crate::testkit::{batching_burst, rebasing, run};
    use specter_core::{DescentWitness, EntryPath, ProbeCorrelation, ProofObligation};
    use std::time::Instant;

    fn pending() -> WatchState {
        WatchState::Pending(DescentState::new(DescentWitness::Unobserved))
    }

    /// `is_draining` is true exactly on `Active(PreFire(Draining))`.
    #[test]
    fn is_draining_is_true_only_on_active_pre_fire_draining() {
        // Active PreFire Draining — true.
        let draining = WatchState::Active(ActiveBurst::PreFire(Box::new(PreFireBurst {
            phase: PreFirePhase::Draining,
            ..batching_burst()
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
                ..batching_burst()
            }))),
            WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst()))),
            WatchState::Active(ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                PostFirePhase::Awaiting(run(1, 1)),
                &StableReason::Natural,
                Residual::default(),
            )))),
            WatchState::Active(ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                rebasing(),
                &StableReason::Natural,
                Residual::default(),
            )))),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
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
            ..batching_burst()
        })));
        assert_eq!(reading.probe_correlation(), Some(correlation));

        // take_probe consumes exactly once and idles the slot.
        assert_eq!(reading.take_probe(), Some(correlation));
        assert_eq!(reading.probe_correlation(), None, "slot idled after take");
        assert_eq!(reading.take_probe(), None, "second take is a None no-op");

        let resting = WatchState::Active(ActiveBurst::PreFire(Box::new(batching_burst())));
        for mut state in [WatchState::Idle, pending(), resting] {
            assert_eq!(state.probe_correlation(), None, "{state:?}");
            assert_eq!(state.take_probe(), None, "{state:?}");
        }
    }
}
