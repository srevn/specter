//! The drivers of the pure step and the readers of what it hands back, for the crate's unit tests
//! alone: an [`Engine`] is stepped with no round, so a step's watch asks go unanswered and no watch
//! looks down its path, and its Profiles and slots are named by their numbers.

use super::SETTLE;
use crate::model::{ActiveBurst, Deadline, PreFirePhase, ProfileState, Resource, Tree};
use crate::{Engine, Input, ProbeOp, StepOutput};
use specter_core::testkit::proven;
use specter_core::{
    ClassSet, Diagnostic, DirSnapshot, ProbeCorrelation, ProbeOutcome, ProbeRequest, ProbeResponse,
    ProfileId, ResourceId, TimerId,
};
use std::sync::Arc;
use std::time::Instant;

/// Blanket-drain every timer due at `at`, stepping each.
///
/// Returns every [`Diagnostic`] the drained steps emit, in step order: most callers drive the engine
/// for its side effects and drop the return, but a pin that must observe a diagnostic raised while
/// a timer fires — a breach surfacing only on the timer-driven transition, say — binds it (and can
/// assert its absence too). Not `#[must_use]`: the drain is the point, the diagnostics are a
/// byproduct.
///
/// This is the *parked-siblings* drain discipline: correct when any co-Profile in flight holds no
/// timer expirable at `at` (a Verifying Profile has no settle timer; a Draining one holds only its
/// `MAX_SETTLE` deadline, far past a `start + SETTLE*2` confirm window). A Seed is driven by its
/// own id ([`seed_to_idle`]) instead, precisely so a blanket drain here cannot disturb it.
pub(crate) fn drain_due(engine: &mut Engine, at: Instant) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    while let Some(due) = engine.pop_expired(at) {
        let out = engine
            .dispatch(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id }, at);
        diagnostics.extend(out.diagnostics);
    }
    diagnostics
}

/// Answer the probe `profile` has in flight with `outcome`, at `at`: a walk's or a file anchor's,
/// whatever the outcome says it read.
pub(crate) fn answer_probe(
    engine: &mut Engine, profile: ProfileId, outcome: ProbeOutcome, at: Instant,
) -> StepOutput {
    let correlation = engine.probe_correlation(profile).expect("a probe in flight");
    engine
        .dispatch(Input::ProbeResponse(ProbeResponse { owner: profile, correlation, outcome }), at)
}

/// The requests `out` sends its reads with, in owner order: its `Probe` ops' requests.
pub(crate) fn probe_requests(out: &StepOutput) -> impl DoubleEndedIterator<Item = &ProbeRequest> {
    out.probe_ops().values().filter_map(|op| match op {
        ProbeOp::Probe { request } => Some(request),
        ProbeOp::Cancel { .. } => None,
    })
}

/// Whether `out` sends a read for `profile`.
#[must_use]
pub(crate) fn probes(out: &StepOutput, profile: ProfileId) -> bool {
    matches!(out.probe_ops().get(&profile), Some(ProbeOp::Probe { .. }))
}

/// What `out` asks the sensor, in slot order, as the round puts it against `tree`: each slot it owes
/// a word on, beside the union the slot's watch is asked for, or `None` where no claim holds the
/// slot and it is let go ([`Engine::answer_watches`]).
pub(crate) fn asks(tree: &Tree, out: &StepOutput) -> Vec<(ResourceId, Option<ClassSet>)> {
    out.asks
        .keys()
        .map(|&resource| {
            (resource, tree.get(resource).filter(|r| r.is_claimed()).map(Resource::events_union))
        })
        .collect()
}

/// The correlation of the first read `out` sends ([`probe_requests`]).
#[must_use]
pub(crate) fn first_probe_correlation(out: &StepOutput) -> Option<ProbeCorrelation> {
    probe_requests(out).next().map(ProbeRequest::correlation)
}

/// Read `id`'s `Active(PreFire(Batching))` settle-timer id, or panic with the actual state.
///
/// Stepping a Batching burst by *its own* id (rather than a blanket drain) keeps a multi-Profile
/// setup's sibling Profiles untouched.
#[must_use]
pub(crate) fn settle_timer(engine: &Engine, id: ProfileId) -> TimerId {
    let profile = engine.profiles.get(id).unwrap();
    match profile.pre_fire_burst().map(|burst| &burst.phase) {
        Some(PreFirePhase::Batching { timer, .. }) => *timer,
        _ => panic!("expected {id:?} in Active(PreFire(Batching)), got {:?}", profile.state()),
    }
}

/// Read `id`'s armed pre-fire deadline timer id, or panic with the actual state: stepping it fires
/// the burst's bound deterministically.
#[must_use]
pub(crate) fn deadline_timer(engine: &Engine, id: ProfileId) -> TimerId {
    let profile = engine.profiles.get(id).unwrap();
    match profile.pre_fire_burst().map(|burst| burst.deadline) {
        Some(Deadline::Armed(timer)) => timer,
        _ => panic!(
            "expected {id:?} in Active(PreFire) with its deadline armed, got {:?}",
            profile.state()
        ),
    }
}

/// Drive a fresh cold Seed burst for `profile` through its quiescence verdict to pinned `Idle`,
/// answering its read at its birth with `outcome`.
///
/// The cold Seed burst pins on the first `Authoritative` response: a first read is the baseline, so
/// its answer is not sorted, its window is closed, and the fold reaches
/// `Stable(StableReason::Natural)` over a view equal to its baseline, and the burst finishes to Idle.
/// A Seed reads at its birth — no Batching settle to drain on the way in.
///
/// `start` is the instant the Seed burst was constructed; the probe response steps at `start +
/// SETTLE` (one settle window past its birth so later bursts get a clean rebase window). Returns
/// the step instant so the caller rebases later bursts past it. A fresh Seed emits no Effects.
#[must_use]
pub(crate) fn seed_to_idle_with(
    engine: &mut Engine, profile: ProfileId, outcome: ProbeOutcome, start: Instant,
) -> Instant {
    let at = start + SETTLE;
    let out = answer_probe(engine, profile, outcome, at);
    assert!(
        out.effects().is_empty(),
        "a fresh Seed never fires an Effect (single Authoritative pin)",
    );
    assert!(
        matches!(engine.profiles.get(profile).unwrap().state(), ProfileState::Idle),
        "one Authoritative Seed sample pins the baseline → Idle for {profile:?}",
    );
    at
}

/// [`seed_to_idle_with`] answering with `proven(snapshot)` — the Dir-anchor common case.
#[must_use]
pub(crate) fn seed_to_idle(
    engine: &mut Engine, profile: ProfileId, snapshot: &Arc<DirSnapshot>, start: Instant,
) -> Instant {
    seed_to_idle_with(engine, profile, proven(Arc::clone(snapshot)), start)
}

/// Answer `profile`'s reads with `make_outcome()` until its burst concludes — fires, seals, defers
/// or parks — and return the concluding read's step.
///
/// Each read — a look a listing's event or a departure owes, or the window's close — is drained
/// `SETTLE * 2` after the last where no read is in flight and answered where it is sent; a look,
/// and a read that shows what the window reopens for (an entry for the first time, a read over no
/// view), is followed by another, as the burst takes it.
///
/// Panics where a few reads do not conclude it: the test chose the answers, so a burst that keeps
/// reopening is a setup bug.
#[must_use]
pub(crate) fn conclude_with(
    engine: &mut Engine, profile: ProfileId, make_outcome: impl Fn() -> ProbeOutcome,
    start: Instant,
) -> StepOutput {
    let mut at = start;
    for _ in 0..4 {
        if engine.probe_correlation(profile).is_none() {
            at += SETTLE * 2;
            drain_due(engine, at);
        }
        let out = answer_probe(engine, profile, make_outcome(), at);
        let rested = matches!(
            engine.profiles.get(profile).map(crate::model::Profile::state),
            Some(ProfileState::Active(ActiveBurst::PreFire(burst), _))
                if matches!(burst.phase, PreFirePhase::Batching { .. })
        );
        if !rested {
            return out;
        }
    }
    panic!("conclude_with: {profile:?}'s burst kept reopening");
}
