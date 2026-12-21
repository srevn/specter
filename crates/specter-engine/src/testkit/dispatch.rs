//! The drivers of the pure step and the readers of what it hands back, for the crate's unit tests
//! alone: an [`Engine`] is stepped with no round, so a step's watch asks go unanswered and no watch
//! looks down its path, and its watches and slots are named by their numbers.

use super::SETTLE;
use crate::model::{Resource, Tree, WatchState};
use crate::{Engine, Input, ProbeOp, StepOutput};
use specter_core::testkit::proven;
use specter_core::{
    ClassSet, DirSnapshot, ProbeCorrelation, ProbeOutcome, ProbeRequest, ProbeResponse, ResourceId,
    WatchId,
};
use std::sync::Arc;
use std::time::Instant;

/// Answer the probe `watch` has in flight with `outcome`, at `at`: a walk's or a file anchor's,
/// whatever the outcome says it read.
pub(crate) fn answer_probe(
    engine: &mut Engine, watch: WatchId, outcome: ProbeOutcome, at: Instant,
) -> StepOutput {
    let correlation = engine.probe_correlation(watch).expect("a probe in flight");
    engine.dispatch(Input::ProbeResponse(ProbeResponse { owner: watch, correlation, outcome }), at)
}

/// The requests `out` sends its reads with, in owner order: its `Probe` ops' requests.
pub(crate) fn probe_requests(out: &StepOutput) -> impl DoubleEndedIterator<Item = &ProbeRequest> {
    out.probe_ops().values().filter_map(|op| match op {
        ProbeOp::Probe { request } => Some(request),
        ProbeOp::Cancel { .. } => None,
    })
}

/// Whether `out` sends a read for `watch`.
#[must_use]
pub(crate) fn probes(out: &StepOutput, watch: WatchId) -> bool {
    matches!(out.probe_ops().get(&watch), Some(ProbeOp::Probe { .. }))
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
    probe_requests(out).next().map(|request| request.correlation)
}

/// Drive a fresh cold Seed burst for `watch` through its quiescence verdict to pinned `Idle`,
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
    engine: &mut Engine, watch: WatchId, outcome: ProbeOutcome, start: Instant,
) -> Instant {
    let at = start + SETTLE;
    let out = answer_probe(engine, watch, outcome, at);
    assert!(
        out.effects().is_empty(),
        "a fresh Seed never fires an Effect (single Authoritative pin)",
    );
    assert!(
        matches!(engine.watches.get(watch).unwrap().state(), WatchState::Idle),
        "one Authoritative Seed sample pins the baseline → Idle for {watch:?}",
    );
    at
}

/// [`seed_to_idle_with`] answering with `proven(snapshot)` — the Dir-anchor common case.
#[must_use]
pub(crate) fn seed_to_idle(
    engine: &mut Engine, watch: WatchId, snapshot: &Arc<DirSnapshot>, start: Instant,
) -> Instant {
    seed_to_idle_with(engine, watch, proven(Arc::clone(snapshot)), start)
}
