//! Bursts built by hand in a chosen phase, with the runs and paths they carry, for tests of the
//! carriers themselves and of what holds them.

use crate::model::{
    ActiveBurst, EntryNotes, PathScope, PathSet, PostFirePhase, PreFireBurst, PreFirePhase,
    ProbeSlot, Run, WatchState,
};
use specter_core::{CorrelationId, EntryPath, ProofObligation, TimerId};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The timer `number`.
#[must_use]
pub(crate) fn timer(number: u64) -> TimerId {
    TimerId::from(number)
}

/// The per-file run of the `len` Effects whose correlations follow on from `first`, each handed a
/// file named by its place.
#[must_use]
pub(crate) fn run(first: u64, len: u32) -> Run {
    let files = (0..len).map(|place| EntryPath::BASE.child(&place.to_string())).collect();
    Run::with_files(CorrelationId::from(first), files).expect("a run holds an Effect")
}

/// A watch's state past its fire, awaiting `run`.
#[must_use]
pub(crate) fn awaiting(run: Run) -> WatchState {
    WatchState::Active(ActiveBurst::PostFire(Box::new(
        batching_burst(timer(1), timer(1)).into_post_fire(run),
    )))
}

/// What `set` holds, in its order.
#[must_use]
pub(crate) fn held(set: &PathSet) -> Vec<&Path> {
    set.iter().map(AsRef::as_ref).collect()
}

/// The [`PathSet`] of `paths` — the canonical fixture for a set of paths a burst reads, their LCA
/// and the root a walk over them takes.
///
/// Paths must be **absolute**, as production's are (a slot's root-materialised `Arc<Path>`): an LCA
/// is shared from the root down, so a relative path is a fixture bug, caught loudly in dev/CI and
/// inert in release (the same discipline as [`dir_snapshot`](specter_core::testkit::dir_snapshot)'s
/// single-component-name check).
#[must_use]
pub(crate) fn path_set(paths: &[&str]) -> PathSet {
    paths
        .iter()
        .map(|path| {
            debug_assert!(
                path.starts_with('/'),
                "path_set: '{path}' must be an absolute path \
                 (production captures a root-materialised Arc<Path>)",
            );
            Arc::from(Path::new(path))
        })
        .collect()
}

/// A Standard burst told nothing, resting for its close on `timer`.
#[must_use]
pub(crate) fn batching_burst(timer: TimerId, deadline: TimerId) -> PreFireBurst {
    PreFireBurst::new(
        deadline,
        EntryNotes::default(),
        PathScope::default(),
        None,
        Instant::now(),
        false,
        Duration::ZERO,
        |_| timer,
    )
}

/// A burst told nothing on `deadline`, in `phase`.
#[must_use]
pub(crate) fn unit_pre(phase: PreFirePhase, deadline: TimerId) -> PreFireBurst {
    let mut burst = batching_burst(deadline, deadline);
    burst.phase = phase;
    burst
}

/// A rebase in flight that no test answers: its slot idle, of its anchor's whole tree.
#[must_use]
pub(crate) fn rebasing() -> PostFirePhase {
    PostFirePhase::Rebasing {
        slot: ProbeSlot::default(),
        root: EntryPath::BASE,
        obligation: ProofObligation::WholeSubtree,
        sent: Instant::now(),
    }
}
