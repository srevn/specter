//! Bursts built by hand in a chosen phase, with the runs and paths they carry, for tests of the
//! carriers themselves.

use crate::testkit::key;
use crate::{
    CorrelationId, EntryNotes, PathScope, PathSet, PostFireBurst, PostFirePhase, PreFireBurst,
    PreFirePhase, ProbeSlot, ProofObligation, Residual, ResourceId, Run, SubRef, SubRun, TimerId,
};
use smallvec::smallvec;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The timer `number`.
#[must_use]
pub fn timer(number: u64) -> TimerId {
    TimerId::from(number)
}

/// The watch `w<number>`, declared.
#[must_use]
pub fn sub_ref(number: u64) -> SubRef {
    SubRef { id: key(number), name: format!("w{number}").into(), minted_by: None }
}

/// Sub `number`'s share of the `len` Effects whose correlations follow on from `first`.
#[must_use]
pub fn share(number: u64, first: u64, len: u32) -> SubRun {
    let len = NonZeroU32::new(len).expect("a share holds an Effect");
    SubRun::new(sub_ref(number), CorrelationId::from(first), len)
}

/// The run of `len` Effects whose correlations follow on from `first`, all one Sub's.
#[must_use]
pub fn run(first: u64, len: u32) -> Run {
    Run::new(smallvec![share(1, first, len)]).expect("a run holds a share")
}

/// What `set` holds, in its order.
#[must_use]
pub fn held(set: &PathSet) -> Vec<&Path> {
    set.iter().map(AsRef::as_ref).collect()
}

/// The [`PathSet`] of `paths` — the canonical fixture for a set of paths a burst reads, their LCA
/// and the root a walk over them takes.
///
/// Paths must be **absolute**, as production's are (a slot's root-materialised `Arc<Path>`): an LCA
/// is shared from the root down, so a relative path is a fixture bug, caught loudly in dev/CI and
/// inert in release (the same discipline as [`dir_snapshot`](crate::testkit::dir_snapshot)'s
/// single-component-name check).
#[must_use]
pub fn path_set(paths: &[&str]) -> PathSet {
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
pub fn batching_burst(timer: TimerId, deadline: TimerId) -> PreFireBurst {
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
pub fn unit_pre(phase: PreFirePhase, deadline: TimerId) -> PreFireBurst {
    let mut burst = batching_burst(deadline, deadline);
    burst.phase = phase;
    burst
}

/// A fired burst awaiting `run`, with nothing left for the burst it restarts.
#[must_use]
pub fn awaiting_post(run: Run) -> PostFireBurst {
    PostFireBurst::new(PostFirePhase::Awaiting(run), Residual::default())
}

/// A rebase in flight that no test answers: its slot idle, whole at a root none resolves.
#[must_use]
pub fn rebasing() -> PostFirePhase {
    PostFirePhase::Rebasing {
        slot: ProbeSlot::default(),
        target: ResourceId::default(),
        obligation: ProofObligation::WholeSubtree,
        sent: Instant::now(),
    }
}
