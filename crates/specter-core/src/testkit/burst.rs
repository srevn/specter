//! Bursts built by hand in a chosen phase, with the runs and paths they carry, for tests of the
//! carriers themselves.

use crate::{
    CorrelationId, Named, Owed, PathSet, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    ProbeSlot, ProofObligation, Residual, ResourceId, Run, SubId, SubRef, SubRun, TimerId,
};
use slotmap::KeyData;
use smallvec::smallvec;
use std::num::NonZeroU32;
use std::path::Path;
use std::time::{Duration, Instant};

/// The timer `n`.
#[must_use]
pub fn tid(n: u64) -> TimerId {
    TimerId::from(n)
}

/// The watch `w<n>`, declared.
#[must_use]
pub fn sub_ref(n: u64) -> SubRef {
    SubRef { id: SubId::from(KeyData::from_ffi(n)), name: format!("w{n}").into(), minted_by: None }
}

/// Sub `n`'s share of the `len` Effects whose correlations follow on from `first`.
#[must_use]
pub fn share(n: u64, first: u64, len: u32) -> SubRun {
    let len = NonZeroU32::new(len).expect("a share holds an Effect");
    SubRun::new(sub_ref(n), CorrelationId::from(first), len)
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

/// A Standard burst told nothing, resting for its close on `timer`.
#[must_use]
pub fn batching_burst(timer: TimerId, deadline: TimerId) -> PreFireBurst {
    PreFireBurst::new(
        deadline,
        Named::default(),
        Owed::default(),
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
    PreFireBurst { phase, ..batching_burst(deadline, deadline) }
}

/// A fired burst awaiting `run`, with nothing left for the burst it restarts.
#[must_use]
pub fn awaiting_post(run: Run) -> PostFireBurst {
    PostFireBurst::new(PostFirePhase::Awaiting(run), Residual::default())
}

/// A rebase in flight that no test answers: its slot empty, whole at a root none resolves.
#[must_use]
pub fn rebasing() -> PostFirePhase {
    PostFirePhase::Rebasing {
        slot: ProbeSlot::empty(),
        target: ResourceId::default(),
        obligation: ProofObligation::WholeSubtree,
        sent: Instant::now(),
    }
}
