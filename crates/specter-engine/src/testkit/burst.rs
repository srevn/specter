//! Bursts built by hand, and the runs, paths and phases they carry, for tests of the carriers
//! themselves and of what holds them.

use super::{MAX_SETTLE, SETTLE};
use crate::model::{
    ActiveBurst, EntryNotes, PathScope, PathSet, PostFirePhase, PreFireBurst, ProbeSlot, Run,
    StableReason, WatchState, WindowOpening,
};
use specter_core::{
    CorrelationId, EntryPath, ProofObligation, SettleSpec, WindowOrigin, WindowTrigger,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// The per-file run of the `len` Effects whose correlations follow on from `first`, each handed a
/// file named by its place.
#[must_use]
pub(crate) fn run(first: u64, len: u32) -> Run {
    let files = (0..len).map(|place| EntryPath::BASE.child(&place.to_string())).collect();
    Run::with_files(CorrelationId::from(first), files).expect("a run holds an Effect")
}

/// A watch's state past its fire, awaiting `run`, which a quiet tree started.
#[must_use]
pub(crate) fn awaiting(run: Run) -> WatchState {
    WatchState::Active(ActiveBurst::PostFire(Box::new(
        batching_burst().into_post_fire(run, &StableReason::Natural),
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

/// A Standard burst told nothing, born now under the fixtures' [`SETTLE`] and [`MAX_SETTLE`]: it
/// rests for its close, due at its birth.
#[must_use]
pub(crate) fn batching_burst() -> PreFireBurst {
    let spec = SettleSpec { settle: SETTLE, max_settle: MAX_SETTLE };
    let named = EntryNotes::default();
    PreFireBurst::new(named, PathScope::default(), None, None, Instant::now(), spec)
}

/// A window `by` opened at `at`, at no one entry.
#[must_use]
pub(crate) const fn opened(at: Instant, by: WindowTrigger) -> WindowOpening {
    WindowOpening { at, origin: WindowOrigin { by, path: None } }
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
