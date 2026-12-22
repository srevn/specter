//! Bursts built by hand, and the runs, paths and phases they carry, for tests of the carriers
//! themselves and of what holds them.

use super::SETTLE_SPEC;
use crate::model::{PathScope, PostFirePhase, PreFireBurst, Run, ViewDebt, Walk, WindowOpening};
use specter_core::{CorrelationId, EntryPath, ProbeCorrelation, WindowOrigin, WindowTrigger};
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

/// The paths `scope` holds, in its order.
///
/// Panics on the whole subtree, which holds every path and names none.
#[must_use]
pub(crate) fn paths(scope: &PathScope) -> Vec<&Path> {
    let PathScope::Paths(paths) = scope else { panic!("the whole subtree, not some paths") };
    paths.iter().map(AsRef::as_ref).collect()
}

/// The [`PathScope`] of `paths` — the canonical fixture for what a view is owed, what a run failed
/// or absorbed, and what a walk is sent to read.
///
/// Paths must be **absolute**, as production's are (a slot's root-materialised `Arc<Path>`): an LCA
/// is shared from the root down, so a relative path is a fixture bug, caught loudly in dev/CI and
/// inert in release (the same discipline as [`dir_snapshot`](specter_core::testkit::dir_snapshot)'s
/// single-component-name check).
#[must_use]
pub(crate) fn path_scope(paths: &[&str]) -> PathScope {
    let paths = paths.iter().map(|path| {
        debug_assert!(
            path.starts_with('/'),
            "path_scope: '{path}' must be an absolute path \
             (production captures a root-materialised Arc<Path>)",
        );
        Arc::from(Path::new(path))
    });
    PathScope::Paths(paths.collect())
}

/// A burst born now over a view none of which is read, timed by [`SETTLE_SPEC`], which nothing asked
/// for quiet: it rests for its close, due at its birth.
#[must_use]
pub(crate) fn batching_burst() -> PreFireBurst {
    PreFireBurst::new(&ViewDebt::new(), None, None, Instant::now(), SETTLE_SPEC)
}

/// A window `by` opened at `at`, at no one entry.
#[must_use]
pub(crate) const fn opened(at: Instant, by: WindowTrigger) -> WindowOpening {
    WindowOpening { at, origin: WindowOrigin { by, path: None } }
}

/// A walk rooted at the anchor, sent at `sent`, that no test answers.
#[must_use]
pub(crate) fn walk(sent: Instant) -> Walk {
    Walk { correlation: ProbeCorrelation::default(), root: EntryPath::BASE, sent }
}

/// A rebase in flight that no test answers.
#[must_use]
pub(crate) fn rebasing() -> PostFirePhase {
    PostFirePhase::Rebasing { walk: walk(Instant::now()), opened: None }
}
