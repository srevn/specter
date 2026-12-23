//! What a burst carries, built by hand: a run, a walk, and the paths a read or a run holds.

use crate::watch::{PathScope, Run, Walk};
use specter_core::{CorrelationId, EntryPath, ProbeCorrelation};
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

/// A walk rooted at the anchor, sent at `sent`, that no test answers.
#[must_use]
pub(crate) fn walk(sent: Instant) -> Walk {
    Walk { correlation: ProbeCorrelation::default(), root: EntryPath::BASE, sent }
}
