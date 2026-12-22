//! The engine's test fixtures: [`Harness`], the engine over one stated disk, the requests a test
//! attaches by, the drivers of the pure step (`dispatch`), and the bursts built by hand (`burst`).
//!
//! Gated behind the `testkit` feature; the drivers and the bursts, behind the crate's own test build
//! too, are its unit tests' alone.
//!
//! Discipline: a fn drives the engine and returns what its caller reads next; it asserts only what
//! the step it drives must do, so a failure there is a setup bug. [`assert_invariants`] alone asserts
//! what every step leaves true, so a failure there is the engine's. Topology, the timeline and the
//! test's claim stay at the call site — the harness drives, the test proves.

#[cfg(test)]
mod burst;
#[cfg(test)]
mod dispatch;
pub mod harness;
pub mod invariants;

#[cfg(test)]
pub(crate) use burst::{batching_burst, opened, path_scope, paths, rebasing, run, walk};
#[cfg(test)]
pub(crate) use dispatch::{
    answer_probe, asks, first_probe_correlation, probe_correlation, probe_requests, probes,
    seed_to_idle_with,
};
pub use harness::{Disk, DiskWatcher, Harness, probe_response, watches};
pub use invariants::assert_invariants;

use specter_core::{
    AttachPath, ClassSet, EffectScope, PatternSpec, SettleSpec, SpawnSpec, SubtreeScan,
    WatchFailure, WatchParameters, WatchRequest, WatchTarget,
};
use std::time::Duration;

/// Debounce window every fixture uses.
pub const SETTLE: Duration = Duration::from_millis(100);
/// Force-fire ceiling every fixture uses.
pub const MAX_SETTLE: Duration = Duration::from_secs(6);
/// The two together: what the bursts of every fixture's watch are timed by.
pub const SETTLE_SPEC: SettleSpec = SettleSpec { settle: SETTLE, max_settle: MAX_SETTLE };
/// The empty event mask (a watch that bursts only from its own anchor).
///
/// No watch speaks for the subtree, so every closing read reads it whole, and a change no event
/// announced is a surprise its window reopens for.
pub const NO_EVENTS: ClassSet = ClassSet::EMPTY;
/// Production-realistic `EffectScope::SubtreeRoot` events mask: both classes of a subtree's proof,
/// so a closing read reads the chains of what was said and what is owed.
pub const DEFAULT_EVENTS: ClassSet = ClassSet::DEFAULT_SUBTREE_ROOT;
/// A watch refused for want of a descriptor: `EMFILE`, 24 on every supported kernel, written as a
/// number since the engine keeps no `libc`.
pub const PRESSURE: WatchFailure = WatchFailure::Pressure { errno: 24 };

/// The fixtures' watch at `anchor`.
///
/// Its watch scans the default (unbounded) subtree, heard by [`NO_EVENTS`], debounced at [`SETTLE`]
/// and bounded at [`MAX_SETTLE`], and launches `/bin/true` for the subtree. A request is plain
/// fields: a pin that needs another value writes it over this one.
#[must_use]
pub fn anchor_request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest {
        name: name.into(),
        target: WatchTarget::Path(AttachPath::parse(anchor).expect("valid test path")),
        scan: SubtreeScan::builder().build(),
        events: NO_EVENTS,
        parameters: WatchParameters {
            settle: SETTLE_SPEC,
            spawn: SpawnSpec::new(specter_core::testkit::true_program(), EffectScope::SubtreeRoot),
        },
    }
}

/// The fixtures' dynamic watch over `pattern`.
///
/// Each match it mints reads the default (unbounded) subtree scan, heard by [`NO_EVENTS`], debounced
/// at [`SETTLE`] and bounded at [`MAX_SETTLE`], launching `/bin/true`; its own walk reads the
/// pattern's chain alone. A request is plain fields: a pin that needs another scope, mask, scan or
/// program writes it over this one.
#[must_use]
pub fn discovery_request(name: &str, pattern: &str) -> WatchRequest {
    WatchRequest {
        name: name.into(),
        target: WatchTarget::Pattern(PatternSpec::parse(pattern).expect("valid test pattern")),
        scan: SubtreeScan::builder().build(),
        events: NO_EVENTS,
        parameters: WatchParameters {
            settle: SETTLE_SPEC,
            spawn: SpawnSpec::new(specter_core::testkit::true_program(), EffectScope::SubtreeRoot),
        },
    }
}
