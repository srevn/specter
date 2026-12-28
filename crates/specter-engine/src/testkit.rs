//! The engine's test fixtures: [`Harness`], the engine over one stated disk, the requests a test
//! attaches by, and the reader of what a step asks the sensor (`asks`).
//!
//! Gated behind the `testkit` feature; the last, behind the crate's own test build too, is its unit
//! tests' alone.
//!
//! Discipline: a fn drives the engine and returns what its caller reads next; it asserts only what
//! the step it drives must do, so a failure there is a setup bug. [`assert_invariants`] alone asserts
//! what every step leaves true, so a failure there is the engine's. Topology, the timeline and the
//! test's claim stay at the call site — the harness drives, the test proves.

#[cfg(test)]
mod asks;
pub mod harness;
pub mod invariants;

#[cfg(test)]
pub(crate) use asks::asks;
pub use harness::{Harness, probe_response, watches};
pub use invariants::assert_invariants;

use crate::Moment;
use specter_core::testkit::{true_actions, watch_name};
use specter_core::{
    AttachPath, ClassSet, EffectScope, PatternSpec, SettleSpec, SpawnSpec, SubtreeScan,
    WatchFailure, WatchParameters, WatchRequest, WatchTarget,
};
use std::num::NonZeroU32;
use std::time::{Duration, Instant, SystemTime};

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

/// When a step is taken at `instant`, the wall clock at the epoch then.
#[must_use]
pub const fn moment(instant: Instant) -> Moment {
    Moment { instant, wall: SystemTime::UNIX_EPOCH }
}

/// The scan that lists its anchor's own entries alone.
#[must_use]
pub fn one_level() -> SubtreeScan {
    SubtreeScan { max_depth: Some(NonZeroU32::MIN), ..SubtreeScan::default() }
}

/// The fixtures' watch at `anchor`.
///
/// Its watch scans the default (unbounded) subtree, heard by [`NO_EVENTS`], debounced at [`SETTLE`]
/// and bounded at [`MAX_SETTLE`], and launches `/bin/true` for the subtree. A request is plain
/// fields: a pin that needs another value writes it over this one.
#[must_use]
pub fn anchor_request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest {
        name: watch_name(name),
        target: WatchTarget::Path(AttachPath::parse(anchor).expect("valid test path")),
        scan: SubtreeScan::default(),
        events: NO_EVENTS,
        parameters: WatchParameters {
            settle: SETTLE_SPEC,
            spawn: SpawnSpec { actions: true_actions(), scope: EffectScope::SubtreeRoot },
        },
    }
}

/// The fixtures' dynamic watch over `pattern`.
///
/// Each match it mints reads the default (unbounded) subtree scan, heard by [`NO_EVENTS`], debounced
/// at [`SETTLE`] and bounded at [`MAX_SETTLE`], launching `/bin/true`; its own walk reads the
/// pattern's chain alone. A request is plain fields: a pin that needs another scope, mask, scan or
/// actions writes them over this one.
#[must_use]
pub fn discovery_request(name: &str, pattern: &str) -> WatchRequest {
    WatchRequest {
        name: watch_name(name),
        target: WatchTarget::Pattern(PatternSpec::parse(pattern).expect("valid test pattern")),
        scan: SubtreeScan::default(),
        events: NO_EVENTS,
        parameters: WatchParameters {
            settle: SETTLE_SPEC,
            spawn: SpawnSpec { actions: true_actions(), scope: EffectScope::SubtreeRoot },
        },
    }
}
