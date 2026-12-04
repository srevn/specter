//! Pure test fixtures.
//!
//! Gated behind the `testkit` feature so the module never leaks into release builds. Inherits
//! `unsafe_code = forbid` from `specter-core` — the fixtures here are pure too.

pub mod builders;
pub mod diagnostics;
pub mod input;
pub mod program;

pub use builders::{
    anchor_ok, covered, covered_at, denied, dir_snap, dir_snap_nested, empty_program, file_leaf,
    fresh_profile_id, fresh_profile_ids, leaf, path_set, proven, segment_observed, uncovered,
};
pub use diagnostics::first_attached_sub;
pub use input::{PRESSURE, refused, watch_response};
pub use program::{predicate_then_program, single_exec_program};
