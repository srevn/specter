//! Pure test fixtures.
//!
//! Gated behind the `testkit` feature so the module never leaks into release builds. Inherits
//! `unsafe_code = forbid` from `specter-core` — the fixtures here are pure too.

pub mod builders;
pub mod burst;
pub mod diagnostics;
pub mod effect;
pub mod input;
pub mod op;
pub mod program;

pub use builders::{
    anchor_ok, covered, covered_at, denied, dir_snapshot, dir_snapshot_nested,
    dir_snapshot_nested_at, empty_program, file_leaf, key, leaf, non_zero, path_set, proven,
    segment_observed, uncovered,
};
pub use burst::{
    awaiting_post, batching_burst, held, rebasing, run, share, sub_ref, timer, unit_pre,
};
pub use diagnostics::first_attached_sub;
pub use effect::effect;
pub use input::{PRESSURE, refused, watch_response};
pub use op::target_path;
pub use program::{predicate_then_program, single_exec_program};
