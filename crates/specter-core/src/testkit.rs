//! Pure test fixtures.
//!
//! Gated behind the `testkit` feature so the module never leaks into release builds. Inherits
//! `unsafe_code = forbid` from `specter-core` — the fixtures here are pure too.

pub mod builders;
pub mod effect;
pub mod prober;
pub mod program;

pub use builders::{
    anchor_ok, covered, covered_at, denied, dir_snapshot, dir_snapshot_nested,
    dir_snapshot_nested_at, entry_path, file_leaf, key, leaf, non_zero, proven, uncovered,
};
pub use effect::effect;
pub use prober::{anchor_file_request, subtree_walk, target_path};
pub use program::{predicate_then_program, single_exec_program, true_program};
