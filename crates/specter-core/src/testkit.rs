//! Pure test fixtures.
//!
//! Gated behind the `testkit` feature so the module never leaks into release builds. Inherits
//! `unsafe_code = forbid` from `specter-core` — the fixtures here are pure too.

pub mod action;
pub mod builders;
pub mod disk;
pub mod effect;
pub mod line;
pub mod name;
pub mod prober;
pub mod request;
pub mod scan;

pub use action::{exec, exec_actions, true_actions};
pub use builders::{
    anchor_ok, covered, covered_at, denied, dir_snapshot, dir_snapshot_nested,
    dir_snapshot_nested_at, entry_path, file_leaf, key, leaf, non_zero, proven, uncovered,
};
pub use disk::{Disk, DiskWatcher};
pub use effect::effect;
pub use line::line;
pub use name::watch_name;
pub use prober::{anchor_file_request, root_path, subtree_walk};
pub use request::wanted_watch;
pub use scan::globs;
