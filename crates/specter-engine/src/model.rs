//! What the engine keeps between steps.
//!
//! An item is as wide as its widest reader, or a signature that carries it: `pub(crate)` where
//! another module of the engine reads it, `pub(super)` where only another file of the model does,
//! private where its own file alone does. What the engine's edge carries is `pub`, and the crate's
//! root exports it.

mod anchor;
mod burst;
mod debt;
mod probe;
mod reaction;
mod snapshot;
mod tree;
mod watch;
mod watches;

pub(crate) use anchor::{DescentFinding, HeldAnchor, WatchState};
pub use burst::RunEnd;
pub(crate) use burst::{
    ActiveBurst, AwaitVerdict, Deadline, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    QuiescenceVerdict, Reach, Run, StableReason, WindowOpening, quiescence_verdict,
};
pub(crate) use debt::{EntryNote, EntryNotes, PathScope, PathSet, WindowReopening, reopens};
pub(crate) use probe::ProbeSlot;
pub use reaction::{AbsorbWindow, FireHistory};
pub(crate) use reaction::{MintNarration, Reaction};
pub use snapshot::TreeSnapshot;
pub(crate) use tree::{ClaimKey, Resource, Tree};
pub use watch::Baseline;
pub(crate) use watch::Watch;
pub(crate) use watches::{OrphanRun, OrphanVerdict, Watches};
