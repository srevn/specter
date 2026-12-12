//! What the engine keeps between steps.
//!
//! An item is as wide as its widest reader, or a signature that carries it: `pub(crate)` where
//! another module of the engine reads it, `pub(super)` where only another file of the model does,
//! private where its own file alone does. What the engine's edge carries is `pub`, and the crate's
//! root exports it.

mod burst;
mod identity;
mod probe;
mod profile;
mod snapshot;
mod sub;
mod tree;

pub(crate) use burst::{
    ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PathSet, PostFirePhase,
    PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Run, StableReason, SubRun, WindowOpening,
    WindowReopening, quiescence_verdict, reopens,
};
pub use burst::{RunEnd, TimerKind};
pub(crate) use identity::ProfileIdentity;
pub(crate) use probe::ProbeSlot;
pub use profile::{AbsorbWindow, Baseline};
pub(crate) use profile::{
    AnchorClaim, BurstFinish, DescentRemaining, DescentState, DetachLifecycle, Profile, ProfileMap,
    ProfileState,
};
pub use snapshot::TreeSnapshot;
pub use sub::FireHistory;
pub(crate) use sub::{MintNarration, MintSpec, Reaction, Sub, SubRegistry};
pub(crate) use tree::{ContribKey, Release, Resource, Tree, TreePath};
