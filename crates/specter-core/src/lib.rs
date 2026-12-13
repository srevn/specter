//! `specter-core` — types and traits shared by the engine, the actors, and the binary. Zero I/O, no
//! syscalls, no time except `Instant` passed in.

// Stricter than the workspace default (`deny`). `forbid` cannot be lifted at any inner scope, so no
// unsafe code compiles in this crate (or in `core::testkit`, which inherits).
#![forbid(unsafe_code)]

pub mod effect;
pub mod hash;
pub mod program;

mod account;
mod diagnostic;
mod diff;
mod ids;
mod inode;
mod path;
mod pattern;
mod prober;
mod request;
mod scan;
mod sink;
mod snapshot;
mod watcher;
mod words;

pub use account::{
    BurstAccount, Holder, Sample, ScopeAccount, StateLabel, UnwatchedAccount, WatchState,
    WindowAccount, millis,
};
pub use diagnostic::{
    AbsorbMode, BurstHelper, ClaimKind, DescentEntry, DescentWitness, DetachReason, Diagnostic,
    ForcedWindow, LossyPath, MintEntry, ProfileStateDiscriminant, ReapTrigger, SubRef,
    WindowTrigger,
};
pub use diff::{Diff, EntryRef, Rename};
pub use effect::{
    Effect, EffectCompletion, EffectKey, EffectOutcome, EffectTarget, Failures, Termination,
};
pub use ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
pub use inode::FsIdentity;
pub use path::{AttachPath, AttachPathError};
pub use pattern::{MatchChain, PatternError, PatternSpec};
pub use prober::{
    NonEmptyPathSet, ProbeFailure, ProbeOutcome, ProbeRequest, ProbeResponse, ProofAuthority,
    ProofObligation,
};
pub use program::{ActionProgram, ArgPart, ArgTemplate, ExecAction, Placeholder};
pub use request::{
    EffectScope, SpawnSpec, SubAttachRequest, SubAttachTarget, SubParameters, SubRegistryDiff,
    WatchSet,
};
pub use scan::{
    Denial, GlobError, GlobPattern, ScanConfig, ScanPath, SubtreeScan, SubtreeScanBuilder,
};
pub use sink::SendError;
pub use snapshot::{
    ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryStat, LeafEntry, PriorDir,
    ResourceKind, Stamp, UnwatchableKind, diff_dir_pair, diff_leaf, keeping, listing_at, splice,
};
pub use watcher::{ClassSet, Departure, FsEvent, WatchFailure, WatchOutcome, Watcher};

#[cfg(feature = "testkit")]
pub mod testkit;
