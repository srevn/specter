//! `specter-core` — types and traits shared by the engine, the actors, and the binary. Zero I/O, no
//! syscalls, no time except `Instant` passed in.

// Stricter than the workspace default (`deny`). `forbid` cannot be lifted at any inner scope, so no
// unsafe code compiles in this crate (or in `core::testkit`, which inherits).
#![forbid(unsafe_code)]

pub mod effect;
pub mod hash;
pub mod program;

mod account;
mod burst;
mod diagnostic;
mod diff;
mod identity;
mod ids;
mod inode;
mod pattern;
mod probe;
mod prober;
mod profile;
mod request;
mod scan;
mod sink;
mod snapshot;
mod sub;
mod tree;
mod view;
mod watcher;
mod words;

pub use account::{
    BurstAccount, Holder, Sample, ScopeAccount, StateLabel, UnwatchedAccount, WatchState,
    WindowAccount, millis,
};
pub use burst::{
    ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PathSet, PostFireBurst,
    PostFirePhase, PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Residual, Run, RunEnd,
    StableReason, SubRun, TimerKind, Window, WindowOpening, WindowReopening, quiescence_verdict,
    reopens,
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
pub use identity::{DISCOVERY_SETTLE, ProfileIdentity};
pub use ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
pub use inode::FsIdentity;
pub use pattern::{PatternError, PatternSpec};
pub use probe::ProbeSlot;
pub use prober::{
    NonEmptyPathSet, ProbeFailure, ProbeOutcome, ProbeRequest, ProbeResponse, ProofAuthority,
    ProofObligation,
};
pub use profile::{
    AbsorbWindow, AnchorClaim, Baseline, BurstFinish, DescentRemaining, DescentState,
    DetachLifecycle, Profile, ProfileMap, ProfileState,
};
pub use program::{ActionProgram, ArgPart, ArgTemplate, ExecAction, Placeholder};
pub use request::{
    EffectScope, SpawnSpec, SubAttachRequest, SubAttachTarget, SubParameters, SubRegistryDiff,
};
pub use scan::{
    Denial, GlobError, GlobPattern, ScanConfig, ScanPath, SubtreeScan, SubtreeScanBuilder,
};
pub use sink::SendError;
pub use snapshot::{
    ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryStat, LeafEntry, PriorDir,
    ResourceKind, Stamp, UnwatchableKind, diff_dir_pair, diff_leaf, keeping, listing_at, splice,
};
pub use sub::{
    FireHistory, MintNarration, MintSpec, MintState, Reaction, RemovedSub, Sub, SubRegistry,
};
pub use tree::{AttachPathError, ContribKey, Release, Resource, Tree, TreePath};
pub use view::{TreeSnapshot, diff_tree};
pub use watcher::{ClassSet, Departure, FsEvent, WatchFailure, WatchOutcome, Watcher};

#[cfg(feature = "testkit")]
pub mod testkit;
