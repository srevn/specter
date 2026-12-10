//! `specter-core` — types and traits shared by the engine, the actors, and the binary. Zero I/O, no
//! syscalls, no time except `Instant` passed in.

// Stricter than the workspace default (`deny`). `forbid` cannot be lifted at any inner scope, so no
// unsafe code compiles in this crate (or in `core::testkit`, which inherits).
#![forbid(unsafe_code)]

pub mod effect;
pub mod hash;
pub mod program;

mod burst;
mod diagnostic;
mod diff;
mod ids;
mod inode;
mod input;
mod op;
mod output;
mod pattern;
mod probe;
mod profile;
mod resource;
mod scan;
mod snapshot;
mod sub;
mod tree;
mod words;

pub use burst::{
    ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PathSet, PostFireBurst,
    PostFirePhase, PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Residual, Run, RunEnd,
    StableReason, SubRun, TimerKind, Window, WindowOpening, WindowReopening, quiescence_verdict,
    reopens,
};
pub use diagnostic::{
    AbsorbMode, BurstHelper, ClaimKind, DescentEntry, DescentWitness, DetachReason, Diagnostic,
    ForcedWindow, LossyPath, MintEntry, ProfileStateDiscriminant, ReapTrigger, SpliceFailureCause,
    SubRef, WindowTrigger,
};
pub use diff::{Diff, EntryRef, Rename};
pub use effect::{
    Effect, EffectCompletion, EffectKey, EffectOutcome, EffectTarget, Failures, SendError,
    Termination,
};
pub use ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
pub use inode::FsIdentity;
pub use input::{Departure, FsEvent, Input};
pub use op::{
    NonEmptyPathSet, ProbeFailure, ProbeOp, ProbeOutcome, ProbeRequest, ProbeResponse,
    ProofAuthority, ProofObligation, WatchFailure, WatchOp, WatchOutcome, WatchResponse,
};
pub use output::{ProbeOps, SortedEffects, StepOutput, StepOutputParts};
pub use pattern::{PatternError, PatternSpec};
pub use probe::ProbeSlot;
pub use profile::{
    AbsorbWindow, AnchorClaim, Baseline, BurstFinish, DescentRemaining, DescentState,
    DetachLifecycle, Profile, ProfileMap, ProfileState, StateLabel,
};
pub use program::{ActionProgram, ArgPart, ArgTemplate, ExecAction, Placeholder};
pub use resource::{ContribKey, Resource, ResourceRole};
pub use scan::{
    DISCOVERY_SETTLE, Denial, GlobError, GlobPattern, ProfileIdentity, ScanConfig, ScanPath,
    SubtreeScan, SubtreeScanBuilder,
};
pub use snapshot::{
    ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryStat, LeafEntry, PriorDir,
    ResourceKind, SpliceResult, Stamp, TreeSnapshot, UnwatchableKind, diff_dir_pair, diff_leaf,
    diff_tree, keeping, splice, subtree_at_dir,
};
pub use sub::{
    ClassSet, EffectScope, FireHistory, MintNarration, MintSpec, MintState, Reaction, RemovedSub,
    SpawnSpec, Sub, SubAttachAnchor, SubAttachRequest, SubAttachTarget, SubParameters, SubRegistry,
    SubRegistryDiff,
};
pub use tree::{AttachPathError, FS_ROOT_SEGMENT, Release, Tree, TreePath};

#[cfg(feature = "testkit")]
pub mod testkit;
