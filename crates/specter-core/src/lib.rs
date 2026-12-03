//! `specter-core` — types and traits shared by the engine, the actors, and the binary. I1: zero I/O,
//! no syscalls, no time except `Instant` passed in.

// Stricter than the workspace default (`deny`). `forbid` cannot be lifted at any inner scope, making
// I1 a compile-time guarantee for this crate (and for `core::testkit`, which inherits).
#![forbid(unsafe_code)]

pub mod effect;
pub mod hash;
pub mod program;

mod burst;
mod diag;
mod diff;
mod fs_id;
mod ids;
mod input;
mod op;
mod output;
mod pattern;
mod probe;
mod profile;
mod resource;
mod scan_config;
mod snapshot;
mod sub;
mod tree;

pub use burst::{
    ActiveBurst, AwaitVerdict, Deadline, Failures, Named, Noted, Opened, Owed, PathSet,
    PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Reopened,
    Residual, Run, RunEnd, StableReason, SubRun, TimerKind, Unsettled, Window, quiescence_verdict,
    reopens,
};
pub use diag::{
    BurstHelper, ClaimKind, DetachReason, Diagnostic, Forced, SpliceFailureCause, SubRef,
};
pub use diff::{Diff, EntryRef, Rename};
pub use effect::{
    Effect, EffectCommon, EffectCompletion, EffectKey, EffectOutcome, EffectTarget, SendError,
    Termination,
};
pub use fs_id::FsIdentity;
pub use ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
pub use input::{Departure, FsEvent, Input, OverflowScope};
pub use op::{
    NonEmptyPathSet, ProbeFailure, ProbeOp, ProbeOutcome, ProbeRequest, ProbeResponse,
    ProofAuthority, ProofObligation, WatchFailure, WatchOp, WatchOutcome, WatchResponse,
};
pub use output::{ProbeOps, SortedEffects, StepOutput, StepOutputParts};
pub use pattern::{PatternError, PatternSpec};
pub use probe::ProbeSlot;
pub use profile::{
    AbsorbMode, AbsorbWindow, AnchorClaim, Baseline, BurstFinish, DescentEntry, DescentRemaining,
    DescentState, DescentWitness, DetachLifecycle, Profile, ProfileMap, ProfileState,
    ProfileStateDiscriminant, ReapTrigger, StateLabel,
};
pub use program::{ActionProgram, ArgPart, ArgTemplate, ExecAction, Placeholder};
pub use resource::{ContribKey, Resource, ResourceKind, ResourceRole, UnwatchableKind};
pub use scan_config::{
    ConfigError, DISCOVERY_SETTLE, Denial, GlobPattern, ProfileIdentity, ScanConfig, SubtreeScan,
    SubtreeScanBuilder,
};
pub use snapshot::EntryKind;
pub use snapshot::tree::{
    ChildEntry, DirChild, DirMeta, DirSnapshot, EntryStat, LeafEntry, PriorDir, SpliceResult,
    Stamp, TreeSnapshot, diff_dir_pair, diff_leaf, diff_tree, keeping, splice, subtree_at_dir,
};
pub use sub::{
    ClassSet, EffectScope, FireHistory, MintEntry, MintNarration, MintSpec, MintState, Reaction,
    Removed, SpawnSpec, Sub, SubAttachAnchor, SubAttachRequest, SubAttachTarget, SubParams,
    SubRegistry, SubRegistryDiff,
};
pub use tree::{AttachPathError, FS_ROOT_SEGMENT, Release, StaleIdError, Tree, TreePath};

#[cfg(feature = "testkit")]
pub mod testkit;
