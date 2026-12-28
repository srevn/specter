//! `specter-core` — types and traits shared by the engine, the actors, and the binary. Zero I/O, no
//! syscalls, no clock: a time it holds is a file's.

// Stricter than the workspace default (`deny`). `forbid` cannot be lifted at any inner scope, so no
// unsafe code compiles in this crate (or in `core::testkit`, which inherits).
#![forbid(unsafe_code)]

pub mod effect;

mod account;
mod action;
mod diagnostic;
mod diff;
mod glob;
mod hash;
mod ids;
mod inode;
mod name;
mod path;
mod pattern;
mod prober;
mod request;
mod scan;
mod sink;
mod snapshot;
mod template;
mod watcher;
mod words;

pub use account::{
    AbsorbAccount, BurstAccount, Holder, Sample, ScopeAccount, StateAccount, StateLabel,
    UnwatchedAccount, WindowAccount, millis,
};
pub use action::{Action, ExecAction, MultiStage};
pub use diagnostic::{
    AbsorbMode, ClaimKind, ConfigRefusal, DetachReason, Diagnostic, DiagnosticTag, Line, LossyPath,
    MatchEntry, PathWitness, ReloadTrigger, WatchRefusal, WindowOrigin, WindowTrigger,
};
pub use diff::{Diff, EntryRef, Rename};
pub use effect::{Effect, EffectCompletion, EffectOutcome, EffectTarget, Failures, Termination};
pub use glob::{Glob, GlobError};
pub use ids::{CorrelationId, ProbeCorrelation, ResourceId, WatchId};
pub use inode::FsIdentity;
pub use name::{WatchName, WatchNameError};
pub use path::{AttachPath, AttachPathError, EntryPath};
pub use pattern::{MatchChain, PatternError, PatternSpec};
pub use prober::{
    NonEmptyPathSet, ProbeFailure, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse,
    ProofAuthority, ProofObligation, SubtreeWalk,
};
pub use request::{
    EffectScope, SettleSpec, SpawnSpec, WantedWatch, WatchParameters, WatchRequest, WatchSet,
    WatchTarget,
};
pub use scan::{Denial, ScanConfig, ScanPath, SubtreeScan};
pub use sink::SendError;
pub use snapshot::{
    ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryStat, LeafEntry, PriorDir,
    ResourceKind, Stamp, UnwatchableKind, diff_dir_pair, diff_leaf, keeping, listing_at, splice,
};
pub use template::{ArgPart, ArgTemplate, Placeholder, TemplateError};
pub use watcher::{
    ClassSet, Departure, FsEvent, LookOutcome, WatchFailure, WatchOutcome, Watcher, WatcherEvent,
};

#[cfg(feature = "testkit")]
pub mod testkit;
