//! `Effect`, [`EffectCompletion`], and friends.
//!
//! No baseline/current snapshot on `Effect`: the engine reads what a run left once it is over rather
//! than trust a snapshot taken at emission time. A diff is carried only when the Sub's program
//! references diff-derived placeholders (Subtree, optional) or the fire is per-stable-file
//! (mandatory).
//!
//! [`EffectCompletion`] is the engine-facing envelope for one effect completion — built by the
//! actuator from the Effect it completes, consumed by the engine via
//! `Input::EffectComplete(EffectCompletion)`.

use crate::diff::Diff;
use crate::ids::{CorrelationId, ProfileId, ResourceId, SubId};
use crate::program::ActionProgram;
use crate::resource::ResourceKind;
use compact_str::CompactString;
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

/// Effect — a command-to-be plus the bookkeeping needed to spawn it and to route its completion.
///
/// The flat fields are irreducible identity scalars (frozen at emit time; `(sub, profile, anchor)`
/// survives any post-emit state churn) plus the substitution payload the actuator-side resolver reads
/// to render argv/env/cwd. The fire *shape* — whole-subtree vs per-stable-file — is the
/// [`EffectTarget`] sum. Every cross-cutting concern ([`key`](Effect::key),
/// [`sort_key`](Effect::sort_key), [`target_path`](Effect::target_path), [`diff`](Effect::diff),
/// [`file`](Effect::file), [`relative`](Effect::relative)) is a derived method, never a stored field,
/// so a stored projection cannot drift from the shape.
///
/// `program` / `anchor_path` / `exclude` are `Arc`-shared so the Effects of one emit call reuse one
/// allocation each.
#[derive(Clone, Debug)]
pub struct Effect {
    pub sub: SubId,
    pub profile: ProfileId,
    /// The Profile's anchor resource (frozen `Profile.resource`). Not derivable from [`Effect::key`]
    /// — `EffectKey::Subtree` does not carry it — so it is an irreducible identity scalar.
    pub anchor: ResourceId,
    /// The Effect's name, which its completion echoes ([`EffectCompletion::of`]) for the
    /// [`crate::Run`] that emitted it to count. The actuator reads it only for the
    /// `SPECTER_CORRELATION` env, the diff tmp file's name and its tracing keys.
    pub correlation: CorrelationId,
    pub forced: bool,
    pub sub_name: CompactString,
    pub program: Arc<ActionProgram>,
    pub anchor_path: Arc<Path>,
    pub anchor_kind: ResourceKind,
    pub exclude: Arc<[CompactString]>,
    pub target: EffectTarget,
}

/// The fire shape of an [`Effect`].
///
/// Named `EffectTarget` (not `EffectScope` — that is `sub.rs`'s user-intent axis) so the two
/// Subtree/PerFile vocabularies stay distinct. Carries the only fields whose meaning differs per
/// shape; shared identity/payload stays flat on [`Effect`].
#[derive(Clone, Debug)]
pub enum EffectTarget {
    /// Whole-subtree fire. `target_path == anchor_path`. `diff` is `Some` iff the Sub needs a
    /// diff-derived placeholder and a baseline existed.
    Subtree { diff: Option<Arc<Diff>> },
    /// Per-stable-file fire. `target_path == anchor_path.join(segment)`. `diff` is mandatory: the
    /// type guarantees the `PerStableFile ⇒ needs_diff` invariant.
    PerFile { resource: ResourceId, segment: CompactString, diff: Arc<Diff> },
}

/// Constructor input for [`Effect`]: what [`Effect::subtree`] and [`Effect::per_file`] share,
/// destructured into the flat fields and never stored.
#[derive(Debug)]
pub struct EffectCommon {
    pub sub: SubId,
    pub profile: ProfileId,
    pub anchor: ResourceId,
    pub correlation: CorrelationId,
    pub forced: bool,
    pub sub_name: CompactString,
    pub program: Arc<ActionProgram>,
    pub anchor_path: Arc<Path>,
    pub anchor_kind: ResourceKind,
    pub exclude: Arc<[CompactString]>,
}

impl Effect {
    /// Whole-subtree Effect. `diff` is `Some` iff the Sub needs a diff-derived placeholder and a
    /// baseline existed.
    #[must_use]
    pub fn subtree(common: EffectCommon, diff: Option<Arc<Diff>>) -> Self {
        Self::from_common(common, EffectTarget::Subtree { diff })
    }

    /// Per-stable-file Effect. `diff` is mandatory.
    #[must_use]
    pub fn per_file(
        common: EffectCommon, resource: ResourceId, segment: CompactString, diff: Arc<Diff>,
    ) -> Self {
        Self::from_common(common, EffectTarget::PerFile { resource, segment, diff })
    }

    /// Single construction choke: destructure the parameter struct into the flat fields and attach
    /// the shape.
    fn from_common(common: EffectCommon, target: EffectTarget) -> Self {
        Self {
            sub: common.sub,
            profile: common.profile,
            anchor: common.anchor,
            correlation: common.correlation,
            forced: common.forced,
            sub_name: common.sub_name,
            program: common.program,
            anchor_path: common.anchor_path,
            anchor_kind: common.anchor_kind,
            exclude: common.exclude,
            target,
        }
    }

    /// The key its completion is routed by ([`EffectCompletion::key`]).
    #[must_use]
    pub const fn key(&self) -> EffectKey {
        match &self.target {
            EffectTarget::Subtree { .. } => {
                EffectKey::Subtree { sub: self.sub, profile: self.profile }
            }
            EffectTarget::PerFile { resource, .. } => {
                EffectKey::PerFile { sub: self.sub, profile: self.profile, resource: *resource }
            }
        }
    }

    /// Total order for [`crate::output::StepOutput`] effects: Subtree keys on the anchor resource,
    /// PerFile on the file resource. Replay determinism depends on this being stable.
    ///
    /// No `ProfileId` in the tuple. `SubId` already determines the Profile (`Sub.profile` is
    /// functional), so adding it cannot refine the partition. [`EffectKey::PerFile`] carries it for
    /// an unrelated reason — that key routes a completion to its Profile.
    #[must_use]
    pub const fn sort_key(&self) -> (SubId, ResourceId) {
        let resource = match &self.target {
            EffectTarget::Subtree { .. } => self.anchor,
            EffectTarget::PerFile { resource, .. } => *resource,
        };
        (self.sub, resource)
    }

    /// Spawn `target_path`. Subtree borrows `anchor_path` (no alloc); PerFile joins the segment at
    /// call time, keeping the `PathBuf` allocation at the resolve boundary.
    #[must_use]
    pub fn target_path(&self) -> Cow<'_, Path> {
        match &self.target {
            EffectTarget::Subtree { .. } => Cow::Borrowed(&*self.anchor_path),
            EffectTarget::PerFile { segment, .. } => {
                Cow::Owned(self.anchor_path.join(segment.as_str()))
            }
        }
    }

    /// A per-file Effect's file, its path under the anchor; `None` for a subtree Effect.
    #[must_use]
    pub const fn file(&self) -> Option<&CompactString> {
        match &self.target {
            EffectTarget::Subtree { .. } => None,
            EffectTarget::PerFile { segment, .. } => Some(segment),
        }
    }

    /// `${specter.relative}` / `SPECTER_RELATIVE_PATH` source: [`Self::file`], empty for a subtree
    /// Effect.
    #[must_use]
    pub fn relative(&self) -> &str {
        self.file().map_or("", CompactString::as_str)
    }

    /// Uniform diff access: PerFile always `Some`, Subtree conditional.
    #[must_use]
    pub const fn diff(&self) -> Option<&Arc<Diff>> {
        match &self.target {
            EffectTarget::Subtree { diff } => diff.as_ref(),
            EffectTarget::PerFile { diff, .. } => Some(diff),
        }
    }
}

/// The key a completion is routed by: the Sub, its Profile, and a per-file Effect's file.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EffectKey {
    PerFile { sub: SubId, profile: ProfileId, resource: ResourceId },
    Subtree { sub: SubId, profile: ProfileId },
}

impl EffectKey {
    /// The Profile the completion is routed to.
    #[must_use]
    pub const fn profile(&self) -> ProfileId {
        match *self {
            Self::PerFile { profile, .. } | Self::Subtree { profile, .. } => profile,
        }
    }

    /// The Sub the Effect was emitted for.
    #[must_use]
    pub const fn sub(&self) -> SubId {
        match *self {
            Self::PerFile { sub, .. } | Self::Subtree { sub, .. } => sub,
        }
    }
}

/// Terminal outcome of an Effect's plan at the engine boundary.
///
/// The engine routes on `Ok` against `Failed` alone: what a failed Effect was handed stays out of
/// the baseline ([`crate::PostFireBurst::failed`]). The [`Termination`] payload says how it failed,
/// which its Sub's share of the run keeps ([`crate::Failures::last`]); it routes nothing.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EffectOutcome {
    Ok,
    Failed(Termination),
}

/// How a failed step ended: by its process's own exit or signal, by the daemon's stop, or by the
/// actuator's failure to run or wait on it. A pipe ends as its rightmost failed stage ended.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Termination {
    /// A resolver or spawn failure, a wait that failed or panicked, or a synthesised plan outcome —
    /// no exit code and no signal.
    Internal,
    /// Exited with this non-zero status.
    Exit(i32),
    /// Killed by this signal.
    Signal(i32),
    /// Told to stop by the daemon, however its process then ended: a process that traps the signal
    /// and exits 0 may have left its work unfinished.
    Stopped,
}

/// Engine-facing envelope for one effect completion: built from the Effect it completes when that
/// Effect's plan ends ([`Self::of`]), consumed by the engine via [`crate::Input::EffectComplete`].
///
/// `key` routes it to its Profile, and `correlation` tells which Effect it completes
/// ([`crate::Run`]).
#[derive(Debug, Clone, Copy)]
pub struct EffectCompletion {
    pub key: EffectKey,
    pub correlation: CorrelationId,
    pub outcome: EffectOutcome,
}

impl EffectCompletion {
    /// The completion of `effect`, which ended with `outcome`.
    #[must_use]
    pub const fn of(effect: &Effect, outcome: EffectOutcome) -> Self {
        Self { key: effect.key(), correlation: effect.correlation, outcome }
    }
}

/// Sender-side error vocabulary for every cross-thread sink that lands at the engine boundary.
///
/// Both the sensor's [`crate::Input::ProbeResponse`] path and the actuator's
/// [`crate::Input::EffectComplete`] path classify the same failure mode: "the engine's input consumer
/// is gone." Single shared vocabulary lets the workspace-wide adapter glue stay symmetric across
/// both sinks.
///
/// One variant today; reserved as an `enum` rather than `()` so future transports (bounded
/// backpressure, batch submit) can extend the vocabulary without churning every call site.
#[derive(Debug)]
pub enum SendError {
    /// The consumer dropped its receiver. No further send will succeed on this sender; the calling
    /// worker should exit.
    Disconnected,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disconnected => f.write_str("engine input consumer disconnected"),
        }
    }
}

impl std::error::Error for SendError {}

#[cfg(test)]
mod tests {
    use super::EffectKey;
    use crate::ids::{ProfileId, ResourceId, SubId};
    use slotmap::KeyData;

    #[test]
    fn profile_returns_owning_profile_for_both_variants() {
        let p = ProfileId::from(KeyData::from_ffi(7));
        let s = SubId::from(KeyData::from_ffi(11));
        let r = ResourceId::from(KeyData::from_ffi(13));
        let perfile = EffectKey::PerFile { sub: s, profile: p, resource: r };
        let subtree = EffectKey::Subtree { sub: s, profile: p };
        assert_eq!(perfile.profile(), p, "PerFile.profile() returns the owning Profile");
        assert_eq!(subtree.profile(), p, "Subtree.profile() returns the owning Profile");
    }
}
