//! `Effect`, [`EffectCompletion`], and friends.
//!
//! No baseline/current snapshot on `Effect`: the engine reads what a run left once it is over rather
//! than trust a snapshot taken at emission time. A diff is carried only when the Sub's program
//! references diff-derived placeholders (Subtree, optional) or the fire is per-stable-file
//! (mandatory).
//!
//! [`EffectCompletion`] is the engine-facing envelope for one effect completion, built by the
//! actuator from the Effect it completes.

use crate::diff::Diff;
use crate::ids::{CorrelationId, ResourceId, SubId, WatchId};
use crate::program::ActionProgram;
use crate::scan::GlobPattern;
use crate::snapshot::ResourceKind;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

/// Effect — a command-to-be plus the bookkeeping needed to spawn it and to route its completion.
///
/// The flat fields are irreducible identity scalars (frozen at emit time; `(sub, profile)` survives
/// any post-emit state churn) plus the substitution payload the actuator-side resolver reads to
/// render argv/env/cwd. The fire *shape* — whole-subtree vs per-stable-file — is the [`EffectTarget`]
/// sum. Every cross-cutting concern ([`key`](Effect::key), [`target_path`](Effect::target_path),
/// [`resource`](Effect::resource), [`file`](Effect::file), [`relative`](Effect::relative),
/// [`diff`](Effect::diff)) is a derived method, never a stored field, so a stored projection cannot
/// drift from the shape.
///
/// `program` / `anchor_path` / `exclude` are `Arc`-shared so the Effects of one emit call reuse one
/// allocation each.
#[derive(Clone, Debug)]
pub struct Effect {
    pub sub: SubId,
    pub profile: WatchId,
    /// The Effect's name, which its completion echoes ([`EffectCompletion::new`]) for the run that
    /// emitted it to count.
    pub correlation: CorrelationId,
    pub forced: bool,
    pub sub_name: CompactString,
    pub program: Arc<ActionProgram>,
    pub anchor_path: Arc<Path>,
    pub anchor_kind: ResourceKind,
    /// The globs its watch's scan excludes: `${specter.excluded}` lists their sources.
    pub exclude: Arc<[GlobPattern]>,
    pub target: EffectTarget,
}

/// The fire shape of an [`Effect`].
///
/// Named `EffectTarget` (not [`crate::EffectScope`], a request's user-intent axis) so the two
/// Subtree/PerFile vocabularies stay distinct. Carries the only fields whose meaning differs per
/// shape; shared identity/payload stays flat on [`Effect`].
#[derive(Clone, Debug)]
pub enum EffectTarget {
    /// Whole-subtree fire. `target_path == anchor_path`. `diff` is `Some` iff the Sub needs a
    /// diff-derived placeholder and a baseline existed.
    Subtree { diff: Option<Arc<Diff>> },
    /// Per-stable-file fire. `target_path == anchor_path.join(segment)`. `diff` is mandatory: the
    /// type guarantees the `PerStableFile ⇒ needs_diff` invariant.
    PerFile { resource: ResourceId, relative: CompactString, diff: Arc<Diff> },
}

impl Effect {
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

    /// Spawn `target_path`. Subtree borrows `anchor_path` (no alloc); `PerFile` joins the segment
    /// at call time, keeping the `PathBuf` allocation at the resolve boundary.
    #[must_use]
    pub fn target_path(&self) -> Cow<'_, Path> {
        match &self.target {
            EffectTarget::Subtree { .. } => Cow::Borrowed(&*self.anchor_path),
            EffectTarget::PerFile { relative, .. } => {
                Cow::Owned(self.anchor_path.join(relative.as_str()))
            }
        }
    }

    /// A per-file Effect's file, by its slot: one fire's Effects leave in their slots' order. `None`
    /// for a subtree Effect, which is alone in its step.
    #[must_use]
    pub const fn resource(&self) -> Option<ResourceId> {
        match &self.target {
            EffectTarget::Subtree { .. } => None,
            EffectTarget::PerFile { resource, .. } => Some(*resource),
        }
    }

    /// A per-file Effect's file, its path under the anchor; `None` for a subtree Effect.
    #[must_use]
    pub const fn file(&self) -> Option<&CompactString> {
        match &self.target {
            EffectTarget::Subtree { .. } => None,
            EffectTarget::PerFile { relative, .. } => Some(relative),
        }
    }

    /// `${specter.relative}` / `SPECTER_RELATIVE_PATH` source: [`Self::file`], empty for a subtree
    /// Effect.
    #[must_use]
    pub fn relative(&self) -> &str {
        self.file().map_or("", CompactString::as_str)
    }

    /// Uniform diff access: `PerFile` always `Some`, Subtree conditional.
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
    PerFile { sub: SubId, profile: WatchId, resource: ResourceId },
    Subtree { sub: SubId, profile: WatchId },
}

impl EffectKey {
    /// The Profile the completion is routed to.
    #[must_use]
    pub const fn profile(&self) -> WatchId {
        match *self {
            Self::PerFile { profile: watch, .. } | Self::Subtree { profile: watch, .. } => watch,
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
/// the baseline. The [`Termination`] payload says how it failed, which its run keeps
/// ([`crate::Failures::last`]); it routes nothing.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectOutcome {
    Ok,
    #[serde(untagged)]
    Failed(Termination),
}

/// How a failed step ended: by its process's own exit or signal, by the daemon's stop, or by the
/// actuator's failure to run or wait on it. A pipe ends as its rightmost failed stage ended.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Termination {
    /// A resolver or spawn failure, a wait that failed or panicked, or a synthesised plan outcome —
    /// no exit code and no signal.
    Internal,
    /// Exited with a non-zero `code`.
    Exit { code: i32 },
    /// Killed by `signal`.
    Signal { signal: i32 },
    /// Told to stop by the daemon, however its process then ended: a process that traps the signal
    /// and exits 0 may have left its work unfinished.
    Stopped,
}

/// How many of a Sub's commands of one fire failed, and how the last of them ended.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct Failures {
    #[serde(rename = "failed")]
    pub count: NonZeroU32,
    pub last: Termination,
}

/// Engine-facing envelope for one effect completion: built from the Effect it completes when that
/// Effect's plan ends ([`Self::new`]).
///
/// `key` routes it to its Profile, and `correlation` tells which Effect it completes.
#[derive(Debug, Clone, Copy)]
pub struct EffectCompletion {
    pub key: EffectKey,
    pub correlation: CorrelationId,
    pub outcome: EffectOutcome,
}

impl EffectCompletion {
    /// The completion of `effect`, which ended with `outcome`.
    #[must_use]
    pub const fn new(effect: &Effect, outcome: EffectOutcome) -> Self {
        Self { key: effect.key(), correlation: effect.correlation, outcome }
    }
}

#[cfg(test)]
mod tests {
    use super::EffectKey;
    use crate::testkit::key;

    #[test]
    fn profile_returns_owning_profile_for_both_variants() {
        let (watch, sub, resource) = (key(7), key(11), key(13));
        let per_file = EffectKey::PerFile { sub, profile: watch, resource };
        let subtree = EffectKey::Subtree { sub, profile: watch };
        assert_eq!(per_file.profile(), watch, "PerFile.profile() returns the owning Profile");
        assert_eq!(subtree.profile(), watch, "Subtree.profile() returns the owning Profile");
    }
}
