//! Engine diagnostics: the lines a step says, each about the subject its fields name.

use crate::effect::{EffectOutcome, Failures};
use crate::ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
use crate::input::FsEvent;
use crate::op::{ProbeFailure, WatchFailure};
use crate::snapshot::{ResourceKind, UnwatchableKind};
use compact_str::CompactString;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Which Profile-side claim was the subject of a [`Diagnostic::ProfileClaimPurged`] emission. Each
/// claim type has a dedicated bookkeeping field on [`crate::profile::Profile`]:
/// - [`Self::Anchor`] ⇔ `Profile.anchor_claim == AnchorClaim::Held`
/// - [`Self::WatchRootParent`] ⇔ `Profile.watch_root_parent == Some(_)`
/// - [`Self::DescentPrefix`] ⇔ `Profile.state == Pending(_)`
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimKind {
    Anchor,
    WatchRootParent,
    DescentPrefix,
}

crate::words!(ClaimKind {
    Anchor: "anchor",
    WatchRootParent: "watch_root_parent",
    DescentPrefix: "descent_prefix"
});

/// Identifies the burst-lifecycle helper whose precondition failed.
///
/// Tagged onto [`Diagnostic::InvalidBurstTransition`]. Each variant names exactly one helper in
/// `specter-engine`'s `burst.rs`. Variants are added when a helper is created; helpers without a
/// typed precondition (the idempotent `finish_burst_to_idle`) are absent by design.
///
/// The enum is exported from `specter-core` rather than `specter-engine` because the [`Diagnostic`]
/// type owns it transitively — the bin layer and integration tests inspect the diagnostic without
/// depending on the engine's helper module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BurstHelper {
    /// `Engine::start_seed_burst` — Idle → a pre-fire burst that reads the whole subtree at its
    /// birth.
    StartSeedBurst,
    /// `Engine::start_standard_burst` — Idle → a pre-fire burst resting for its first read.
    StartStandardBurst,
    /// `Engine::note` — what an event or a finding said, in a burst.
    Note,
    /// `Engine::reseed_burst` — an overflow met the burst still proving its quiet: it reads the whole
    /// subtree at once.
    ReseedBurst,
    /// `Engine::transition_to_batching` — the burst rests until its next read.
    TransitionToBatching,
    /// `Engine::transition_to_verifying` — Batching/Draining → Verifying.
    TransitionToVerifying,
    /// `Engine::transition_to_draining` — Verifying → Draining.
    TransitionToDraining,
    /// `Engine::transition_to_awaiting` — fire transition (`PreFire` → `PostFire`).
    TransitionToAwaiting,
    /// `Engine::transition_to_rebasing` — Awaiting → Rebasing: the run is over, and its one read is
    /// sent.
    TransitionToRebasing,
}

crate::words!(BurstHelper {
    StartSeedBurst: "start_seed_burst",
    StartStandardBurst: "start_standard_burst",
    Note: "note",
    ReseedBurst: "reseed_burst",
    TransitionToBatching: "transition_to_batching",
    TransitionToVerifying: "transition_to_verifying",
    TransitionToDraining: "transition_to_draining",
    TransitionToAwaiting: "transition_to_awaiting",
    TransitionToRebasing: "transition_to_rebasing"
});

/// Variant tag for [`crate::ProfileState`], carried on diagnostics that report state-machine routing
/// breaches without copying the payload.
///
/// The five variants match the routing classes the engine's burst helpers branch on. They are coarser
/// than the full state enum (`Active(PreFire(Batching{settle_timer}))` collapses to `ActivePreFire`)
/// — for diagnostic triage; see [`crate::StateLabel`] for operator display. Stable against future
/// phase additions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProfileStateDiscriminant {
    /// [`crate::ProfileState::Idle`].
    Idle,
    /// [`crate::ProfileState::Parked`].
    Parked,
    /// [`crate::ProfileState::Pending`].
    Pending,
    /// [`crate::ProfileState::Active`] with [`crate::ActiveBurst::PreFire`].
    ActivePreFire,
    /// [`crate::ProfileState::Active`] with [`crate::ActiveBurst::PostFire`].
    ActivePostFire,
}

crate::words!(ProfileStateDiscriminant {
    Idle: "idle",
    Parked: "parked",
    Pending: "pending",
    ActivePreFire: "active_pre_fire",
    ActivePostFire: "active_post_fire"
});

/// Structural cause behind a [`Diagnostic::SpliceCrossedUncovered`] emission.
///
/// Demuxes an otherwise-defensive diagnostic into operator-actionable classes without the operator
/// having to re-trace the failure site. One variant per structural failure mode inside
/// `splice_dir_prior` / `splice_dir`:
///
/// - [`Self::TargetOutsideAnchorSubtree`] — the parent walk from `target` did not reach the anchor
///   (`ancestor_chain` bottomed out). Indicates a stale `ResourceId` upstream or a coverage
///   contraction that revoked the target's covering Profile.
/// - [`Self::SlotReapedMidGraft`] — an interior segment's `Tree::name(next_id)` returned `None`.
///   The slot's generation advanced between burst start and graft commit (the Resource was reaped
///   under another Profile's pass).
/// - [`Self::IntermediateUncovered`] — an interior segment was stored as
///   [`crate::DirChild::Uncovered`] or [`crate::DirChild::Denied`] (or absent, or as a
///   [`crate::ChildEntry::Leaf`]) in the prior snapshot. The walk recorded the slot's identity but
///   holds no listing of it, so the splice path cannot navigate through it.
///
/// None is reachable through legitimate filesystem state: the engine roots every Standard probe at
/// a directory the Profile's snapshot lists, so each hop of the splice resolves through a listing
/// of the snapshot it splices into. Reaching any of them signals an upstream target / Tree lifecycle
/// regression.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpliceFailureCause {
    TargetOutsideAnchorSubtree,
    SlotReapedMidGraft,
    IntermediateUncovered,
}

crate::words!(SpliceFailureCause {
    TargetOutsideAnchorSubtree: "target_outside_anchor_subtree",
    SlotReapedMidGraft: "slot_reaped_mid_graft",
    IntermediateUncovered: "intermediate_uncovered"
});

/// Why a Sub was detached from the engine.
///
/// Carried on [`Diagnostic::SubDetached`] so operators can distinguish lifecycle paths without
/// inferring the trigger from surrounding diagnostics. Each variant names exactly one detach origin
/// — adding one to the engine's detach surface is a compile error here.
///
/// - [`Self::ConfigDiffRemoved`]: the operator removed the `[[watch]]` block from config;
///   hot-reload's `subs.removed` arm in `on_config_diff` drives the detach via `detach_sub`.
/// - [`Self::ConfigDiffIdentityChanged`]: the operator changed the Sub's identity (anchor / scan
///   config / `max_settle` / events) in config; the diff's `modified_identity` bucket routes through
///   detach + attach, so the same operator name briefly leaves the registry. Distinct from the
///   in-place `modified_parameters` arm (which emits [`Diagnostic::SubRebound`] without any
///   `SubDetached`). The bucket name is the precise term: `identity` is what changed; `name` and
///   run-history continuity is what the in-place arm preserves.
/// - [`Self::IpcDisabled`]: an operator runtime-disabled the Sub via the bin's IPC `disable` verb;
///   the bin sends [`crate::Input::DetachSub`] carrying this reason verbatim.
/// - [`Self::MatchVanished`]: a discovery reconcile's certified match set no longer contains the
///   terminus this minted Sub anchors at, so the removal pass detached it — reconcile is the single
///   lifecycle authority for minted Subs, both directions. Deliberately *not* an anchor-loss story:
///   an atomic replace keeps the terminus in the set (slot identity is `(parent, segment)`), so the
///   minted Sub survives replaces with its fire history intact and only a genuinely vanished match
///   reaps. Follows the [`Diagnostic::DiscoverySubReaped`] that names its template and path.
/// - [`Self::TemplateDetached`]: the template that minted this Sub was detached, whatever detached
///   it, and the set it minted follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetachReason {
    ConfigDiffRemoved,
    ConfigDiffIdentityChanged,
    IpcDisabled,
    MatchVanished,
    TemplateDetached,
}

crate::words!(DetachReason {
    ConfigDiffRemoved: "config_diff_removed",
    ConfigDiffIdentityChanged: "config_diff_identity_changed",
    IpcDisabled: "ipc_disabled",
    MatchVanished: "match_vanished",
    TemplateDetached: "template_detached"
});

/// Trigger that drove a Profile's reap, threaded into [`Diagnostic::ProfileReaped`]. Two paths
/// converge on the same `reap_profile` machinery:
///
/// - [`Self::Immediate`]: `detach_sub` on an Idle/Pending Profile whose last Sub just detached. No
///   burst to wait on, so reap runs inline.
/// - [`Self::DeferredFromBurst`]: `finish_burst_to_idle` honouring the [`crate::BurstFinish::Reap`]
///   directive at burst-end. The Profile spent time as a zombie burst before reaching reap.
///
/// Operators distinguish the two for incident triage: a flood of `DeferredFromBurst` reaps signals
/// churn on Active Profiles, whereas `Immediate` is the steady-state detach path.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ReapTrigger {
    /// Reap runs inline at refcount→0 — no burst to drain.
    Immediate,
    /// Reap runs at burst-end via [`crate::BurstFinish::Reap`] honour.
    DeferredFromBurst,
}

crate::words!(ReapTrigger { Immediate: "immediate", DeferredFromBurst: "deferred_from_burst" });

/// Why a descent began ([`crate::DescentState::entry`]); its witness starts from it
/// ([`crate::DescentState::new`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentEntry {
    /// A watch attached through a path the tree does not hold.
    Attach,
    /// The anchor was seen to go.
    Loss,
    /// A parked watch tries its anchor again.
    Park,
}

crate::words!(DescentEntry { Attach: "attach", Loss: "loss", Park: "park" });

/// What a descent has observed of its anchor's appearance ([`crate::DescentState::witness`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentWitness {
    /// No probe has seen the anchor's path incomplete: what a terminus finds may have been there
    /// all along, so its Seed pins cold.
    Unobserved,
    /// A probe saw the path incomplete, or the prefix's own departure did; one finding the awaited
    /// segment present completes the witness.
    Absent,
    /// The anchor's appearance was observed — an absence, then a presence; or the loss that entered
    /// the descent, which is the absence half itself. The terminus's Seed owes a fire.
    Appeared,
}

crate::words!(DescentWitness { Unobserved: "unobserved", Absent: "absent", Appeared: "appeared" });

/// How an [`crate::AbsorbWindow`] retires.
///
/// Set by [`crate::Profile::arm_absorb`] from the operator's `absorb` signal: a bare `absorb` (no
/// duration) is [`Self::ConsumeOnFirst`] — a one-shot cover for the single expected replication;
/// `absorb --for <dur>` is [`Self::PersistUntil`] — a time-boxed window covering a run of them.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AbsorbMode {
    /// Retire on the first *folded fire*. The window clears the moment a would-have-fired burst
    /// folds. A burst whose view equals its baseline would have run nothing, and does **not** consume
    /// it — the window survives for the first burst that would genuinely have fired.
    ConsumeOnFirst,
    /// Persist until `expiry`, folding every fireable burst in between. Untouched by burst completion
    /// — rides across sequential bursts and goes inert by time alone.
    PersistUntil,
}

crate::words!(AbsorbMode { ConsumeOnFirst: "consume_on_first", PersistUntil: "persist_until" });

/// How a terminus entered a template's match set — what a mint's Seed owes, and what
/// [`Diagnostic::DiscoveryMinted`] says of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MintEntry {
    /// Found by an enumeration — before the template holds a certified set, or in a branch the daemon
    /// could not read until now. It may predate the watch, so its Seed pins cold.
    Enumerated,
    /// Missing from a set the template held certified, in a branch the daemon had read: it appeared
    /// under watch, and its Seed owes the first fire.
    Appeared,
}

crate::words!(MintEntry { Enumerated: "enumerated", Appeared: "appeared" });

/// Who a line about a Sub the engine holds is about, as the step that made the line held it: a reader
/// after the step cannot ask the registry, which the same step may have taken the Sub out of.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubRef {
    #[serde(rename = "sub")]
    pub id: SubId,
    /// The watch's name: a declared Sub's `[[watch]].name`, a minted one's `<template>@<path>`.
    pub name: CompactString,
    /// The template that minted it; `None` for a declared Sub.
    pub minted_by: Option<SubId>,
}

/// What last asked a burst for quiet.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WindowTrigger {
    /// The kernel spoke: an event, a bind's finding, or the listing a first-seen entry came by.
    Event,
    /// A read found what the kernel had not said.
    Surprise,
}

crate::words!(WindowTrigger { Event: "event", Surprise: "surprise" });

/// What a burst's deadline cut short where it forced the burst's conclusion: what last opened the
/// window, and at which entry — the `by` and the `path` of its [`crate::WindowOpening`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForcedWindow {
    pub by: WindowTrigger,
    pub path: Option<LossyPath>,
}

/// A path a line says. The operator is told its text, a U+FFFD where its bytes are not UTF-8, and a
/// line read back holds the path of that text.
///
/// A field typed `PathBuf` compiles beside it and fails to serialize at a name that is not UTF-8: a
/// path a line says is a `LossyPath`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LossyPath(Arc<Path>);

impl From<Arc<Path>> for LossyPath {
    fn from(path: Arc<Path>) -> Self {
        Self(path)
    }
}

impl From<&Path> for LossyPath {
    fn from(path: &Path) -> Self {
        Self(Arc::from(path))
    }
}

impl From<PathBuf> for LossyPath {
    fn from(path: PathBuf) -> Self {
        Self(Arc::from(path))
    }
}

impl std::ops::Deref for LossyPath {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

/// Fails only where `f` does: [`Serialize`] collects it, and `serde_json` panics where a `Display`
/// fails and its writer did not (`ser.rs` `collect_str`).
impl std::fmt::Display for LossyPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0.display(), f)
    }
}

impl Serialize for LossyPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for LossyPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LossyPathVisitor;

        impl Visitor<'_> for LossyPathVisitor {
            type Value = LossyPath;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a path's text")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<LossyPath, E> {
                Ok(LossyPath::from(Path::new(text)))
            }
        }

        deserializer.deserialize_str(LossyPathVisitor)
    }
}

/// Engine-emitted diagnostic. Equality is structural so tests can pin the exact variant + fields
/// produced by a given dropped Input.
///
/// A line about a Sub the engine holds carries its [`SubRef`]; a line about one it does not hold, a
/// bare [`SubId`].
///
/// It crosses as one object: its tag ([`Self::tag`]) under `diag`, then each field under its name,
/// a [`SubRef`]'s and a [`Failures`]' flat beside the line's own.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "diag", rename_all = "snake_case")]
pub enum Diagnostic {
    /// `ProbeResponse` whose `(owner, correlation)` doesn't match the owner's in-flight `ProbeSlot`
    /// correlation. Catches stale-id (post-detach), post-cancel arrivals, and out-of-order responses.
    /// The `owner` field carries the [`ProfileId`] so operators can see which Profile saw the stale
    /// response.
    StaleProbeResponse { owner: ProfileId, correlation: ProbeCorrelation },
    /// `TimerExpired(id)` whose `TimerId` is not referenced by any Profile's burst. `pop_expired`
    /// already drops these silently; the variant is the defense-in-depth signal for a direct
    /// `step(Input::TimerExpired)` call from a misbehaving caller.
    StaleTimer { id: TimerId },
    /// An `EffectComplete` no run awaits, and how its command ended: the Profile is not in
    /// [`crate::PostFirePhase::Awaiting`], or the run it awaits did not emit the Effect `correlation`
    /// names. Its burst ended while the command ran — the anchor's watch was refused, and the Profile
    /// parked — perhaps to fire again since. The engine counts it for nothing, so this line is the
    /// one place its command's `outcome` is said.
    EffectCompleteUnawaited {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        correlation: CorrelationId,
        outcome: EffectOutcome,
    },
    /// An `EffectComplete` no run awaits for a Sub the registry no longer holds, and how its command
    /// ended. Distinct from [`Self::DetachUnknownSub`] (a stale-id detach attempt) — the triggering
    /// input is an `EffectComplete`, not a detach request.
    EffectCompleteForUnknownSub { sub: SubId, correlation: CorrelationId, outcome: EffectOutcome },
    /// [`crate::Input::DetachSub`] targeted a `SubId` not in the registry — an external caller
    /// submitted a stale id. Hot reload does not reach here: `Input::ConfigDiff` resolves operator
    /// names to ids through the registry's own `by_name` index, so an unresolved `removed` name
    /// surfaces as [`Self::ConfigDiffUnknownSub`] instead. Distinct from
    /// [`Self::EffectCompleteForUnknownSub`] — that variant fires on a stray completion arrival,
    /// not on a detach miss.
    DetachUnknownSub { sub: SubId },
    /// `Input::ConfigDiff`'s Sub `removed` list named a watch the engine has no record of — typically
    /// a name whose prior attach failed ([`Self::AttachPathInvalid`]) so it never entered the
    /// registry. Benign and informational: there is nothing to detach. The resolution shim emits
    /// this rather than attempting a detach.
    ConfigDiffUnknownSub { name: CompactString },
    /// `Input::ConfigDiff`'s Sub `modified_parameters` bucket named a watch the engine has no record
    /// of — typically a name whose prior attach failed ([`Self::AttachPathInvalid`]) so it never
    /// entered the registry. The dispatcher cannot rebind a Sub that does not exist, so it degrades
    /// the entry to a fresh attach (the same effect a future operator-driven attach would have on a
    /// clean registry). This variant frames the *reason* for triage; the fallback attach emits its
    /// own lifecycle diagnostics ([`Self::SubAttached`] on success, [`Self::AttachPathInvalid`] /
    /// [`Self::AttachResourceStale`] on failure) independently.
    ConfigDiffRebindFallbackAttach { name: CompactString },
    /// A burst's walk found nothing at the Profile's anchor, which is lost: the Profile descends to
    /// find it again. A walk rooted below the anchor that finds its root gone narrates nothing: the
    /// burst, or the one a rebase restarts, reads the listing that held it.
    ProbeVanished { profile: ProfileId },
    /// A read failed at the Profile's anchor, or for want of a resource; `failure` says which. A
    /// walk denied its root below the anchor is an unread directory instead
    /// ([`Self::QuiescenceUnreadable`]).
    ProbeFailed { profile: ProfileId, failure: ProbeFailure },
    /// `FsEvent` arrived at a slot a Profile covers — its anchor or a descendant — in no class of
    /// its `events_union` (a departure's class by the slot's kind): the user opted out of the class
    /// via `Sub.events`, so the engine drops the event before it can drive a burst. The anchor's
    /// own departure is never dropped: it is the anchor's loss, whatever the mask.
    ///
    /// Distinct from [`Self::EventNoConsumer`] (no covering Profile at all): there *is* a covering
    /// Profile, but the class filter rejects.
    EventClassDropped { resource: ResourceId, event: FsEvent, profile: ProfileId },
    /// `FsEvent::Changed` arrived, in classes its mask admits, for a covered directory that `profile`
    /// holds as a **boundary** — one its scan shape lists but does not descend into (a directory at
    /// the `max_depth` rim, a `MatchChain` terminus). The snapshot folds only the directory's
    /// identity, where its parent lists it, so no change inside it can move the Profile's **proof
    /// object**: the engine drops it before any burst is driven or extended. A departure there moves
    /// that identity and is not dropped: a deleted `MatchChain` terminus must drive the discovery
    /// reconcile's reap.
    ///
    /// Distinct from [`Self::EventClassDropped`]: there the *user's mask* opted out of the class;
    /// here the mask admits it but the proof object cannot see it. The Profile's own watches never
    /// stand on a boundary (watch installation is interior-gated), so the event arrives only through
    /// another claim on the slot — e.g. a minted Profile's anchor on the discovery terminus.
    EventOutsideProofObject { resource: ResourceId, event: FsEvent, profile: ProfileId },
    /// `FsEvent` arrived for a Resource whose `watch_demand == 0` — race between `Unwatch` op and
    /// the Sensor's kqueue drain. True "stale FD" race; the engine cannot route this event anywhere.
    EventOnUnwatchedResource { resource: ResourceId },
    /// `FsEvent` arrived for a Resource that is genuinely Watched (`watch_demand > 0`) but no Profile
    /// (or descent, or recovery target) consumed it this step — typically a `WatchRootParent`
    /// reporting a `structure` change for an entry the engine doesn't track: normal operation, not
    /// a race or a bug.
    EventNoConsumer { resource: ResourceId },
    /// The sensor could not put `resource`'s watch on its name ([`crate::WatchOutcome::Failed`]):
    /// the slot is unbound, and each claim on it but a descendant's purged, each narrated by a
    /// [`Self::ProfileClaimPurged`]. A slot let go since its op was emitted is reported too, with
    /// no state mutation. `failure` says what the install met.
    WatchOpRejected { resource: ResourceId, failure: WatchFailure },
    /// A watch bound at `resource` found the entry not as `profile`'s view holds it — moved since
    /// its read, another object under its name, or nothing there — and names it for the Profile's
    /// next read: a bind's finding, not an event.
    BoundNotAsRead { profile: ProfileId, resource: ResourceId },
    /// Pending-path descent probe returned `Vanished` for `prefix` — the probed prefix is itself
    /// gone — or the prefix's own departure, or a watch that found nothing there, said so before a
    /// probe could. The usual consequence is a rewind: descent retreats to the next-existing ancestor
    /// of `prefix` and re-probes (repeated occurrences during scaffold tear-down are normal, and
    /// the FS-root bootstrap guarantees a rewind target for every non-root prefix). The one exception
    /// is a vanished root prefix with no parent to descend from: the Profile parks instead, narrated
    /// by a trailing [`Self::ProfileParked`] in the same step. So the operator-visible distinction
    /// is in the stream — this variant alone is the self-healing rewind; this variant *followed by*
    /// `ProfileParked` is the dead-ended abandon.
    PendingPathProbeVanished { profile: ProfileId, prefix: ResourceId },
    /// A pending-path descent's read of `prefix` failed, as `failure` says; the descent waits for
    /// the next change at `prefix`.
    PendingPathProbeFailed { profile: ProfileId, prefix: ResourceId, failure: ProbeFailure },
    /// Pending-path descent probe observed a healthy `prefix` but the next awaited `segment` is not
    /// present under it yet — the descent parks until the next event at the prefix
    /// (`on_descent_event`). Emitted only for *witnessed* descents (an observed anchor loss
    /// re-entering descent): there the park is a recovery in flight — typically a delete-then-write
    /// save whose create hasn't landed — and silence would read as the recovery vanishing in a debug
    /// tail. Attach-time descents park silently; awaiting a path that doesn't exist yet is their
    /// steady state, and a per-probe emission would be noise.
    PendingPathAwaitingSegment { profile: ProfileId, prefix: ResourceId, segment: CompactString },
    /// A pending-path descent found the anchor's name holding what no watch is put on, and waits at
    /// `prefix` as for a segment not there yet: a regular file or a directory that takes the name
    /// is the anchor's appearance. Narrated at every look that finds it, witnessed or not — the name
    /// holds something, and a bare wait would read as a path not yet made.
    PendingPathUnwatchable {
        profile: ProfileId,
        prefix: ResourceId,
        segment: CompactString,
        kind: UnwatchableKind,
    },
    /// A pending-path descent gave up retrying a *signal-bearing* probe after its bounded retry
    /// budget was spent. A signal-bearing probe (a prefix-event / overflow re-trigger or a
    /// raced-signal repay) is the sole observer of a structural signal that won't re-arrive on its
    /// own; a want of a resource ([`ProbeFailure::Pressure`]) at every retry means the awaited
    /// segment's creation could not be observed. The descent stays Pending — *not* wedged forever —
    /// and re-triggers on the next `structure` change at the prefix or sensor overflow, which earns
    /// a fresh budget; but until one arrives nothing re-probes, so this is the loud terminal the
    /// operator reads instead of inferring a wedge from one stale [`Self::PendingPathProbeFailed`].
    /// `retries` is the budget spent; `errno` the last failure's, always a `Pressure`: a denied read
    /// never retries.
    PendingPathRetriesExhausted { profile: ProfileId, prefix: ResourceId, retries: u8, errno: i32 },
    /// A pending-path descent reached its terminus: the awaited anchor is on disk, and the Profile
    /// leaves [`crate::ProfileState::Pending`] to seed at it. `anchor` is the now-live anchor slot,
    /// `entry` why the descent began, and `witness` what it saw of the anchor's appearance — never
    /// [`DescentWitness::Absent`], which the terminus's own finding completes.
    ///
    /// The one positive line of the descent lifecycle, every other Pending line a stall or a retreat.
    /// A descent that saw its anchor appear owes a fire, a later [`Self::SubFired`]; any other pins
    /// its baseline silently, so this is the only mark it leaves.
    PendingPathMaterialized {
        profile: ProfileId,
        anchor: ResourceId,
        entry: DescentEntry,
        witness: DescentWitness,
    },
    /// A Profile's active burst carried [`crate::BurstFinish::Reap`] (the last Sub had detached
    /// mid-burst), then a fresh `attach_sub` arrived at the same `(resource, config_hash)` before
    /// the burst completed — the directive is flipped back to [`crate::BurstFinish::ReturnToIdle`]
    /// and the Profile remains alive under the new Sub set. Informational — not an error. Pairs with
    /// [`Self::ProfileReaped`] (the reap actually ran).
    ReapPendingCancelled { profile: ProfileId },
    /// A Profile was reaped — its [`crate::ProfileMap`] entry is gone, every watch contribution
    /// released. `via` distinguishes the trigger so operators can tell a steady-state detach
    /// ([`ReapTrigger::Immediate`]) from a deferred burst-end reap
    /// ([`ReapTrigger::DeferredFromBurst`], honouring a prior [`crate::BurstFinish::Reap`]).
    /// Informational — not an error.
    ProfileReaped { profile: ProfileId, via: ReapTrigger },
    /// A Profile entered [`crate::ProfileState::Parked`] — anchorless, awaiting recovery or operator
    /// action. Emitted once per operational park entry (a path-fatal probe failure, a kernel watch
    /// rejection purge, a descent-prefix purge / abandon, an observed loss with no recovery parent);
    /// a park that is part of the Profile's own teardown in the same step is silent (the reap
    /// narrates instead).
    ///
    /// `recovery` is the cached `watch_root_parent` channel, if any: `Some(parent)` means the next
    /// `structure` change at `parent` (or at the co-claimed anchor slot) re-enters recovery descent
    /// automatically; `None` is a channel-less park — recovery waits on a sensor overflow (which
    /// re-derives the parent from the Tree), an operator re-attach, or detach.
    ProfileParked { profile: ProfileId, recovery: Option<ResourceId> },
    /// A Profile's claim on `resource` was purged because the sensor could not put the watch on it
    /// ([`Self::WatchOpRejected`] beside it, the slot unbound). One emission per affected (`profile`,
    /// `claim`) pair — a single rejection at a multi-claim resource (anchor of P, watch-root-parent
    /// of Q, descent prefix of R) emits three.
    ///
    /// - [`ClaimKind::Anchor`]: the Profile lost its anchor watch, and parks; the
    ///   [`Self::ProfileParked`] beside it says what tries it again.
    /// - [`ClaimKind::WatchRootParent`]: the Profile loses its parent-edge recovery channel. Anchor
    ///   stays watched (different `resource`); without the parent-edge channel, rename/recreation
    ///   cannot auto-recover — operator restart is required.
    /// - [`ClaimKind::DescentPrefix`]: the descent's probe in flight is cancelled and the Profile
    ///   parks, as at an anchor.
    ProfileClaimPurged {
        profile: ProfileId,
        claim: ClaimKind,
        resource: ResourceId,
        failure: WatchFailure,
    },
    /// A path-based attach request carried a path [`crate::Tree::parse_attach_path`] refuses. The
    /// engine drops the attach; no Sub is registered. `path` is the offending request and `hint`
    /// the refusal's [`crate::AttachPathError::hint`], so an operator submitting a hot-reload batch
    /// can identify the bad entry without re-scanning the config.
    AttachPathInvalid { path: LossyPath, hint: CompactString },
    /// A resource-anchored attach request named a [`ResourceId`] with no live Tree slot (reaped,
    /// never-existed, or a default sentinel). The engine drops the attach and surfaces the offending
    /// id rather than trusting the stale claim and panicking downstream — the resource-arm
    /// counterpart to [`Self::AttachPathInvalid`].
    AttachResourceStale { resource: ResourceId },
    /// A probe response's snapshot shape (`File` from `AnchorOk(_)` vs `Dir` from `SubtreeProven
    /// { .. }`) disagrees with the Profile's cached [`crate::Profile::kind`]. Structurally
    /// unreachable (the engine types each probe request to the Profile's kind and the walker's
    /// outcome matches by construction), so an emission signals a walker regression. The engine
    /// recovers by treating the anchor as lost and re-deriving from disk.
    AnchorKindMismatch { profile: ProfileId, prior_kind: ResourceKind, response_kind: ResourceKind },
    /// `splice` could not navigate from the prior snapshot's anchor down to `target`; `cause` demuxes
    /// the structural failure mode (see [`SpliceFailureCause`]). The engine contract is "graft only
    /// into observed subtrees", so any emission is a contract breach: the engine keeps its prior
    /// view and converges on the next probe. No cause is reachable through legitimate state; each
    /// signals an upstream target / Tree lifecycle regression.
    SpliceCrossedUncovered { profile: ProfileId, target: ResourceId, cause: SpliceFailureCause },
    /// `FsEvent` arrived while the Profile's command runs ([`crate::PostFirePhase::Awaiting`]): it
    /// may be the command's own write, so the run absorbs it ([`crate::PostFireBurst::absorbed`]),
    /// and its rebase takes it into the baseline, but for what the run failed.
    EventAbsorbedByRun { profile: ProfileId, resource: ResourceId, event: FsEvent },
    /// The pre-fire ceiling fired and the walk still could not read a directory it had cause to:
    /// `first_unread`, the first in path order. The burst finishes without committing — an unread
    /// region must never become the dedup / Seed baseline — and the next burst re-proves what it
    /// held.
    QuiescenceCeilingUnreadable { profile: ProfileId, first_unread: LossyPath },
    /// A walk could not read `unread`, a directory it had cause to read, named once a burst. Before
    /// a fire it is named at the first answer that meets it, and again where it joins anew after a
    /// read that read all it was sent for; the burst reads again a `settle` later, to its deadline,
    /// where [`Self::QuiescenceCeilingUnreadable`] names what it still could not read. A rebase is
    /// not read again: it commits nothing, and parks what its run absorbed for the next burst to
    /// read.
    QuiescenceUnreadable { profile: ProfileId, unread: LossyPath },
    /// [`crate::Input::SensorOverflow`] arrived: the kernel's event queue dropped records, so the
    /// engine reads again what each Profile stands on. Said once an overflow, it is the engine's
    /// only "we missed events" signal, so an operator seeing it should tune the load condition
    /// (`max_queued_events` saturation, a slow actuator blocking the watcher's drain).
    SensorOverflow,
    /// A Sub entered the registry on `profile`, a declared Sub or a minted one: the first line about
    /// it. Narration alone: hot reload resolves a name through the registry's `by_name` index.
    SubAttached {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
    },
    /// A Sub emitted [`crate::Effect`]s on this emission pass. `count` is `1` for a `SubtreeRoot`
    /// emission, and the per-leaf emission count for a `PerStableFile` Sub — the diagnostic
    /// aggregates the pass so a one-Sub-many-files burst is one wire event, not N. `forced` is what
    /// the burst's deadline cut short where it forced the run; a forced conclusion that runs nothing
    /// — a view its baseline holds, a fold — says nothing of its deadline.
    SubFired {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        count: NonZeroU32,
        forced: Option<ForcedWindow>,
    },
    /// A Sub's share of a run ended with `failures.count` of its `commands` failed, the last of them
    /// as `failures.last` says. Said once a share, at its last completion, which need not be a
    /// failure's; a share whose commands all exited Ok says nothing.
    RunFailed {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        commands: NonZeroU32,
        #[serde(flatten)]
        failures: Failures,
    },
    /// A burst folded instead of firing: an armed `absorb` window caught a would-have-fired verdict,
    /// so the engine advanced the baseline silently (the rebase-family seal) rather than running
    /// the Subs' reactions. The fold counterpart of [`Self::SubFired`] — one emission per folded
    /// episode, where a concluded burst whose view differs from its baseline folds.
    ///
    /// Carries **no hash**: the metadata hash is meaningless across machines, and folding a remote
    /// replication is the whole point. `profile`-scoped, not `sub`-scoped, because a fold is
    /// per-Profile — every Sub on the Profile folds together. Bumps the per-Profile `absorb_count`.
    QuiescenceAbsorbed { profile: ProfileId },
    /// An operator `absorb` armed a window on a Profile ([`crate::Input::ArmAbsorb`]): one line per
    /// Profile it reached, so a `tail` sees each arm, not only the eventual
    /// [`Self::QuiescenceAbsorbed`] fold. `mode` distinguishes a one-shot consume-on-first window
    /// from a time-boxed persist window; the expiry instant is **not** carried (an `Instant` has no
    /// clean wire wall-clock at this layer — `show` renders the expiry from live Profile state
    /// instead).
    AbsorbArmed { profile: ProfileId, mode: AbsorbMode },
    /// A Sub was removed from the engine; `reason` demuxes the origin. Emitted once per Sub removal
    /// — the operator-facing lifecycle signal that complements [`Self::SubAttached`] /
    /// [`Self::SubRebound`].
    ///
    /// Distinct from siblings:
    /// - [`Self::DetachUnknownSub`] — a *failed* detach (stale id); no Sub was removed, no
    ///   `SubDetached`.
    /// - [`Self::DiscoverySubReaped`] — the template's line for a match it reaps, carrying the path;
    ///   this variant is the reaped Sub's own `(sub, profile, reason)`.
    /// - [`Self::SubRebound`] — in-place `modified_parameters` rebind; the per-Sub history survives,
    ///   no `SubDetached`. The `modified_identity` arm IS a detach + attach and DOES emit
    ///   `SubDetached` with [`DetachReason::ConfigDiffIdentityChanged`].
    SubDetached {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        reason: DetachReason,
    },
    /// A Sub's [`crate::SubParameters`] were rebound in place — the `modified_parameters` arm of
    /// [`crate::SubRegistryDiff`]; what a rebind keeps is [`crate::SubRegistry::rebind`]'s, so the
    /// next fire runs the new program. Symmetric with [`Self::SubAttached`]; pure operator narration.
    ///
    /// A template's rebind reaches every Sub it minted in that one registry edge and makes one line,
    /// naming the template: a count of the Subs it reached would repeat the minted set's size at
    /// that instant, and a line per Sub would be noise at fan-out.
    SubRebound {
        #[serde(flatten)]
        sub: SubRef,
    },
    /// `rebind_sub` was invoked with a stale [`SubId`]. The invariant is that the dispatcher resolves
    /// names through [`crate::SubRegistry::find_by_name`] in the same step as the rebind, so a stale
    /// id is structurally unexpected: the variant surfaces a routing breach rather than a benign
    /// no-op. Distinct from [`Self::DetachUnknownSub`] (a stale-id detach attempt) and from
    /// [`Self::EffectCompleteForUnknownSub`] (a stray completion arrival).
    RebindUnknownSub { sub: SubId },
    /// `template`'s pass matched `path` and minted a Sub for it. `kind` is the kind the Tree stamped
    /// on the match's slot; `entry` is how the match entered the template's set — an enumeration
    /// pins cold, an appearance owes its first fire — so the line answers "why did / didn't this
    /// mint react".
    DiscoveryMinted { template: SubId, path: LossyPath, kind: ResourceKind, entry: MintEntry },
    /// `template`'s pass matched a terminus no watch is put on, which `kind` names, and minted
    /// nothing there. Once per template lifetime ([`crate::SubRegistry::narrate_once`]): later
    /// unsupported matches under the same template skip silently. Only the line is once — each pass
    /// reads the terminus afresh, so a regular file or a directory that takes the name mints.
    DiscoveryUnsupportedAnchorKind { template: SubId, path: LossyPath, kind: UnwatchableKind },
    /// `template`'s minted set grew past the warning threshold to `count` Subs: the pattern is
    /// matching more targets than typical (likely too broad, e.g. `/*` without further constraint).
    /// Once per template lifetime ([`crate::SubRegistry::narrate_once`]).
    DiscoveryFanoutThreshold { template: SubId, count: usize },
    /// The Sub `template` minted at `path` was reaped: the pass's certified match set no longer holds
    /// its match. A match that appears again is minted afresh, under a new [`SubId`]; a *replaced*
    /// one never reaches here — its slot survives the replace, so the dedup finds the Sub still
    /// attached and its own recovery descent fires. The Sub's [`Self::SubDetached`] follows, under
    /// [`DetachReason::MatchVanished`].
    DiscoverySubReaped { template: SubId, sub: SubId, path: LossyPath },
    /// A discovery pass went on without the directory at `path`, which its walk had cause to read
    /// and could not: `template`'s matches there are unknown until the directory can be read, and
    /// the Subs it minted beneath it stand as they are. One per template and directory, at the
    /// discovery burst's ceiling.
    DiscoveryDenied { template: SubId, path: LossyPath },
    /// A burst-lifecycle helper was invoked on a Profile whose state did not match the helper's typed
    /// precondition (e.g., `transition_to_verifying` called on a Profile in `ActivePostFire`). The
    /// helper bails before mutating any state; this variant surfaces the routing breach so the
    /// originating dispatcher can be fixed.
    ///
    /// `helper` names which entry point bailed; `observed` reports the Profile's state at the call.
    /// Stale `ProfileId` (`profiles.get(_) == None`) does NOT emit this variant — that is a benign
    /// post-detach race, surfaced only when an op targeting the missing slot rises through the usual
    /// handlers.
    ///
    /// Structurally unreachable — every dispatcher gates on the state variant before reaching a
    /// helper — but the precondition gates the gate, so any future routing regression surfaces here
    /// instead of silently dropping the transition.
    InvalidBurstTransition {
        profile: ProfileId,
        helper: BurstHelper,
        observed: ProfileStateDiscriminant,
    },
    /// A probe response's payload shape contradicts the route the engine requested: a `Verifying` /
    /// `Rebasing` (proof) probe received the structural `SegmentObserved`, or a `Descent` probe
    /// received an `AnchorOk` / `SubtreeProven` proof. The engine recovers route-appropriately — a
    /// burst parks what it owes a read and ends as a walk that read nothing does, keeping its anchor
    /// and baseline (a walker defect is not an anchor-identity change); a descent abandons its
    /// prefix, and a fresh descent recovers it.
    ///
    /// Distinct from siblings on the same response path:
    /// - [`Self::StaleProbeResponse`] — a *correlation* drift; here the correlation matched (the
    ///   response gate proved the response correlates to the live carrier), so this variant carries
    ///   no correlation — it would be pure noise.
    /// - [`Self::AnchorKindMismatch`] — a *kind* divergence on a successfully-lowered snapshot
    ///   (`File` vs `Dir`), not a payload-shape violation. That arm operates one step later, on a
    ///   response that already parsed as a proof.
    ///
    /// Structurally unreachable — the emission choke kinds each probe off the owner's state and the
    /// pool dispatches 1:1, so a correct walker never returns a shape the route cannot accept. An
    /// emission signals a walker-side routing regression.
    WalkerContractViolated { owner: ProfileId },
}

/// Gives `$name` its tags, a row a variant.
///
/// Writes `TAGS`, every tag in the table's order, and `tag`, a line's own. A variant with no row
/// does not compile.
macro_rules! tags {
    ($name:ident { $($variant:ident: $word:literal),+ $(,)? }) => {
        impl $name {
            /// Every line's tag, in its table's order.
            pub const TAGS: [&'static str; [$($word),+].len()] = [$($word),+];

            /// The tag it is told under.
            #[must_use]
            pub const fn tag(&self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => $word,)+
                }
            }
        }
    };
}

// A row's word is its variant's name as the derive renames it, the `diag` a line is written under:
// the binary's pinned lines hold the two equal.
tags!(Diagnostic {
    StaleProbeResponse: "stale_probe_response",
    StaleTimer: "stale_timer",
    EffectCompleteUnawaited: "effect_complete_unawaited",
    EffectCompleteForUnknownSub: "effect_complete_for_unknown_sub",
    DetachUnknownSub: "detach_unknown_sub",
    ConfigDiffUnknownSub: "config_diff_unknown_sub",
    ConfigDiffRebindFallbackAttach: "config_diff_rebind_fallback_attach",
    ProbeVanished: "probe_vanished",
    ProbeFailed: "probe_failed",
    EventClassDropped: "event_class_dropped",
    EventOutsideProofObject: "event_outside_proof_object",
    EventOnUnwatchedResource: "event_on_unwatched_resource",
    EventNoConsumer: "event_no_consumer",
    WatchOpRejected: "watch_op_rejected",
    BoundNotAsRead: "bound_not_as_read",
    PendingPathProbeVanished: "pending_path_probe_vanished",
    PendingPathProbeFailed: "pending_path_probe_failed",
    PendingPathAwaitingSegment: "pending_path_awaiting_segment",
    PendingPathUnwatchable: "pending_path_unwatchable",
    PendingPathRetriesExhausted: "pending_path_retries_exhausted",
    PendingPathMaterialized: "pending_path_materialized",
    ReapPendingCancelled: "reap_pending_cancelled",
    ProfileReaped: "profile_reaped",
    ProfileParked: "profile_parked",
    ProfileClaimPurged: "profile_claim_purged",
    AttachPathInvalid: "attach_path_invalid",
    AttachResourceStale: "attach_resource_stale",
    AnchorKindMismatch: "anchor_kind_mismatch",
    SpliceCrossedUncovered: "splice_crossed_uncovered",
    EventAbsorbedByRun: "event_absorbed_by_run",
    QuiescenceCeilingUnreadable: "quiescence_ceiling_unreadable",
    QuiescenceUnreadable: "quiescence_unreadable",
    SensorOverflow: "sensor_overflow",
    SubAttached: "sub_attached",
    SubFired: "sub_fired",
    RunFailed: "run_failed",
    QuiescenceAbsorbed: "quiescence_absorbed",
    AbsorbArmed: "absorb_armed",
    SubDetached: "sub_detached",
    SubRebound: "sub_rebound",
    RebindUnknownSub: "rebind_unknown_sub",
    DiscoveryMinted: "discovery_minted",
    DiscoveryUnsupportedAnchorKind: "discovery_unsupported_anchor_kind",
    DiscoveryFanoutThreshold: "discovery_fanout_threshold",
    DiscoverySubReaped: "discovery_sub_reaped",
    DiscoveryDenied: "discovery_denied",
    InvalidBurstTransition: "invalid_burst_transition",
    WalkerContractViolated: "walker_contract_violated"
});
