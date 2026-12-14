//! Engine diagnostics: the lines a step says, each about the subject its fields name.

use crate::account::StateLabel;
use crate::effect::{EffectOutcome, Failures};
use crate::ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, SubId, TimerId};
use crate::prober::ProbeFailure;
use crate::snapshot::{ResourceKind, UnwatchableKind};
use crate::watcher::{FsEvent, WatchFailure};
use compact_str::CompactString;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Which of a Profile's claims on a slot's watch a [`Diagnostic::ProfileClaimPurged`] names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimKind {
    /// On its anchor.
    Anchor,
    /// On the directory of its path it stands on, above its anchor.
    Prefix,
}

crate::words!(ClaimKind { Anchor: "anchor", Prefix: "prefix" });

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

/// A Profile's state as [`Diagnostic::InvalidBurstTransition`] names it, coarser than
/// [`crate::StateLabel`]: a burst is told apart only by whether it has fired, so a phase a burst
/// gains moves no word.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProfileStateDiscriminant {
    Idle,
    Pending,
    ActivePreFire,
    ActivePostFire,
}

crate::words!(ProfileStateDiscriminant {
    Idle: "idle",
    Pending: "pending",
    ActivePreFire: "active_pre_fire",
    ActivePostFire: "active_post_fire"
});

/// Why a Sub was detached from the engine, as [`Diagnostic::SubDetached`] says it, so an operator
/// tells the lifecycle paths apart without inferring the trigger from the lines around it.
///
/// - [`Self::Removed`]: the watches the operator wants no longer name it.
/// - [`Self::Replaced`]: the watches the operator wants name it with another path, kind of path,
///   scan, `max_settle` or events: it is detached, and a watch of another number attached under its
///   name. An edit of its parameters alone rebinds it in place, and says [`Diagnostic::SubRebound`]
///   and no `SubDetached`.
/// - [`Self::MatchVanished`]: a discovery pass no longer finds the match this minted Sub anchors
///   at, and the [`Diagnostic::DiscoverySubReaped`] before it names its template and path. A match
///   replaced under its name is still found, so its Sub outlives the replace with its run history.
/// - [`Self::TemplateDetached`]: the template that minted this Sub was detached, whatever detached
///   it, and the set it minted follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetachReason {
    Removed,
    Replaced,
    MatchVanished,
    TemplateDetached,
}

crate::words!(DetachReason {
    Removed: "removed",
    Replaced: "replaced",
    MatchVanished: "match_vanished",
    TemplateDetached: "template_detached"
});

/// When a Profile was reaped, as [`Diagnostic::ProfileReaped`] says it. A flood of
/// `DeferredFromBurst` reaps is churn on watches mid-burst; `Immediate` is a detach's steady state.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ReapTrigger {
    /// At the detach of its last Sub: no burst was in flight.
    Immediate,
    /// At the end of the burst its last Sub's detach found in flight.
    DeferredFromBurst,
}

crate::words!(ReapTrigger { Immediate: "immediate", DeferredFromBurst: "deferred_from_burst" });

/// What a watch without its anchor has seen of its path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentWitness {
    /// Never incomplete: an anchor it finds may have been there all along, so its Seed pins cold.
    Unobserved,
    /// Seen incomplete: an anchor it finds after that appeared, and its Seed is told so.
    Appeared,
}

crate::words!(DescentWitness { Unobserved: "unobserved", Appeared: "appeared" });

/// How an operator's `absorb` window retires.
///
/// A bare `absorb` is [`Self::ConsumeOnFirst`], a one-shot cover for the one replication expected;
/// `absorb --for <dur>` is [`Self::PersistUntil`], a time-boxed window covering a run of them.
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
/// window, and at which entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForcedWindow {
    pub by: WindowTrigger,
    pub path: Option<LossyPath>,
}

/// A path a line or an answer says. The operator is told its text, a U+FFFD where its bytes are not
/// UTF-8, and a value read back holds the path of that text.
///
/// A field typed `PathBuf` compiles beside it and fails to serialize at a name that is not UTF-8: a
/// path the operator is told is a `LossyPath`.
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
/// produced by a given step.
///
/// A line about a Sub the engine holds carries its [`SubRef`]; a line about one it does not hold, a
/// bare [`SubId`].
///
/// It crosses as one object: its tag ([`Self::tag`]) under `diag`, then each field under its name,
/// a [`SubRef`]'s and a [`Failures`]' flat beside the line's own.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "diag", rename_all = "snake_case")]
pub enum Diagnostic {
    /// A `ProbeResponse` whose `(owner, correlation)` is not the read `owner` has in flight: an
    /// answer that arrives after its read was cancelled or its Profile detached, or out of order.
    StaleProbeResponse { owner: ProfileId, correlation: ProbeCorrelation },
    /// A timer's expiry whose `TimerId` no Profile's burst references.
    StaleTimer { id: TimerId },
    /// An `EffectComplete` no run awaits, and how its command ended: the Profile awaits no run, or
    /// the run it awaits did not emit the Effect `correlation` names. Its burst ended while the
    /// command ran — the anchor's watch was refused, and the Profile parked — perhaps to fire again
    /// since. The engine counts it for nothing, so this line is the one place its command's `outcome`
    /// is said.
    EffectCompleteUnawaited {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        correlation: CorrelationId,
        outcome: EffectOutcome,
    },
    /// An `EffectComplete` no run awaits for a Sub the registry no longer holds, and how its command
    /// ended.
    EffectCompleteForUnknownSub { sub: SubId, correlation: CorrelationId, outcome: EffectOutcome },
    /// A burst's walk found nothing at the Profile's anchor, which is lost: the watch looks down
    /// its path for it. A walk rooted below the anchor that finds its root gone narrates nothing:
    /// the burst, or the one a rebase restarts, reads the listing that held it.
    ProbeVanished { profile: ProfileId },
    /// A read failed at the Profile's anchor, or for want of a resource; `failure` says which. A
    /// walk denied its root below the anchor is an unread directory instead
    /// ([`Self::QuiescenceUnreadable`]).
    ProbeFailed { profile: ProfileId, failure: ProbeFailure },
    /// `FsEvent` arrived at a slot a Profile covers — its anchor or a descendant — in none of the
    /// classes its watches' `events` hold (a departure's class by the slot's kind): the engine drops
    /// it before it can drive a burst. The anchor's own departure is never dropped: it is the
    /// anchor's loss, whatever the mask.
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
    /// `FsEvent` arrived for a Resource that is genuinely Watched (`watch_demand > 0`), which no
    /// Profile covers and where it sent no waiting watch down its path — typically an entry made
    /// beside a held anchor, heard by the watch's claim on its directory: normal operation, not a
    /// race or a bug.
    EventNoConsumer { resource: ResourceId },
    /// The sensor could not put `resource`'s watch on its name, as `failure` says
    /// ([`crate::WatchOutcome::Failed`]). Said where that is news: a watch that asks again for a
    /// slot it already rests on the refusal of says nothing.
    WatchOpRejected { resource: ResourceId, failure: WatchFailure },
    /// A watch bound at `resource` found the entry not as `profile`'s view holds it — moved since
    /// its read, another object under its name, or nothing there — and names it for the Profile's
    /// next read: a bind's finding, not an event.
    BoundNotAsRead { profile: ProfileId, resource: ResourceId },
    /// A watch without its anchor could not look at the next name of its path below `prefix`, as
    /// `failure` says, and rests there: the [`Self::ProfileParked`] after it says what resumes it.
    PendingPathLookFailed { profile: ProfileId, prefix: ResourceId, failure: ProbeFailure },
    /// A watch without its anchor came to rest at `prefix`: `segment`, the next name of its path,
    /// is not there, or holds what the path cannot run through.
    PendingPathAwaitingSegment { profile: ProfileId, prefix: ResourceId, segment: CompactString },
    /// A watch without its anchor came to rest at `prefix`: its anchor's own name, `segment`, holds
    /// what no watch is put on, which `kind` names. A regular file or a directory that takes the
    /// name is the anchor's appearance.
    PendingPathUnwatchable {
        profile: ProfileId,
        prefix: ResourceId,
        segment: CompactString,
        kind: UnwatchableKind,
    },
    /// A watch that waited holds its anchor: `was` is the word it read while it waited, `pending`
    /// or `parked`, and `witness` what it had seen of its path. A watch that found its anchor before
    /// it came to rest says nothing: its [`Self::SubAttached`] or its [`Self::SubFired`] is its line.
    PendingPathMaterialized {
        profile: ProfileId,
        anchor: ResourceId,
        was: StateLabel,
        witness: DescentWitness,
    },
    /// A Profile whose last Sub detached mid-burst, its reap owed at the burst's end, took a new
    /// Sub before the burst ended: the reap is called off, and the Profile lives on under the new
    /// Sub. Informational — not an error. A reap that ran is [`Self::ProfileReaped`].
    ReapPendingCancelled { profile: ProfileId },
    /// A Profile was reaped: it is gone, and every claim it held on a watch let go. `via` says when
    /// ([`ReapTrigger`]). Informational — not an error.
    ProfileReaped { profile: ProfileId, via: ReapTrigger },
    /// A watch without its anchor came to rest on a refusal: of a lookup on its way, of the watch
    /// of the directory it would wait in, or of its anchor's watch or read. `recovery` is the
    /// directory it stands on, where a change resumes it; with none, an overflow, a watch that joins
    /// it or a reload does.
    ProfileParked { profile: ProfileId, recovery: Option<ResourceId> },
    /// `profile`'s claim on `resource`, which `claim` names, went because the sensor refused the
    /// slot's watch, as `failure` says. Said of a claim its watch stood on: a held anchor's, which
    /// the watch then waits for, and the directory it stood on, which it then stands above.
    ProfileClaimPurged {
        profile: ProfileId,
        claim: ClaimKind,
        resource: ResourceId,
        failure: WatchFailure,
    },
    /// A probe response's snapshot shape (`File` from `AnchorOk(_)` vs `Dir` from `SubtreeProven
    /// { .. }`) disagrees with the kind the Profile holds of its anchor. Structurally unreachable
    /// (the engine types each probe request to the Profile's kind and the walker's outcome matches
    /// by construction), so an emission signals a walker regression. The engine recovers by treating
    /// the anchor as lost and re-deriving from disk.
    AnchorKindMismatch { profile: ProfileId, prior_kind: ResourceKind, response_kind: ResourceKind },
    /// A walk's answer at `target` that `profile`'s view holds no place for: `target` lies outside
    /// the anchor, or below a directory the view holds no listing of. A contract breach, since every
    /// walk roots at its anchor or at a directory its view lists: the view stays, and the next walk
    /// converges.
    SpliceCrossedUncovered { profile: ProfileId, target: ResourceId },
    /// `FsEvent` arrived while the Profile's command runs: it may be the command's own write, so
    /// the run absorbs it, and its rebase takes it into the baseline, but for what the run failed.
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
    /// The kernel's event queue dropped records, so the engine reads again what each Profile stands
    /// on. Said once an overflow, it is the engine's only "we missed events" signal, so an operator
    /// seeing it should tune the load condition (`max_queued_events` saturation, a slow actuator
    /// blocking the watcher's drain).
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
    /// An operator `absorb` armed a window on a Profile: one line per Profile it reached, so a `tail`
    /// sees each arm, not only the eventual [`Self::QuiescenceAbsorbed`] fold. `mode` distinguishes
    /// a one-shot consume-on-first window from a time-boxed persist window; the expiry instant is
    /// **not** carried (an `Instant` has no clean wire wall-clock at this layer — `show` renders
    /// the expiry from live Profile state instead).
    AbsorbArmed { profile: ProfileId, mode: AbsorbMode },
    /// A Sub was removed from the engine; `reason` demuxes the origin. Emitted once per Sub removal
    /// — the operator-facing lifecycle signal that complements [`Self::SubAttached`] /
    /// [`Self::SubRebound`].
    ///
    /// Distinct from siblings:
    /// - [`Self::DiscoverySubReaped`] — the template's line for a match it reaps, carrying the path;
    ///   this variant is the reaped Sub's own `(sub, profile, reason)`.
    /// - [`Self::SubRebound`] — its parameters rebound in place: its history stands, and it says no
    ///   `SubDetached`. A replace is a detach and an attach, its `SubDetached` saying
    ///   [`DetachReason::Replaced`].
    SubDetached {
        #[serde(flatten)]
        sub: SubRef,
        profile: ProfileId,
        reason: DetachReason,
    },
    /// A Sub's [`crate::SubParameters`] were rebound in place: the watches the operator wants name
    /// it where it sits with others, so its next fire runs them.
    ///
    /// A template's rebind reaches every Sub it minted at once and makes one line, naming the
    /// template: a count of the Subs it reached would repeat the minted set's size at that instant,
    /// and a line per Sub would be noise at fan-out.
    SubRebound {
        #[serde(flatten)]
        sub: SubRef,
    },
    /// `template`'s pass matched `path` and minted a Sub for it. `kind` is the kind the Tree stamped
    /// on the match's slot; `entry` is how the match entered the template's set — an enumeration
    /// pins cold, an appearance owes its first fire — so the line answers "why did / didn't this
    /// mint react".
    DiscoveryMinted { template: SubId, path: LossyPath, kind: ResourceKind, entry: MintEntry },
    /// `template`'s pass matched a terminus no watch is put on, which `kind` names, and minted
    /// nothing there. Once per template lifetime: later unsupported matches under the same template
    /// skip silently. Only the line is once — each pass reads the terminus afresh, so a regular file
    /// or a directory that takes the name mints.
    DiscoveryUnsupportedAnchorKind { template: SubId, path: LossyPath, kind: UnwatchableKind },
    /// `template`'s minted set grew past the warning threshold to `count` Subs: the pattern is
    /// matching more targets than typical (likely too broad, e.g. `/*` without further constraint).
    /// Once per template lifetime.
    DiscoveryFanoutThreshold { template: SubId, count: usize },
    /// The Sub `template` minted at `path` was reaped: the pass's certified match set no longer holds
    /// its match. A match that appears again is minted afresh, under a new [`SubId`]; a *replaced*
    /// one never reaches here — its slot survives the replace, so the dedup finds the Sub still
    /// attached, and its own watch finds the replacement. The Sub's [`Self::SubDetached`] follows,
    /// under [`DetachReason::MatchVanished`].
    DiscoverySubReaped { template: SubId, sub: SubId, path: LossyPath },
    /// A discovery pass went on without the directory at `path`, which its walk had cause to read
    /// and could not: `template`'s matches there are unknown until the directory can be read, and
    /// the Subs it minted beneath it stand as they are. One per template and directory, at the
    /// discovery burst's ceiling.
    DiscoveryDenied { template: SubId, path: LossyPath },
    /// A burst-lifecycle helper was invoked on a Profile whose state did not match the helper's typed
    /// precondition (e.g., [`BurstHelper::TransitionToVerifying`] on a Profile in
    /// [`ProfileStateDiscriminant::ActivePostFire`]). The helper bails before mutating any state;
    /// this variant surfaces the routing breach so the originating dispatcher can be fixed.
    ///
    /// `helper` names which entry point bailed; `observed` reports the Profile's state at the call.
    /// A Profile the engine no longer holds does NOT emit this variant — that is a benign post-detach
    /// race, surfaced only when an op targeting it rises through the usual handlers.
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
    /// `Rebasing` (proof) probe received the structural `SegmentObserved`. The burst parks what it
    /// owes a read and ends as a walk that read nothing does, keeping its anchor and baseline (a
    /// walker defect is not an anchor-identity change).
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
    ProbeVanished: "probe_vanished",
    ProbeFailed: "probe_failed",
    EventClassDropped: "event_class_dropped",
    EventOutsideProofObject: "event_outside_proof_object",
    EventOnUnwatchedResource: "event_on_unwatched_resource",
    EventNoConsumer: "event_no_consumer",
    WatchOpRejected: "watch_op_rejected",
    BoundNotAsRead: "bound_not_as_read",
    PendingPathLookFailed: "pending_path_look_failed",
    PendingPathAwaitingSegment: "pending_path_awaiting_segment",
    PendingPathUnwatchable: "pending_path_unwatchable",
    PendingPathMaterialized: "pending_path_materialized",
    ReapPendingCancelled: "reap_pending_cancelled",
    ProfileReaped: "profile_reaped",
    ProfileParked: "profile_parked",
    ProfileClaimPurged: "profile_claim_purged",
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
    DiscoveryMinted: "discovery_minted",
    DiscoveryUnsupportedAnchorKind: "discovery_unsupported_anchor_kind",
    DiscoveryFanoutThreshold: "discovery_fanout_threshold",
    DiscoverySubReaped: "discovery_sub_reaped",
    DiscoveryDenied: "discovery_denied",
    InvalidBurstTransition: "invalid_burst_transition",
    WalkerContractViolated: "walker_contract_violated"
});
