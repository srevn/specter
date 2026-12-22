//! Engine diagnostics: the lines a step says, each about the subject its fields name.

use crate::account::StateLabel;
use crate::effect::{EffectOutcome, Failures};
use crate::ids::{CorrelationId, ProbeCorrelation, ResourceId, WatchId};
use crate::prober::ProbeFailure;
use crate::snapshot::{ResourceKind, UnwatchableKind};
use crate::watcher::{FsEvent, WatchFailure};
use compact_str::CompactString;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Which of a watch's claims on a slot's watch a [`Diagnostic::WatchClaimPurged`] names.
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
    /// `Engine::read_whole_subtree` — the whole subtree read at once, by a pre-fire burst: the one
    /// that stands, or one born for it, of Idle or in place of a rebase.
    ReadWholeSubtree,
    /// `Engine::start_standard_burst` — Idle → a pre-fire burst resting for its first read.
    StartStandardBurst,
    /// `Engine::note` — what an event or a finding said, in a burst.
    Note,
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
    ReadWholeSubtree: "read_whole_subtree",
    StartStandardBurst: "start_standard_burst",
    Note: "note",
    TransitionToBatching: "transition_to_batching",
    TransitionToVerifying: "transition_to_verifying",
    TransitionToDraining: "transition_to_draining",
    TransitionToAwaiting: "transition_to_awaiting",
    TransitionToRebasing: "transition_to_rebasing"
});

/// A watch's state as [`Diagnostic::InvalidBurstTransition`] names it, coarser than
/// [`crate::StateLabel`].
///
/// A burst is told apart only by whether it has fired, so a phase a burst gains moves no word, and
/// a watch without its anchor is `pending` whichever word it reads.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WatchStateDiscriminant {
    Idle,
    Pending,
    ActivePreFire,
    ActivePostFire,
}

crate::words!(WatchStateDiscriminant {
    Idle: "idle",
    Pending: "pending",
    ActivePreFire: "active_pre_fire",
    ActivePostFire: "active_post_fire"
});

/// Why a watch was detached from the engine, as [`Diagnostic::WatchDetached`] says it, so an operator
/// tells the lifecycle paths apart without inferring the trigger from the lines around it.
///
/// - [`Self::Removed`]: the watches the operator wants no longer name it.
/// - [`Self::Replaced`]: the watches the operator wants name it with another path, kind of path,
///   scan or events: it is detached, and a watch of another number attached under its name. An edit
///   of its parameters alone rebinds it in place, and says [`Diagnostic::WatchRebound`] and no
///   `WatchDetached`.
/// - [`Self::MatchVanished`]: a discovery pass no longer finds the match this watch anchors at; one
///   that appears again is minted afresh, under a new number. A match replaced under its name is
///   still found, so its watch outlives the replace with its run history.
/// - [`Self::TemplateDetached`]: the dynamic watch that minted this match was detached, whatever
///   detached it, and its matches follow it.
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

/// What a watch without its anchor has seen of its path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentWitness {
    /// Never incomplete: an anchor it finds may have been there all along, so its Seed is told of
    /// no appearance.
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

/// Who a line about a watch the engine holds is about, as the step that made the line held it: a
/// reader after the step cannot ask the registry, which the same step may have taken the watch out
/// of.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchRef {
    /// The watch's name: a declared watch's `[[watch]].name`, a match's `<template>@<path>`. It
    /// crosses under `watch`, the key `tail` prints it by.
    #[serde(rename = "watch")]
    pub name: Arc<str>,
    pub id: WatchId,
    /// The dynamic watch that minted it; `None` for a declared watch.
    pub minted_by: Option<WatchId>,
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

/// A kernel watch the sensor refused: where, and what it said.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchRefusal {
    pub path: LossyPath,
    pub failure: WatchFailure,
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
/// A line names what the engine holds: a watch by its [`WatchRef`], its first field
/// ([`Self::watch`]), and a place by its path, read off the slot where the step holds it. A line
/// about what the engine no longer holds carries the number its input came under: a stale answer's,
/// completion's or event's, a key that matched nothing.
///
/// It crosses as one object: its tag ([`Self::tag`]) under `diag`, then each field under its name,
/// a [`WatchRef`]'s, a [`WatchRefusal`]'s and a [`Failures`]' flat beside the line's own.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "diag", rename_all = "snake_case")]
pub enum Diagnostic {
    /// A `ProbeResponse` whose `(owner, correlation)` is not the read `owner` has in flight: an
    /// answer that arrives after its read was cancelled or its watch detached, or out of order.
    StaleProbeResponse { owner: WatchId, correlation: ProbeCorrelation },
    /// An `EffectComplete` no run awaits, and how its command ended: the watch awaits no run, or
    /// the run it awaits did not emit the Effect `correlation` names. A run is awaited until its
    /// last command ends, so an emission signals a fault, as one command's end delivered twice is.
    /// The engine counts it for nothing, so this line is the one place its `outcome` is said.
    EffectCompleteUnawaited {
        #[serde(flatten)]
        watch: WatchRef,
        correlation: CorrelationId,
        outcome: EffectOutcome,
    },
    /// [`Self::EffectCompleteUnawaited`] for a watch the registry no longer holds: a run is kept
    /// past its watch until its last command ends.
    EffectCompleteForUnknownWatch {
        id: WatchId,
        correlation: CorrelationId,
        outcome: EffectOutcome,
    },
    /// A burst's walk found nothing at the watch's anchor: the watch looks down its path for what
    /// the name holds now, to hold it, or to wait for it. A walk rooted below the anchor that finds
    /// its root gone narrates nothing: the burst, or the one a rebase restarts, reads the listing
    /// that held it.
    ProbeVanished {
        #[serde(flatten)]
        watch: WatchRef,
    },
    /// A read failed at the watch's anchor, or for want of a resource; `failure` says which. A walk
    /// denied its root below the anchor is an unread directory instead
    /// ([`Self::QuiescenceUnreadable`]).
    ProbeFailed {
        #[serde(flatten)]
        watch: WatchRef,
        failure: ProbeFailure,
    },
    /// `FsEvent` arrived at a slot a watch covers — its anchor or a descendant — in none of the
    /// classes that watch's `events` hold (a departure's class by the slot's kind): the engine drops
    /// it before it can drive a burst. The anchor's own departure is never dropped, whatever the
    /// mask: the watch looks down its path for what the name holds now.
    ///
    /// Distinct from [`Self::EventNoConsumer`] (no covering watch at all): there *is* a covering
    /// watch, but the class filter rejects.
    EventClassDropped {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
        event: FsEvent,
    },
    /// `FsEvent::Changed` arrived, in classes its mask admits, for a covered directory the watch
    /// holds as a **boundary** — one its scan shape lists but does not descend into (a directory at
    /// the `max_depth` rim, a `MatchChain` terminus). The snapshot folds only the directory's
    /// identity, where its parent lists it, so no change inside it can move the watch's **proof
    /// object**: the engine drops it before any burst is driven or extended. A departure there moves
    /// that identity and is not dropped: a deleted `MatchChain` terminus must drive the discovery
    /// reconcile's reap.
    ///
    /// Distinct from [`Self::EventClassDropped`]: there the *user's mask* opted out of the class;
    /// here the mask admits it but the proof object cannot see it. The watch's own watches never
    /// stand on a boundary (watch installation is interior-gated), so the event arrives only through
    /// another claim on the slot — e.g. a minted watch's anchor on the discovery terminus.
    EventOutsideProofObject {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
        event: FsEvent,
    },
    /// An event at a slot no claim leans on: one the kernel queued before the slot's watch was let
    /// go, which the engine cannot route anywhere.
    EventOnUnwatchedResource { resource: ResourceId },
    /// An event at a slot a claim leans on, which no watch covers and where it sent no waiting watch
    /// down its path — typically an entry made beside a held anchor, heard by the watch's claim on
    /// its directory: normal operation, not a race or a bug.
    EventNoConsumer { path: LossyPath },
    /// The sensor could not put a watch on `path`, as `failure` says
    /// ([`crate::WatchOutcome::Failed`]). Said where that is news to the slot: an ask refused as
    /// the slot's last one was says nothing, whichever watch asked, and each watch that comes to
    /// rest on the refusal says it on its own line ([`Self::WatchParked`]).
    KernelWatchRefused { path: LossyPath, failure: WatchFailure },
    /// The kernel watch bound at `path` found the entry not as the watch's view holds it — moved
    /// since its read, another object under its name, or nothing there — and names it for the watch's
    /// next read: a bind's finding, not an event.
    BoundNotAsRead {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
    },
    /// A watch without its anchor could not look at the next name of its path below `prefix`, as
    /// `failure` says, and rests there: the [`Self::WatchParked`] after it says what resumes it.
    PendingPathLookFailed {
        #[serde(flatten)]
        watch: WatchRef,
        prefix: LossyPath,
        failure: ProbeFailure,
    },
    /// A watch without its anchor came to rest at `prefix`: `segment`, the next name of its path,
    /// is not there, or holds what the path cannot run through.
    PendingPathAwaitingSegment {
        #[serde(flatten)]
        watch: WatchRef,
        prefix: LossyPath,
        segment: CompactString,
    },
    /// A watch without its anchor came to rest at `prefix`: its anchor's own name, `segment`, holds
    /// what no watch is put on, which `kind` names. A regular file or a directory that takes the
    /// name is the anchor's appearance.
    PendingPathUnwatchable {
        #[serde(flatten)]
        watch: WatchRef,
        prefix: LossyPath,
        segment: CompactString,
        kind: UnwatchableKind,
    },
    /// A watch that waited holds its anchor: `prior` is the word it read while it waited, `pending`
    /// or `parked`, and `witness` what it had seen of its path. A watch that found its anchor before
    /// it came to rest says nothing: its [`Self::WatchAttached`] or [`Self::WatchFired`] is its line.
    PendingPathMaterialized {
        #[serde(flatten)]
        watch: WatchRef,
        prior: StateLabel,
        witness: DescentWitness,
    },
    /// The commands a removed watch left running, as its [`Self::WatchDetached`] said, have ended:
    /// nothing of it is left.
    WatchReaped {
        #[serde(flatten)]
        watch: WatchRef,
    },
    /// A watch without its anchor came to rest on a refusal: of a lookup on its way, of the watch
    /// of the directory it would wait in, or of its anchor's watch or read. `prefix` is the directory
    /// it stands on, where a change resumes it; with none, an overflow, its anchor bound anew for
    /// another watch, or a reload that replaces it does. `refusal` is there where it rests on a
    /// refused kernel watch, whose own line ([`Self::KernelWatchRefused`]) may have been said long
    /// before; a failed lookup and a denied read are each said by the line before this one.
    WatchParked {
        #[serde(flatten)]
        watch: WatchRef,
        prefix: Option<LossyPath>,
        #[serde(flatten)]
        refusal: Option<WatchRefusal>,
    },
    /// The watch's claim on `path`, which `claim` names, went because the sensor refused the slot's
    /// watch, as `failure` says. Said of a claim its watch stood on, as it goes: a held anchor's,
    /// which the watch then waits for, and the directory it stood on, which it then stands above. A
    /// watch whose commands run keeps its anchor to their end.
    WatchClaimPurged {
        #[serde(flatten)]
        watch: WatchRef,
        claim: ClaimKind,
        path: LossyPath,
        failure: WatchFailure,
    },
    /// A probe response's snapshot shape (`File` from `AnchorOk(_)` vs `Dir` from `SubtreeProven
    /// { .. }`) disagrees with the kind the watch holds of its anchor. Structurally unreachable (the
    /// engine types each probe request to the watch's kind and the walker's outcome matches by
    /// construction), so an emission signals a walker regression. The engine takes the answer as
    /// one that found nothing at the anchor ([`Self::ProbeVanished`]), and re-derives from disk.
    AnchorKindMismatch {
        #[serde(flatten)]
        watch: WatchRef,
        prior_kind: ResourceKind,
        response_kind: ResourceKind,
    },
    /// A walk's answer that the watch's view holds no place for: its root, at `path`, lies below a
    /// directory the view holds no listing of, or where the Tree holds no slot. A contract breach,
    /// since every walk roots at its anchor or at a directory its view lists as read, whose slot
    /// its watch's claim holds: the view stays, and the next walk converges.
    SpliceCrossedUncovered {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
    },
    /// `FsEvent` arrived while the watch's command runs: it may be the command's own write, so the
    /// run absorbs it, and its rebase takes it into the baseline, but for what the run failed. Not
    /// said under a run the deadline forced, which absorbs nothing.
    EventAbsorbedByRun {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
        event: FsEvent,
    },
    /// The pre-fire ceiling fired and the walk still could not read a directory it had cause to:
    /// `first_unread`, the first in path order. The burst finishes without committing — an unread
    /// region must never become the dedup / Seed baseline — and the next burst re-proves what it
    /// held.
    QuiescenceCeilingUnreadable {
        #[serde(flatten)]
        watch: WatchRef,
        first_unread: LossyPath,
    },
    /// A walk could not read `unread`, a directory it had cause to read, named once a burst. Before
    /// a fire it is named at the first answer that meets it, and again where it joins anew after a
    /// read that read all it was sent for; the burst reads again a `settle` later, to its deadline,
    /// where [`Self::QuiescenceCeilingUnreadable`] names what it still could not read. A rebase is
    /// not read again: it commits nothing, and parks what its run absorbed for the next burst to
    /// read, or leaves what a forced run owes to the burst it restarts, whose reads name it again.
    QuiescenceUnreadable {
        #[serde(flatten)]
        watch: WatchRef,
        unread: LossyPath,
    },
    /// The kernel's event queue dropped records, so the engine reads again what each watch stands
    /// on. Said once an overflow, it is the engine's only "we missed events" signal, so an operator
    /// seeing it should tune the load condition (`max_queued_events` saturation, a slow actuator
    /// blocking the watcher's drain).
    SensorOverflow,
    /// A watch entered the registry, a declared watch or a match: the first line about it. Narration
    /// alone: hot reload resolves a name through the registry's `by_name` index.
    WatchAttached {
        #[serde(flatten)]
        watch: WatchRef,
    },
    /// A watch emitted [`crate::Effect`]s on this emission pass. `count` is `1` for a `SubtreeRoot`
    /// emission, and the per-leaf emission count for a `PerStableFile` one — the diagnostic
    /// aggregates the pass so a one-watch-many-files burst is one wire event, not N. `forced` is
    /// what the burst's deadline cut short where it forced the run; a forced conclusion that runs
    /// nothing — a view its baseline holds, a fold — says nothing of its deadline.
    WatchFired {
        #[serde(flatten)]
        watch: WatchRef,
        count: NonZeroU32,
        forced: Option<ForcedWindow>,
    },
    /// A watch's run ended with `failures.count` of its `commands` failed, the last of them as
    /// `failures.last` says. Said once a run, at its last completion, which need not be a failure's;
    /// a run whose commands all exited Ok says nothing.
    RunFailed {
        #[serde(flatten)]
        watch: WatchRef,
        commands: NonZeroU32,
        #[serde(flatten)]
        failures: Failures,
    },
    /// A burst folded instead of firing: an armed `absorb` window caught a would-have-fired verdict,
    /// so the engine advanced the baseline silently (the rebase-family seal) rather than running
    /// its watch's reaction. The fold counterpart of [`Self::WatchFired`] — one emission per folded
    /// episode, where a concluded burst whose view differs from its baseline folds.
    ///
    /// Carries **no hash**: the metadata hash is meaningless across machines, and folding a remote
    /// replication is the whole point. Bumps the watch's `absorb_count`.
    QuiescenceAbsorbed {
        #[serde(flatten)]
        watch: WatchRef,
    },
    /// An operator `absorb` armed a window on a watch: one line per watch it reached, so a `tail`
    /// sees each arm, not only the eventual [`Self::QuiescenceAbsorbed`] fold. `mode` distinguishes
    /// a one-shot consume-on-first window from a time-boxed persist window; the expiry instant is
    /// **not** carried (an `Instant` has no clean wire wall-clock at this layer — `show` renders
    /// the expiry from live watch state instead).
    AbsorbArmed {
        #[serde(flatten)]
        watch: WatchRef,
        mode: AbsorbMode,
    },
    /// A watch was removed from the engine; `reason` demuxes the origin. Emitted once per removal —
    /// the operator-facing lifecycle signal that complements [`Self::WatchAttached`] /
    /// [`Self::WatchRebound`].
    ///
    /// Distinct from [`Self::WatchRebound`], its parameters rebound in place: its history stands,
    /// and it says no `WatchDetached`. A replace is a detach and an attach, its `WatchDetached`
    /// saying [`DetachReason::Replaced`].
    WatchDetached {
        #[serde(flatten)]
        watch: WatchRef,
        reason: DetachReason,
        /// How many of its commands are still out, where its removal keeps their run:
        /// [`Self::WatchReaped`] says their end. `None` where nothing of it is kept.
        running: Option<NonZeroU32>,
    },
    /// A watch's [`crate::WatchParameters`] were rebound in place: the watches the operator wants
    /// name it where it sits with others, so its next fire runs them.
    ///
    /// A dynamic watch's rebind reaches each of its matches at once and makes one line, naming the
    /// dynamic watch: a count of the matches it reached would repeat its set's size at that instant,
    /// and a line a match would be noise at fan-out.
    WatchRebound {
        #[serde(flatten)]
        watch: WatchRef,
    },
    /// A pass of the dynamic watch matched `path` and minted a watch for it. `kind` is the kind the
    /// Tree stamped on the match's slot; `entry` is how the match entered the dynamic watch's set —
    /// an enumeration pins cold, an appearance owes its first fire — so the line answers "why did /
    /// didn't this mint react".
    DiscoveryMinted {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
        kind: ResourceKind,
        entry: MintEntry,
    },
    /// A pass of the dynamic watch matched a terminus no watch is put on, which `kind` names, and
    /// minted nothing there. Once a dynamic watch's lifetime: later unsupported matches under it
    /// skip silently. Only the line is once — each pass reads the terminus afresh, so a regular file
    /// or a directory that takes the name mints.
    DiscoveryUnsupportedAnchorKind {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
        kind: UnwatchableKind,
    },
    /// The dynamic watch's matches grew past the warning threshold to `count`: the pattern is
    /// matching more targets than typical (likely too broad, e.g. `/*` without further constraint).
    /// Once a dynamic watch's lifetime.
    DiscoveryFanoutThreshold {
        #[serde(flatten)]
        watch: WatchRef,
        count: usize,
    },
    /// A discovery pass went on without the directory at `path`, which its walk had cause to read
    /// and could not: the dynamic watch's matches there are unknown until the directory can be read,
    /// and the matches it minted beneath it stand as they are. One a dynamic watch and directory,
    /// at the discovery burst's ceiling.
    DiscoveryDenied {
        #[serde(flatten)]
        watch: WatchRef,
        path: LossyPath,
    },
    /// A burst-lifecycle helper was invoked on a watch whose state did not match the helper's typed
    /// precondition (e.g., [`BurstHelper::TransitionToVerifying`] on a watch in
    /// [`WatchStateDiscriminant::ActivePostFire`]). The helper bails before mutating any state; this
    /// variant surfaces the routing breach so the originating dispatcher can be fixed.
    ///
    /// `helper` names which entry point bailed; `observed` reports the watch's state at the call. A
    /// watch the engine no longer holds does NOT emit this variant — that is a benign post-detach
    /// race, surfaced only when an op targeting it rises through the usual handlers.
    ///
    /// Structurally unreachable — every dispatcher gates on the state variant before reaching a
    /// helper — but the precondition gates the gate, so any future routing regression surfaces here
    /// instead of silently dropping the transition.
    InvalidBurstTransition {
        #[serde(flatten)]
        watch: WatchRef,
        helper: BurstHelper,
        observed: WatchStateDiscriminant,
    },
}

impl Diagnostic {
    /// The watch it is about: `None` for a line about a slot or the daemon, and for one keyed by
    /// what the engine no longer holds.
    #[must_use]
    pub const fn watch(&self) -> Option<&WatchRef> {
        match self {
            Self::EffectCompleteUnawaited { watch, .. }
            | Self::ProbeVanished { watch }
            | Self::ProbeFailed { watch, .. }
            | Self::EventClassDropped { watch, .. }
            | Self::EventOutsideProofObject { watch, .. }
            | Self::BoundNotAsRead { watch, .. }
            | Self::PendingPathLookFailed { watch, .. }
            | Self::PendingPathAwaitingSegment { watch, .. }
            | Self::PendingPathUnwatchable { watch, .. }
            | Self::PendingPathMaterialized { watch, .. }
            | Self::WatchReaped { watch }
            | Self::WatchParked { watch, .. }
            | Self::WatchClaimPurged { watch, .. }
            | Self::AnchorKindMismatch { watch, .. }
            | Self::SpliceCrossedUncovered { watch, .. }
            | Self::EventAbsorbedByRun { watch, .. }
            | Self::QuiescenceCeilingUnreadable { watch, .. }
            | Self::QuiescenceUnreadable { watch, .. }
            | Self::WatchAttached { watch }
            | Self::WatchFired { watch, .. }
            | Self::RunFailed { watch, .. }
            | Self::QuiescenceAbsorbed { watch }
            | Self::AbsorbArmed { watch, .. }
            | Self::WatchDetached { watch, .. }
            | Self::WatchRebound { watch }
            | Self::DiscoveryMinted { watch, .. }
            | Self::DiscoveryUnsupportedAnchorKind { watch, .. }
            | Self::DiscoveryFanoutThreshold { watch, .. }
            | Self::DiscoveryDenied { watch, .. }
            | Self::InvalidBurstTransition { watch, .. } => Some(watch),
            Self::StaleProbeResponse { .. }
            | Self::EffectCompleteForUnknownWatch { .. }
            | Self::EventOnUnwatchedResource { .. }
            | Self::EventNoConsumer { .. }
            | Self::KernelWatchRefused { .. }
            | Self::SensorOverflow => None,
        }
    }
}

/// Gives `$name` its tags, a row a variant.
///
/// Writes `$tag`, the tags' enum, a variant a row, with its words by [`crate::words!`]; and `tag`,
/// a line's own. A variant with no row does not compile.
macro_rules! tags {
    ($(#[$meta:meta])* $name:ident => $tag:ident { $($variant:ident: $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $tag {
            $($variant),+
        }

        crate::words!($tag { $($variant: $word),+ });

        impl $name {
            /// The tag it is told under.
            #[must_use]
            pub const fn tag(&self) -> $tag {
                match self {
                    $(Self::$variant { .. } => $tag::$variant,)+
                }
            }
        }
    };
}

// A row's word is its variant's name as the derive renames it, the `diag` a line is written under:
// the binary's pinned lines hold the two equal.
tags!(
    /// The tag a [`Diagnostic`] is told under, apart from any line: what a subscription names.
    Diagnostic => DiagnosticTag {
        StaleProbeResponse: "stale_probe_response",
        EffectCompleteUnawaited: "effect_complete_unawaited",
        EffectCompleteForUnknownWatch: "effect_complete_for_unknown_watch",
        ProbeVanished: "probe_vanished",
        ProbeFailed: "probe_failed",
        EventClassDropped: "event_class_dropped",
        EventOutsideProofObject: "event_outside_proof_object",
        EventOnUnwatchedResource: "event_on_unwatched_resource",
        EventNoConsumer: "event_no_consumer",
        KernelWatchRefused: "kernel_watch_refused",
        BoundNotAsRead: "bound_not_as_read",
        PendingPathLookFailed: "pending_path_look_failed",
        PendingPathAwaitingSegment: "pending_path_awaiting_segment",
        PendingPathUnwatchable: "pending_path_unwatchable",
        PendingPathMaterialized: "pending_path_materialized",
        WatchReaped: "watch_reaped",
        WatchParked: "watch_parked",
        WatchClaimPurged: "watch_claim_purged",
        AnchorKindMismatch: "anchor_kind_mismatch",
        SpliceCrossedUncovered: "splice_crossed_uncovered",
        EventAbsorbedByRun: "event_absorbed_by_run",
        QuiescenceCeilingUnreadable: "quiescence_ceiling_unreadable",
        QuiescenceUnreadable: "quiescence_unreadable",
        SensorOverflow: "sensor_overflow",
        WatchAttached: "watch_attached",
        WatchFired: "watch_fired",
        RunFailed: "run_failed",
        QuiescenceAbsorbed: "quiescence_absorbed",
        AbsorbArmed: "absorb_armed",
        WatchDetached: "watch_detached",
        WatchRebound: "watch_rebound",
        DiscoveryMinted: "discovery_minted",
        DiscoveryUnsupportedAnchorKind: "discovery_unsupported_anchor_kind",
        DiscoveryFanoutThreshold: "discovery_fanout_threshold",
        DiscoveryDenied: "discovery_denied",
        InvalidBurstTransition: "invalid_burst_transition"
    }
);
