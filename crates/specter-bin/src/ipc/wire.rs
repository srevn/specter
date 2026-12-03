//! A line of the diagnostic stream — its time, its level, and the wire's projection of a
//! `specter_core::Diagnostic` — and every enum that projection reaches.
//!
//! # The structural wall
//!
//! [`WireDiagnostic`]'s [`From<&Diagnostic>`] is an exhaustive `match` — no wildcard, no fallback.
//! A new [`specter_core::Diagnostic`] variant is a compile error here, and the same discipline
//! mirrors out across every per-core-type `Wire*` enum: a new core variant fails the matching `From`
//! arm.
//!
//! Adding a [`WireDiagnostic`] variant is a paired edit: declare it, write its [`From<&Diagnostic>`]
//! arm, add its arms in [`WireDiagnostic::variant_name`] and [`WireDiagnostic::level`], add a tag
//! entry in [`KNOWN_WIRE_VARIANTS`], and give its line a row in the bin's testkit
//! (`testkit::diagnostic_lines`). The first four edits are exhaustive `match` arms, so the compiler
//! refuses the change without them; a drift test fails until the last two are made.
//!
//! # Deserialize policy
//!
//! [`WireLine`] is **two-way**: the daemon serializes one a diagnostic for the per-conn fan-out
//! ([`crate::driver::Hub::dispatch_to_subscribers`]), and operator clients (`specter tail`, `specter
//! wait`) deserialize the streamed JSON lines back into it. Every wire type it transitively reaches
//! carries both `Serialize` and `Deserialize`; round-trip is structural over the `#[serde]` tags.
//!
//! # Round-trip completeness
//!
//! The field-less projection enums (every `Wire*` carrying a snake_case `as_str` — [`WireDeparture`],
//! [`WireBurstHelper`], …) each declare a fixed-size `ALL` array of their variants, and the
//! round-trip tests iterate `ALL` rather than a hand-written variant slice. An adjacent `const`
//! tripwire keeps `ALL` exhaustive: its match gains one arm per variant, and a newly added variant's
//! arm indexes one slot past the fixed-size array — a hard `unconditional_panic` compile error —
//! until `ALL` grows to list it. Coverage therefore cannot silently drop a variant.
//!
//! # The envelope leads
//!
//! A line serializes `at`, then `level`, then its diagnostic flattened beside them: the `diag` tag,
//! then the variant's fields. The order is the human line's columns (time, level, tag, fields).
//!
//! # Small-string idiom
//!
//! `CompactString` is the IPC layer's small string, on the request side ([`crate::ipc::protocol`]'s
//! `WireRequest`) and the diagnostic side alike: the core diagnostic holds one already, so the
//! projection's clone of a short name allocates nothing.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. Operator clients ship inside the same binary, so the wire surface
//! stays a bin-internal contract.

use compact_str::CompactString;
use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use specter_core::{
    AbsorbMode, BurstHelper, ClaimKind, ClassSet, Departure, DescentEntry, DescentWitness,
    DetachReason, Diagnostic, EffectOutcome, EffectScope, EntryKind, Failures, Forced, FsEvent,
    MintEntry, OverflowScope, ProfileStateDiscriminant, Reaction, ReapTrigger, ResourceKind,
    SpliceFailureCause, StateLabel, SubRef, Termination, Unsettled, UnwatchableKind, WatchFailure,
};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::framing::InfallibleSerialize;
use super::protocol::WireId;

/// RFC 3339 wall-clock projection at second resolution.
///
/// Second precision matches the `SPECTER_TIME` subprocess env ([`specter_actuator`]'s `format_now`)
/// so operators see one timestamp shape across both surfaces. Sub-second digits would be unread by
/// every current consumer and precise-but-NTP-inaccurate on the synthesized `last_fired_at`
/// projection (`project::project_wall`), so the wire disclaims them.
///
/// The projection clamps into the renderable range. A pre-epoch `SystemTime` clamps to
/// [`UNIX_EPOCH`]: a Unix wall clock before 1970 is a wedged clock, and years below 0000 have no
/// RFC 3339 form. NTP stepping, an operator `date` reset, or container clock skew at boot can all
/// produce a pre-epoch value in the wild, so the floor is defense-in-depth, not a theoretical
/// concern. A value past [`Timestamp::MAX`] (late 9999) clamps to it — nothing later is
/// representable.
///
/// # Symmetric validation
///
/// Both [`Serialize`] and [`Deserialize`] are manual and both gate the same vocabulary: the one shape
/// [`render`] produces. Serialize writes the inner `&str` verbatim (it is canonical by construction
/// thanks to its `From<SystemTime>` impl). Deserialize takes any JSON string, parses it as a
/// timestamp, and stores the bytes only if [`render`] reproduces them exactly. A token that is not
/// a timestamp — or another spelling of one (fractional seconds, a numeric offset, lowercase `t` /
/// `z`) — fails the boundary: the wire layer cannot accept opaque text masquerading as a timestamp.
///
/// JSON form is a bare quoted string (`"2026-05-23T15:30:00Z"`), not a wrapped object.
///
/// # Shared allocation
///
/// The inner storage is `Arc<str>`. The fan-out path
/// ([`crate::driver::EngineDriver::forward_diagnostics`]) builds a single `WireTime` per
/// `StepOutput`, and every [`WireLine`] it makes holds a clone: a refcount bump instead of a
/// re-format. The `Display` consumer (status / list / show / tail human renderers) writes the inner
/// `&str` verbatim, so the only consumer outside the JSON wire path is also zero-alloc.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WireTime(Arc<str>);

impl Serialize for WireTime {
    /// Wire form is a bare JSON string — invariant-by-construction RFC 3339 second-resolution UTF-8
    /// thanks to [`Self::from`] and the matching [`Deserialize`] gate.
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireTime {
    /// Parse-on-deserialize: every incoming byte sequence must parse as a timestamp *and* be exactly
    /// what [`render`] produces for it before it becomes a `WireTime`. The gate reuses the
    /// server-side `From` projection's renderer, so the wire vocabulary is invariant in both
    /// directions; a future malformed daemon emit or a hostile client cannot smuggle arbitrary text
    /// — or a second spelling of a timestamp — past this gate.
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        let ts: Timestamp = raw
            .parse()
            .map_err(|e| serde::de::Error::custom(format!("invalid RFC 3339 timestamp: {e}")))?;
        let canonical = render(ts);
        if raw != canonical {
            return Err(serde::de::Error::custom(format!(
                "non-canonical RFC 3339 timestamp {raw:?}: expected {canonical:?}"
            )));
        }
        Ok(Self(Arc::from(raw)))
    }
}

impl From<SystemTime> for WireTime {
    fn from(t: SystemTime) -> Self {
        let ts = match Timestamp::try_from(t) {
            Ok(ts) if ts >= Timestamp::UNIX_EPOCH => ts,
            _ => {
                let clamped = if t < UNIX_EPOCH { Timestamp::UNIX_EPOCH } else { Timestamp::MAX };
                tracing::warn!(
                    ?t,
                    %clamped,
                    "specter ipc: SystemTime outside the renderable range clamped",
                );
                clamped
            }
        };
        Self(Arc::from(render(ts)))
    }
}

/// The one shape every [`WireTime`] holds — RFC 3339 UTC at second resolution, fractional seconds
/// truncated. Shared by the `From<SystemTime>` projection and the [`Deserialize`] gate's
/// canonical-form check so the two cannot drift.
fn render(ts: Timestamp) -> String {
    format!("{ts:.0}")
}

impl std::fmt::Display for WireTime {
    /// Renderers reproduce the RFC 3339 token verbatim through `Display`, so the token is a
    /// zero-alloc `&str` write — the only consumer outside the JSON wire path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Wire-shape projection of a filesystem path.
///
/// The schema is JSON-safe: non-UTF-8 bytes ride as `U+FFFD REPLACEMENT CHARACTER` via
/// [`Path::to_string_lossy`], matching `tracing`'s own lossy path projection. The lossy projection
/// runs once at construct time (the [`From`] impls below); the wire serialization is then a
/// structural copy of an already-validated UTF-8 string, so the daemon's `serde_json` path cannot
/// panic on a non-UTF-8 [`PathBuf`] / [`Arc<Path>`] — the structural floor closes the daemon-panic
/// surface a non-UTF-8 path would otherwise open at JSON-serialize time.
///
/// `#[serde(transparent)]` makes the JSON form a bare quoted string (`"/etc/specter.toml"`), not a
/// wrapped object. The shape is symmetric across Serialize and Deserialize: server emits a
/// lossy-projected UTF-8 token, client parses the same bytes back into the inner [`String`].
///
/// `Deserialize` accepts any UTF-8 string (the server-side projection is the gating shape; the client
/// treats the inner bytes as opaque path-display text). The renderer reproduces the value verbatim
/// through [`Display`](std::fmt::Display).
///
/// Construction is one-way: every [`From`] impl projects *into* `WirePath`. There is no
/// `From<String>` — a `WirePath` is built from a path-typed source, not from an unconstrained string.
/// The discipline mirrors [`WireId`]'s "no `From<u64>` from clients" rule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct WirePath(String);

impl From<&Path> for WirePath {
    fn from(p: &Path) -> Self {
        Self(p.to_string_lossy().into_owned())
    }
}

impl From<&PathBuf> for WirePath {
    /// Convenience for the common `WirePath::from(&driver_state.socket_path)` shape. Delegates to
    /// the `&Path` projection.
    fn from(p: &PathBuf) -> Self {
        Self::from(p.as_path())
    }
}

impl From<&Arc<Path>> for WirePath {
    /// Diagnostic-side projection — the engine emits `path: Arc<Path>` fields and the
    /// [`WireDiagnostic::from`] arms reach this impl to project them. Delegates to the `&Path`
    /// projection.
    fn from(p: &Arc<Path>) -> Self {
        Self::from(p.as_ref())
    }
}

impl std::fmt::Display for WirePath {
    /// Renderers reproduce the projected path verbatim through `Display`, so the token is a
    /// zero-alloc `&str` write — used by `status -o human` / `list -o human` / `show -o human` /
    /// `tail -o human` and the embedded `path={path}` fields on diagnostic lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A line of the stream, as the daemon sends it and as `tail` and the daemon's log print it: when,
/// how loud, and what.
///
/// Its level is its diagnostic's, judged once ([`WireDiagnostic::level`]): [`Self::new`] is the one
/// way a line is made, besides reading one back from the daemon that made it.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct WireLine {
    /// The fan-out's wall clock, which every line of one step's output shares.
    at: WireTime,
    level: WireLevel,
    #[serde(flatten)]
    diag: WireDiagnostic,
}

impl WireLine {
    /// The line `diag` makes at `at`, at the level `diag` is judged.
    pub(crate) const fn new(at: WireTime, diag: WireDiagnostic) -> Self {
        Self { at, level: diag.level(), diag }
    }

    pub(crate) const fn at(&self) -> &WireTime {
        &self.at
    }

    pub(crate) const fn level(&self) -> WireLevel {
        self.level
    }

    pub(crate) const fn diag(&self) -> &WireDiagnostic {
        &self.diag
    }
}

/// A line is plain data, structurally infallible to serialize: [`WireTime`]'s manual `serialize_str`
/// over an invariant-by-construction RFC 3339 token, the level's word, and the diagnostic flattened
/// beside them — every [`WireDiagnostic`] variant a struct, as `#[serde(flatten)]` needs, of
/// [`WireId`]s, `Wire*` derives, [`CompactString`]s and [`WirePath`]s as quoted strings, and
/// primitives. No field uses a `serialize_with` adapter that could return `Err`. Marks the fan-out
/// ([`crate::driver::Hub::dispatch_to_subscribers`]), the back-pressure `_missed` marker's flush
/// (`crate::driver::ipc::conns::ConnState::try_dispatch_diag`) and the client `tail -o json` re-emit
/// ([`crate::ipc::client::tail`]) safe for [`crate::ipc::framing::encode_line`] without an
/// `.expect`-at-a-distance.
impl InfallibleSerialize for WireLine {}

/// How loud a line is: the level the daemon's log takes it at, which `tail` prints and paints.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl WireLevel {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 5] = [Self::Error, Self::Warn, Self::Info, Self::Debug, Self::Trace];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireLevel) -> WireLevel {
        match v {
            WireLevel::Error => WireLevel::ALL[0],
            WireLevel::Warn => WireLevel::ALL[1],
            WireLevel::Info => WireLevel::ALL[2],
            WireLevel::Debug => WireLevel::ALL[3],
            WireLevel::Trace => WireLevel::ALL[4],
        }
    }
    const _: fn(WireLevel) -> WireLevel = all_complete;
};

impl std::fmt::Display for WireLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// JSON-line projection of `specter_core::Diagnostic` plus the fan-out path's `_missed` back-pressure
/// marker.
///
/// Internally tagged on `diag`, and flattened into its [`WireLine`] beside the line's time and level.
///
/// Tag vocabulary is snake_case (`#[serde(rename_all = "snake_case")]`) so a single operator-visible
/// vocabulary covers `tail --filter`, the streamed JSON's `diag` field, and every other `Wire*` enum
/// in this module (they all carry the same serde rename). The only exception is [`Self::Missed`],
/// which keeps an explicit `#[serde(rename = "_missed")]` override — the underscore prefix is the
/// collision-protection token reserved for the fan-out back-pressure marker, never a Rust identifier
/// and so unreachable from a future `specter_core::Diagnostic` variant.
///
/// Two-way derive (server serializes for fan-out, client deserializes for tail/wait) — see the module
/// rustdoc's `Deserialize policy` section for the structural invariants the paired edit must
/// preserve.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "diag", rename_all = "snake_case")]
pub(crate) enum WireDiagnostic {
    StaleProbeResponse {
        owner: WireId,
        correlation: u64,
    },
    StaleTimer {
        id: u64,
    },
    EffectCompleteUnawaited {
        #[serde(flatten)]
        sub: WireSubRef,
        profile: WireId,
        correlation: u64,
        outcome: WireEffectOutcome,
    },
    EffectCompleteForUnknownSub {
        sub: WireId,
        correlation: u64,
        outcome: WireEffectOutcome,
    },
    DetachUnknownSub {
        sub: WireId,
    },
    ConfigDiffUnknownSub {
        name: CompactString,
    },
    ConfigDiffRebindFallbackAttach {
        name: CompactString,
    },
    ProbeVanished {
        profile: WireId,
    },
    ProbeFailed {
        profile: WireId,
        errno: i32,
    },
    EventClassDropped {
        resource: WireId,
        event: WireFsEvent,
        profile: WireId,
    },
    EventOutsideProofObject {
        resource: WireId,
        event: WireFsEvent,
        profile: WireId,
    },
    EventOnUnwatchedResource {
        resource: WireId,
    },
    EventNoConsumer {
        resource: WireId,
    },
    WatchOpRejected {
        resource: WireId,
        failure: WireWatchFailure,
    },
    BoundNotAsRead {
        profile: WireId,
        resource: WireId,
    },
    PendingPathProbeVanished {
        profile: WireId,
        prefix: WireId,
    },
    PendingPathProbeFailed {
        profile: WireId,
        prefix: WireId,
        errno: i32,
    },
    PendingPathAwaitingSegment {
        profile: WireId,
        prefix: WireId,
        segment: CompactString,
    },
    PendingPathUnwatchable {
        profile: WireId,
        prefix: WireId,
        segment: CompactString,
        kind: WireUnwatchableKind,
    },
    PendingPathRetriesExhausted {
        profile: WireId,
        prefix: WireId,
        retries: u8,
        errno: i32,
    },
    PendingPathMaterialized {
        profile: WireId,
        anchor: WireId,
        entry: WireDescentEntry,
        witness: WireDescentWitness,
    },
    ReapPendingCancelled {
        profile: WireId,
    },
    ProfileReaped {
        profile: WireId,
        via: WireReapTrigger,
    },
    ProfileParked {
        profile: WireId,
        /// The cached recovery channel (`watch_root_parent`), if any — `None` is a channel-less park
        /// whose recovery waits on an overflow, a re-attach, or detach.
        recovery: Option<WireId>,
    },
    ProfileClaimPurged {
        profile: WireId,
        claim: WireClaimKind,
        resource: WireId,
        failure: WireWatchFailure,
    },
    AttachPathInvalid {
        path: WirePath,
        /// Operator-visible explanation of *why* the path was rejected. The core-side carrier is a
        /// `&'static str` literal; on the wire it becomes an owned [`String`] so the symmetric client
        /// deserialize lifts cleanly into the same shape every other text field on this enum carries.
        hint: String,
    },
    AttachResourceStale {
        resource: WireId,
    },
    AnchorKindMismatch {
        profile: WireId,
        prior_kind: WireResourceKind,
        response_kind: WireResourceKind,
    },
    SpliceCrossedUncovered {
        profile: WireId,
        target: WireId,
        cause: WireSpliceFailureCause,
    },
    EventAbsorbedByFireTail {
        profile: WireId,
        resource: WireId,
        event: WireFsEvent,
    },
    QuiescenceCeilingUnreadable {
        profile: WireId,
        first_unread: WirePath,
    },
    QuiescenceUnreadable {
        profile: WireId,
        unread: WirePath,
    },
    SensorOverflow {
        scope: WireOverflowScope,
    },
    SubAttached {
        #[serde(flatten)]
        sub: WireSubRef,
        profile: WireId,
    },
    SubFired {
        #[serde(flatten)]
        sub: WireSubRef,
        profile: WireId,
        count: NonZeroU32,
        forced: Option<WireForced>,
    },
    RunFailed {
        #[serde(flatten)]
        sub: WireSubRef,
        profile: WireId,
        commands: NonZeroU32,
        #[serde(flatten)]
        failures: WireFailures,
    },
    QuiescenceAbsorbed {
        profile: WireId,
    },
    AbsorbArmed {
        profile: WireId,
        mode: WireAbsorbMode,
    },
    SubDetached {
        #[serde(flatten)]
        sub: WireSubRef,
        profile: WireId,
        reason: WireDetachReason,
    },
    SubRebound {
        #[serde(flatten)]
        sub: WireSubRef,
    },
    RebindUnknownSub {
        sub: WireId,
    },
    DiscoveryMinted {
        template: WireId,
        path: WirePath,
        kind: WireResourceKind,
        entry: WireMintEntry,
    },
    DiscoveryUnsupportedAnchorKind {
        template: WireId,
        path: WirePath,
        kind: WireEntryKind,
    },
    DiscoveryFanoutThreshold {
        template: WireId,
        count: usize,
    },
    DiscoverySubReaped {
        template: WireId,
        sub: WireId,
        path: WirePath,
    },
    DiscoveryDenied {
        template: WireId,
        path: WirePath,
    },
    InvalidBurstTransition {
        profile: WireId,
        helper: WireBurstHelper,
        observed: WireProfileStateDiscriminant,
    },
    WalkerContractViolated {
        owner: WireId,
    },
    /// Fan-out back-pressure marker — not derived from any `specter_core::Diagnostic`. Emitted by
    /// [`crate::driver::Hub::dispatch_to_subscribers`] when a wedged subscriber's queue overflowed
    /// and the dispatch loop had to drop diag lines; the marker tells the operator how many were
    /// skipped before the next reachable line. The underscore-prefix protects against collision with
    /// any future core variant named `Missed`; `#[serde(rename = "_missed")]` overrides the enum's
    /// `rename_all = "snake_case"` default (which would otherwise emit the bare `missed` token a
    /// core variant could legitimately occupy).
    #[serde(rename = "_missed")]
    Missed {
        count: u32,
    },
}

impl From<&Diagnostic> for WireDiagnostic {
    fn from(d: &Diagnostic) -> Self {
        match d {
            Diagnostic::StaleProbeResponse { owner, correlation } => Self::StaleProbeResponse {
                owner: WireId::from(*owner),
                correlation: correlation.as_u64(),
            },
            Diagnostic::StaleTimer { id } => Self::StaleTimer { id: id.as_u64() },
            Diagnostic::EffectCompleteUnawaited { sub, profile, correlation, outcome } => {
                Self::EffectCompleteUnawaited {
                    sub: WireSubRef::from(sub),
                    profile: WireId::from(*profile),
                    correlation: correlation.as_u64(),
                    outcome: WireEffectOutcome::from(*outcome),
                }
            }
            Diagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome } => {
                Self::EffectCompleteForUnknownSub {
                    sub: WireId::from(*sub),
                    correlation: correlation.as_u64(),
                    outcome: WireEffectOutcome::from(*outcome),
                }
            }
            Diagnostic::DetachUnknownSub { sub } => {
                Self::DetachUnknownSub { sub: WireId::from(*sub) }
            }
            Diagnostic::ConfigDiffUnknownSub { name } => {
                Self::ConfigDiffUnknownSub { name: name.clone() }
            }
            Diagnostic::ConfigDiffRebindFallbackAttach { name } => {
                Self::ConfigDiffRebindFallbackAttach { name: name.clone() }
            }
            Diagnostic::ProbeVanished { profile } => {
                Self::ProbeVanished { profile: WireId::from(*profile) }
            }
            Diagnostic::ProbeFailed { profile, failure } => Self::ProbeFailed {
                profile: WireId::from(*profile),
                // Wire carries the operator-visible integer; the typed routing-target variant is
                // engine-internal.
                errno: failure.errno(),
            },
            Diagnostic::EventClassDropped { resource, event, profile } => Self::EventClassDropped {
                resource: WireId::from(*resource),
                event: WireFsEvent::from(*event),
                profile: WireId::from(*profile),
            },
            Diagnostic::EventOutsideProofObject { resource, event, profile } => {
                Self::EventOutsideProofObject {
                    resource: WireId::from(*resource),
                    event: WireFsEvent::from(*event),
                    profile: WireId::from(*profile),
                }
            }
            Diagnostic::EventOnUnwatchedResource { resource } => {
                Self::EventOnUnwatchedResource { resource: WireId::from(*resource) }
            }
            Diagnostic::EventNoConsumer { resource } => {
                Self::EventNoConsumer { resource: WireId::from(*resource) }
            }
            Diagnostic::WatchOpRejected { resource, failure } => Self::WatchOpRejected {
                resource: WireId::from(*resource),
                failure: WireWatchFailure::from(*failure),
            },
            Diagnostic::BoundNotAsRead { profile, resource } => Self::BoundNotAsRead {
                profile: WireId::from(*profile),
                resource: WireId::from(*resource),
            },
            Diagnostic::PendingPathProbeVanished { profile, prefix } => {
                Self::PendingPathProbeVanished {
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                }
            }
            Diagnostic::PendingPathProbeFailed { profile, prefix, failure } => {
                Self::PendingPathProbeFailed {
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    errno: failure.errno(),
                }
            }
            Diagnostic::PendingPathAwaitingSegment { profile, prefix, segment } => {
                Self::PendingPathAwaitingSegment {
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    segment: segment.clone(),
                }
            }
            Diagnostic::PendingPathUnwatchable { profile, prefix, segment, kind } => {
                Self::PendingPathUnwatchable {
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    segment: segment.clone(),
                    kind: WireUnwatchableKind::from(*kind),
                }
            }
            Diagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno } => {
                Self::PendingPathRetriesExhausted {
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    retries: *retries,
                    errno: *errno,
                }
            }
            Diagnostic::PendingPathMaterialized { profile, anchor, entry, witness } => {
                Self::PendingPathMaterialized {
                    profile: WireId::from(*profile),
                    anchor: WireId::from(*anchor),
                    entry: WireDescentEntry::from(*entry),
                    witness: WireDescentWitness::from(*witness),
                }
            }
            Diagnostic::ReapPendingCancelled { profile } => {
                Self::ReapPendingCancelled { profile: WireId::from(*profile) }
            }
            Diagnostic::ProfileReaped { profile, via } => Self::ProfileReaped {
                profile: WireId::from(*profile),
                via: WireReapTrigger::from(*via),
            },
            Diagnostic::ProfileParked { profile, recovery } => Self::ProfileParked {
                profile: WireId::from(*profile),
                recovery: recovery.map(WireId::from),
            },
            Diagnostic::ProfileClaimPurged { profile, claim, resource, failure } => {
                Self::ProfileClaimPurged {
                    profile: WireId::from(*profile),
                    claim: WireClaimKind::from(*claim),
                    resource: WireId::from(*resource),
                    failure: WireWatchFailure::from(*failure),
                }
            }
            Diagnostic::AttachPathInvalid { path, hint } => {
                Self::AttachPathInvalid { path: WirePath::from(path), hint: (*hint).to_owned() }
            }
            Diagnostic::AttachResourceStale { resource } => {
                Self::AttachResourceStale { resource: WireId::from(*resource) }
            }
            Diagnostic::AnchorKindMismatch { profile, prior_kind, response_kind } => {
                Self::AnchorKindMismatch {
                    profile: WireId::from(*profile),
                    prior_kind: WireResourceKind::from(*prior_kind),
                    response_kind: WireResourceKind::from(*response_kind),
                }
            }
            Diagnostic::SpliceCrossedUncovered { profile, target, cause } => {
                Self::SpliceCrossedUncovered {
                    profile: WireId::from(*profile),
                    target: WireId::from(*target),
                    cause: WireSpliceFailureCause::from(*cause),
                }
            }
            Diagnostic::EventAbsorbedByFireTail { profile, resource, event } => {
                Self::EventAbsorbedByFireTail {
                    profile: WireId::from(*profile),
                    resource: WireId::from(*resource),
                    event: WireFsEvent::from(*event),
                }
            }
            Diagnostic::QuiescenceCeilingUnreadable { profile, first_unread } => {
                Self::QuiescenceCeilingUnreadable {
                    profile: WireId::from(*profile),
                    first_unread: WirePath::from(first_unread),
                }
            }
            Diagnostic::QuiescenceUnreadable { profile, unread } => Self::QuiescenceUnreadable {
                profile: WireId::from(*profile),
                unread: WirePath::from(unread),
            },
            Diagnostic::SensorOverflow { scope } => {
                Self::SensorOverflow { scope: WireOverflowScope::from(*scope) }
            }
            Diagnostic::SubAttached { sub, profile } => {
                Self::SubAttached { sub: WireSubRef::from(sub), profile: WireId::from(*profile) }
            }
            Diagnostic::SubFired { sub, profile, count, forced } => Self::SubFired {
                sub: WireSubRef::from(sub),
                profile: WireId::from(*profile),
                count: *count,
                forced: forced.as_ref().map(WireForced::from),
            },
            Diagnostic::RunFailed { sub, profile, commands, failures } => Self::RunFailed {
                sub: WireSubRef::from(sub),
                profile: WireId::from(*profile),
                commands: *commands,
                failures: WireFailures::from(*failures),
            },
            Diagnostic::QuiescenceAbsorbed { profile } => {
                Self::QuiescenceAbsorbed { profile: WireId::from(*profile) }
            }
            Diagnostic::AbsorbArmed { profile, mode } => Self::AbsorbArmed {
                profile: WireId::from(*profile),
                mode: WireAbsorbMode::from(*mode),
            },
            Diagnostic::SubDetached { sub, profile, reason } => Self::SubDetached {
                sub: WireSubRef::from(sub),
                profile: WireId::from(*profile),
                reason: WireDetachReason::from(*reason),
            },
            Diagnostic::SubRebound { sub } => Self::SubRebound { sub: WireSubRef::from(sub) },
            Diagnostic::RebindUnknownSub { sub } => {
                Self::RebindUnknownSub { sub: WireId::from(*sub) }
            }
            Diagnostic::DiscoveryMinted { template, path, kind, entry } => Self::DiscoveryMinted {
                template: WireId::from(*template),
                path: WirePath::from(path),
                kind: WireResourceKind::from(*kind),
                entry: WireMintEntry::from(*entry),
            },
            Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
                Self::DiscoveryUnsupportedAnchorKind {
                    template: WireId::from(*template),
                    path: WirePath::from(path),
                    kind: WireEntryKind::from(*kind),
                }
            }
            Diagnostic::DiscoveryFanoutThreshold { template, count } => {
                Self::DiscoveryFanoutThreshold { template: WireId::from(*template), count: *count }
            }
            Diagnostic::DiscoverySubReaped { template, sub, path } => Self::DiscoverySubReaped {
                template: WireId::from(*template),
                sub: WireId::from(*sub),
                path: WirePath::from(path),
            },
            Diagnostic::DiscoveryDenied { template, path } => Self::DiscoveryDenied {
                template: WireId::from(*template),
                path: WirePath::from(path),
            },
            Diagnostic::InvalidBurstTransition { profile, helper, observed } => {
                Self::InvalidBurstTransition {
                    profile: WireId::from(*profile),
                    helper: WireBurstHelper::from(*helper),
                    observed: WireProfileStateDiscriminant::from(*observed),
                }
            }
            Diagnostic::WalkerContractViolated { owner } => {
                Self::WalkerContractViolated { owner: WireId::from(*owner) }
            }
        }
    }
}

impl WireDiagnostic {
    /// Wire tag for this variant — the same `"diag"` field value the JSON form carries. Mirrors the
    /// serde tag exactly: snake_case by default (so [`Self::StaleProbeResponse`] →
    /// `"stale_probe_response"`) or the explicit `#[serde(rename = "...")]` override for
    /// [`Self::Missed`] → `"_missed"`.
    ///
    /// Exhaustive `match` — a new variant without a paired arm fails to compile, keeping the tag
    /// vocabulary single-source against [`KNOWN_WIRE_VARIANTS`].
    ///
    /// Used by `specter tail --filter <variant>` to dispatch lines client-side without re-serializing
    /// through `serde_json::Value`, and by per-event renderers that want the variant tag as a column
    /// without re-walking the JSON.
    pub(crate) const fn variant_name(&self) -> &'static str {
        match self {
            Self::StaleProbeResponse { .. } => "stale_probe_response",
            Self::StaleTimer { .. } => "stale_timer",
            Self::EffectCompleteUnawaited { .. } => "effect_complete_unawaited",
            Self::EffectCompleteForUnknownSub { .. } => "effect_complete_for_unknown_sub",
            Self::DetachUnknownSub { .. } => "detach_unknown_sub",
            Self::ConfigDiffUnknownSub { .. } => "config_diff_unknown_sub",
            Self::ConfigDiffRebindFallbackAttach { .. } => "config_diff_rebind_fallback_attach",
            Self::ProbeVanished { .. } => "probe_vanished",
            Self::ProbeFailed { .. } => "probe_failed",
            Self::EventClassDropped { .. } => "event_class_dropped",
            Self::EventOutsideProofObject { .. } => "event_outside_proof_object",
            Self::EventOnUnwatchedResource { .. } => "event_on_unwatched_resource",
            Self::EventNoConsumer { .. } => "event_no_consumer",
            Self::WatchOpRejected { .. } => "watch_op_rejected",
            Self::BoundNotAsRead { .. } => "bound_not_as_read",
            Self::PendingPathProbeVanished { .. } => "pending_path_probe_vanished",
            Self::PendingPathProbeFailed { .. } => "pending_path_probe_failed",
            Self::PendingPathAwaitingSegment { .. } => "pending_path_awaiting_segment",
            Self::PendingPathUnwatchable { .. } => "pending_path_unwatchable",
            Self::PendingPathRetriesExhausted { .. } => "pending_path_retries_exhausted",
            Self::PendingPathMaterialized { .. } => "pending_path_materialized",
            Self::ReapPendingCancelled { .. } => "reap_pending_cancelled",
            Self::ProfileReaped { .. } => "profile_reaped",
            Self::ProfileParked { .. } => "profile_parked",
            Self::ProfileClaimPurged { .. } => "profile_claim_purged",
            Self::AttachPathInvalid { .. } => "attach_path_invalid",
            Self::AttachResourceStale { .. } => "attach_resource_stale",
            Self::AnchorKindMismatch { .. } => "anchor_kind_mismatch",
            Self::SpliceCrossedUncovered { .. } => "splice_crossed_uncovered",
            Self::EventAbsorbedByFireTail { .. } => "event_absorbed_by_fire_tail",
            Self::QuiescenceCeilingUnreadable { .. } => "quiescence_ceiling_unreadable",
            Self::QuiescenceUnreadable { .. } => "quiescence_unreadable",
            Self::SensorOverflow { .. } => "sensor_overflow",
            Self::SubAttached { .. } => "sub_attached",
            Self::SubFired { .. } => "sub_fired",
            Self::RunFailed { .. } => "run_failed",
            Self::QuiescenceAbsorbed { .. } => "quiescence_absorbed",
            Self::AbsorbArmed { .. } => "absorb_armed",
            Self::SubDetached { .. } => "sub_detached",
            Self::SubRebound { .. } => "sub_rebound",
            Self::RebindUnknownSub { .. } => "rebind_unknown_sub",
            Self::DiscoveryMinted { .. } => "discovery_minted",
            Self::DiscoveryUnsupportedAnchorKind { .. } => "discovery_unsupported_anchor_kind",
            Self::DiscoveryFanoutThreshold { .. } => "discovery_fanout_threshold",
            Self::DiscoverySubReaped { .. } => "discovery_sub_reaped",
            Self::DiscoveryDenied { .. } => "discovery_denied",
            Self::InvalidBurstTransition { .. } => "invalid_burst_transition",
            Self::WalkerContractViolated { .. } => "walker_contract_violated",
            Self::Missed { .. } => "_missed",
        }
    }

    /// How loud this line is: the one judgment the daemon's log takes it at, and `tail` prints and
    /// paints. A refused watch is as loud as its failure's class: want of a resource is its watcher's
    /// to warn of, once, so each refusal for it is a debug line. An attach a template minted is one
    /// a match, many a pass, where a declared watch's is one a `[[watch]]` block. A descent's
    /// terminus is as loud as what it ends: an attach that found its path there, as each watch's
    /// does at a start, is a debug line; a path that appeared and a park that lifted are a watch's
    /// life.
    pub(crate) const fn level(&self) -> WireLevel {
        match self {
            // A violated invariant of the daemon's own.
            Self::AttachPathInvalid { .. }
            | Self::AnchorKindMismatch { .. }
            | Self::WalkerContractViolated { .. }
            | Self::WatchOpRejected { failure: WireWatchFailure::Invariant { .. }, .. } => {
                WireLevel::Error
            }

            // An edge met and handled: a read or a watch refused, a watch parked, a run in which a
            // command failed, an overflow, a race the daemon recovered from, lines a slow reader
            // lost.
            Self::StaleTimer { .. }
            | Self::EffectCompleteUnawaited { .. }
            | Self::EffectCompleteForUnknownSub { .. }
            | Self::DetachUnknownSub { .. }
            | Self::ProbeVanished { .. }
            | Self::ProbeFailed { .. }
            | Self::EventOnUnwatchedResource { .. }
            | Self::WatchOpRejected { failure: WireWatchFailure::Resource { .. }, .. }
            | Self::PendingPathProbeVanished { .. }
            | Self::PendingPathProbeFailed { .. }
            | Self::PendingPathUnwatchable { .. }
            | Self::PendingPathRetriesExhausted { .. }
            | Self::ProfileParked { .. }
            | Self::ProfileClaimPurged { .. }
            | Self::AttachResourceStale { .. }
            | Self::SpliceCrossedUncovered { .. }
            | Self::QuiescenceCeilingUnreadable { .. }
            | Self::QuiescenceUnreadable { .. }
            | Self::SensorOverflow { .. }
            | Self::RunFailed { .. }
            | Self::RebindUnknownSub { .. }
            | Self::DiscoveryUnsupportedAnchorKind { .. }
            | Self::DiscoveryFanoutThreshold { .. }
            | Self::DiscoveryDenied { .. }
            | Self::InvalidBurstTransition { .. }
            | Self::Missed { .. } => WireLevel::Warn,

            // A watch's life: attached, fired, folded, rebound, detached, its anchor found.
            Self::ConfigDiffUnknownSub { .. }
            | Self::ConfigDiffRebindFallbackAttach { .. }
            | Self::PendingPathMaterialized {
                entry: WireDescentEntry::Loss | WireDescentEntry::Park,
                ..
            }
            | Self::PendingPathMaterialized { witness: WireDescentWitness::Appeared, .. }
            | Self::ProfileReaped { .. }
            | Self::SubAttached { sub: WireSubRef { minted_by: None, .. }, .. }
            | Self::SubFired { .. }
            | Self::QuiescenceAbsorbed { .. }
            | Self::AbsorbArmed { .. }
            | Self::SubDetached { .. }
            | Self::SubRebound { .. } => WireLevel::Info,

            // What a reader of the daemon's own steps wants: a stale probe answer is a supersede
            // the response gate is built for (an overflow's reseed, an arrival after a cancel, a
            // fresh mint), none an operator's to act on.
            Self::StaleProbeResponse { .. }
            | Self::WatchOpRejected { failure: WireWatchFailure::Pressure { .. }, .. }
            | Self::BoundNotAsRead { .. }
            | Self::PendingPathAwaitingSegment { .. }
            | Self::PendingPathMaterialized {
                entry: WireDescentEntry::Attach,
                witness: WireDescentWitness::Unobserved | WireDescentWitness::Absent,
                ..
            }
            | Self::ReapPendingCancelled { .. }
            | Self::SubAttached { sub: WireSubRef { minted_by: Some(_), .. }, .. }
            | Self::DiscoveryMinted { .. }
            | Self::DiscoverySubReaped { .. } => WireLevel::Debug,

            // One an event: an event a mask or a proof object drops, one no watch consumes, one a
            // running command's run absorbs.
            Self::EventClassDropped { .. }
            | Self::EventOutsideProofObject { .. }
            | Self::EventNoConsumer { .. }
            | Self::EventAbsorbedByFireTail { .. } => WireLevel::Trace,
        }
    }
}

/// Operator-visible tag for every [`WireDiagnostic`] variant — the vocabulary `specter tail --filter`
/// validates against and the suggestion list the handler prints on a rejected token.
///
/// Hand-maintained alongside [`WireDiagnostic::variant_name`]; the
/// `known_wire_variants_matches_variant_name` drift test fails if either side adds or drops an entry.
/// Iteration order is the variant declaration order on [`WireDiagnostic`] so operators reading the
/// "Known filters: ..." list see the same order the source declares them in.
pub(crate) const KNOWN_WIRE_VARIANTS: &[&str] = &[
    "stale_probe_response",
    "stale_timer",
    "effect_complete_unawaited",
    "effect_complete_for_unknown_sub",
    "detach_unknown_sub",
    "config_diff_unknown_sub",
    "config_diff_rebind_fallback_attach",
    "probe_vanished",
    "probe_failed",
    "event_class_dropped",
    "event_outside_proof_object",
    "event_on_unwatched_resource",
    "event_no_consumer",
    "watch_op_rejected",
    "bound_not_as_read",
    "pending_path_probe_vanished",
    "pending_path_probe_failed",
    "pending_path_awaiting_segment",
    "pending_path_unwatchable",
    "pending_path_retries_exhausted",
    "pending_path_materialized",
    "reap_pending_cancelled",
    "profile_reaped",
    "profile_parked",
    "profile_claim_purged",
    "attach_path_invalid",
    "attach_resource_stale",
    "anchor_kind_mismatch",
    "splice_crossed_uncovered",
    "event_absorbed_by_fire_tail",
    "quiescence_ceiling_unreadable",
    "quiescence_unreadable",
    "sensor_overflow",
    "sub_attached",
    "sub_fired",
    "run_failed",
    "quiescence_absorbed",
    "absorb_armed",
    "sub_detached",
    "sub_rebound",
    "rebind_unknown_sub",
    "discovery_minted",
    "discovery_unsupported_anchor_kind",
    "discovery_fanout_threshold",
    "discovery_sub_reaped",
    "discovery_denied",
    "invalid_burst_transition",
    "walker_contract_violated",
    "_missed",
];

/// Who a line about a watch is about ([`specter_core::SubRef`]), flat on its line: the watch's
/// number, its name, and a match's template's number.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WireSubRef {
    pub(crate) sub: WireId,
    pub(crate) name: CompactString,
    pub(crate) minted_by: Option<WireId>,
}

impl From<&SubRef> for WireSubRef {
    fn from(sub: &SubRef) -> Self {
        Self {
            sub: WireId::from(sub.id),
            name: sub.name.clone(),
            minted_by: sub.minted_by.map(WireId::from),
        }
    }
}

/// A fs event on the wire: the word of each class its object changed in, joined by `+` in the order
/// structure, content, metadata (`content_changed+metadata_changed`), or the word of its departure.
///
/// Both directions are manual and gate one vocabulary, as [`WireTime`]'s do: [`Serialize`] writes
/// the canonical form [`Display`](std::fmt::Display) renders, and [`Deserialize`] admits a token
/// only where it renders back to exactly that token — so no order, repeat or empty set but the one
/// the projection makes crosses the boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireFsEvent {
    /// The classes changed, never none: the projection makes one from a change of some class.
    Changed(ClassSet),
    Gone(WireDeparture),
}

/// Each class's word, as a `[[watch]]`'s `events` names it, in the order a set of several lists them:
/// a mask's on `show` ([`WireClassSet`]), and, `_changed` after it, a change's on the stream.
const CLASS_WORDS: [(ClassSet, &str); 3] = [
    (ClassSet::STRUCTURE, "structure"),
    (ClassSet::CONTENT, "content"),
    (ClassSet::METADATA, "metadata"),
];

/// The class `word` names in [`CLASS_WORDS`].
fn class_named(word: &str) -> Option<ClassSet> {
    CLASS_WORDS.iter().find(|(_, known)| *known == word).map(|&(class, _)| class)
}

impl From<FsEvent> for WireFsEvent {
    fn from(e: FsEvent) -> Self {
        match e {
            FsEvent::Changed(classes) => Self::Changed(classes),
            FsEvent::Gone(departure) => Self::Gone(WireDeparture::from(departure)),
        }
    }
}

impl std::fmt::Display for WireFsEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed(classes) => {
                let mut joiner = "";
                for word in WireClassSet(*classes).words() {
                    write!(f, "{joiner}{word}_changed")?;
                    joiner = "+";
                }
                Ok(())
            }
            Self::Gone(departure) => f.write_str(departure.as_str()),
        }
    }
}

impl Serialize for WireFsEvent {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WireFsEvent {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        let event = match WireDeparture::ALL.into_iter().find(|d| d.as_str() == raw) {
            Some(departure) => Self::Gone(departure),
            None => Self::Changed(raw.split('+').try_fold(ClassSet::EMPTY, |classes, word| {
                word.strip_suffix("_changed")
                    .and_then(class_named)
                    .map(|class| classes | class)
                    .ok_or_else(|| {
                        serde::de::Error::custom(format!("unknown fs event word {word:?}"))
                    })
            })?),
        };
        if event.to_string() != raw {
            return Err(serde::de::Error::custom(format!(
                "non-canonical fs event {raw:?}: expected {:?}",
                event.to_string()
            )));
        }
        Ok(event)
    }
}

/// A mask on the wire ([`ClassSet`]): its classes' words, as a `[[watch]]`'s `events` lists them
/// (`["structure", "content"]`).
///
/// Both directions are manual and gate one vocabulary, as [`WireFsEvent`]'s do: [`Serialize`] lists
/// the classes in [`CLASS_WORDS`]' order, and [`Deserialize`] admits a list only in that order, each
/// class once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WireClassSet(pub(crate) ClassSet);

impl WireClassSet {
    /// The words of its classes, in order.
    pub(crate) fn words(self) -> impl Iterator<Item = &'static str> + Clone {
        CLASS_WORDS
            .into_iter()
            .filter(move |&(class, _)| self.0.contains(class))
            .map(|(_, word)| word)
    }
}

impl Serialize for WireClassSet {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_seq(self.words())
    }
}

impl<'de> Deserialize<'de> for WireClassSet {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let words = Vec::<String>::deserialize(de)?;
        let set = Self(words.iter().try_fold(ClassSet::EMPTY, |classes, word| {
            class_named(word)
                .map(|class| classes | class)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown event class {word:?}")))
        })?);
        if !set.words().eq(words.iter().map(String::as_str)) {
            return Err(serde::de::Error::custom(format!(
                "non-canonical event classes {words:?}: expected {:?}",
                set.words().collect::<Vec<_>>()
            )));
        }
        Ok(set)
    }
}

/// How a watched object left its name, on the wire.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireDeparture {
    Removed,
    Renamed,
    Revoked,
}

impl From<Departure> for WireDeparture {
    fn from(d: Departure) -> Self {
        match d {
            Departure::Removed => Self::Removed,
            Departure::Renamed => Self::Renamed,
            Departure::Revoked => Self::Revoked,
        }
    }
}

impl WireDeparture {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] = [Self::Removed, Self::Renamed, Self::Revoked];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::Renamed => "renamed",
            Self::Revoked => "revoked",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireDeparture) -> WireDeparture {
        match v {
            WireDeparture::Removed => WireDeparture::ALL[0],
            WireDeparture::Renamed => WireDeparture::ALL[1],
            WireDeparture::Revoked => WireDeparture::ALL[2],
        }
    }
    const _: fn(WireDeparture) -> WireDeparture = all_complete;
};

impl std::fmt::Display for WireDeparture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub(crate) enum WireOverflowScope {
    Resource { resource: WireId },
    Global,
}

impl From<OverflowScope> for WireOverflowScope {
    fn from(s: OverflowScope) -> Self {
        match s {
            OverflowScope::Resource(r) => Self::Resource { resource: WireId::from(r) },
            OverflowScope::Global => Self::Global,
        }
    }
}

impl std::fmt::Display for WireOverflowScope {
    /// Operator-visible label — `resource/<id>` for the per-resource arm, bare `global` for the
    /// daemon-wide arm. Mirrors [`WireTime`] / [`WirePath`]: the renderer writes the projection
    /// verbatim through the formatter, no per-event allocation.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resource { resource } => write!(f, "resource/{}", resource.0),
            Self::Global => f.write_str("global"),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum WireWatchFailure {
    Pressure { errno: i32 },
    Resource { errno: i32 },
    Invariant { errno: i32 },
}

impl From<WatchFailure> for WireWatchFailure {
    fn from(f: WatchFailure) -> Self {
        match f {
            WatchFailure::Pressure { errno } => Self::Pressure { errno },
            WatchFailure::Unwatchable { errno } => Self::Resource { errno },
            WatchFailure::Invariant { errno } => Self::Invariant { errno },
        }
    }
}

impl std::fmt::Display for WireWatchFailure {
    /// Operator-visible label — `<class>(errno=<n>)` so the failure class and the raw kernel errno
    /// read together. Operators chasing kernel-pressure incidents see the errno without consulting
    /// `errno.h` separately. Mirrors [`WireTime`] / [`WirePath`]'s `Display`-as-projection precedent.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pressure { errno } => write!(f, "pressure(errno={errno})"),
            Self::Resource { errno } => write!(f, "resource(errno={errno})"),
            Self::Invariant { errno } => write!(f, "invariant(errno={errno})"),
        }
    }
}

/// How a failed command ended, on the wire: the daemon's failure to start or wait on it, its exit
/// status, the signal that killed it, or the daemon's stop.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum WireTermination {
    Internal,
    Exit { code: i32 },
    Signal { signal: i32 },
    Stopped,
}

impl From<Termination> for WireTermination {
    fn from(t: Termination) -> Self {
        match t {
            Termination::Internal => Self::Internal,
            Termination::Exit(code) => Self::Exit { code },
            Termination::Signal(signal) => Self::Signal { signal },
            Termination::Stopped => Self::Stopped,
        }
    }
}

impl std::fmt::Display for WireTermination {
    /// One token, as a line's field takes it: `internal`, `exit(3)`, `signal(15)`, `stopped`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Internal => f.write_str("internal"),
            Self::Exit { code } => write!(f, "exit({code})"),
            Self::Signal { signal } => write!(f, "signal({signal})"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

/// How a command ended, on the wire: `ok`, or as it failed, in [`WireTermination`]'s own word.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum WireEffectOutcome {
    Ok,
    #[serde(untagged)]
    Failed(WireTermination),
}

impl From<EffectOutcome> for WireEffectOutcome {
    fn from(o: EffectOutcome) -> Self {
        match o {
            EffectOutcome::Ok => Self::Ok,
            EffectOutcome::Failed(ended) => Self::Failed(WireTermination::from(ended)),
        }
    }
}

impl std::fmt::Display for WireEffectOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok => f.write_str("ok"),
            Self::Failed(ended) => ended.fmt(f),
        }
    }
}

/// How many of a run's commands failed, and how the last of them ended ([`Failures`]), flat on what
/// carries them.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireFailures {
    pub(crate) failed: NonZeroU32,
    pub(crate) last: WireTermination,
}

impl From<Failures> for WireFailures {
    fn from(f: Failures) -> Self {
        Self { failed: f.count, last: WireTermination::from(f.last) }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireReapTrigger {
    Immediate,
    DeferredFromBurst,
}

impl From<ReapTrigger> for WireReapTrigger {
    fn from(t: ReapTrigger) -> Self {
        match t {
            ReapTrigger::Immediate => Self::Immediate,
            ReapTrigger::DeferredFromBurst => Self::DeferredFromBurst,
        }
    }
}

impl WireReapTrigger {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Immediate, Self::DeferredFromBurst];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::DeferredFromBurst => "deferred_from_burst",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireReapTrigger) -> WireReapTrigger {
        match v {
            WireReapTrigger::Immediate => WireReapTrigger::ALL[0],
            WireReapTrigger::DeferredFromBurst => WireReapTrigger::ALL[1],
        }
    }
    const _: fn(WireReapTrigger) -> WireReapTrigger = all_complete;
};

impl std::fmt::Display for WireReapTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireResourceKind {
    File,
    Dir,
    Unknown,
}

impl From<ResourceKind> for WireResourceKind {
    fn from(k: ResourceKind) -> Self {
        match k {
            ResourceKind::File => Self::File,
            ResourceKind::Dir => Self::Dir,
            ResourceKind::Unknown => Self::Unknown,
        }
    }
}

impl WireResourceKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] = [Self::File, Self::Dir, Self::Unknown];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Unknown => "unknown",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireResourceKind) -> WireResourceKind {
        match v {
            WireResourceKind::File => WireResourceKind::ALL[0],
            WireResourceKind::Dir => WireResourceKind::ALL[1],
            WireResourceKind::Unknown => WireResourceKind::ALL[2],
        }
    }
    const _: fn(WireResourceKind) -> WireResourceKind = all_complete;
};

/// Mirror of [`specter_core::EntryKind`] — the snapshot-side kind, distinct from [`WireResourceKind`]
/// (the Tree-slot kind), which no symlink or special file has. `DiscoveryUnsupportedAnchorKind` names
/// those two, so its wire field carries this vocabulary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl From<EntryKind> for WireEntryKind {
    fn from(k: EntryKind) -> Self {
        match k {
            EntryKind::File => Self::File,
            EntryKind::Dir => Self::Dir,
            EntryKind::Symlink => Self::Symlink,
            EntryKind::Special => Self::Other,
        }
    }
}

impl WireEntryKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 4] = [Self::File, Self::Dir, Self::Symlink, Self::Other];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireEntryKind) -> WireEntryKind {
        match v {
            WireEntryKind::File => WireEntryKind::ALL[0],
            WireEntryKind::Dir => WireEntryKind::ALL[1],
            WireEntryKind::Symlink => WireEntryKind::ALL[2],
            WireEntryKind::Other => WireEntryKind::ALL[3],
        }
    }
    const _: fn(WireEntryKind) -> WireEntryKind = all_complete;
};

impl std::fmt::Display for WireEntryKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mirror of [`specter_core::UnwatchableKind`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireUnwatchableKind {
    Symlink,
    Special,
}

impl From<UnwatchableKind> for WireUnwatchableKind {
    fn from(k: UnwatchableKind) -> Self {
        match k {
            UnwatchableKind::Symlink => Self::Symlink,
            UnwatchableKind::Special => Self::Special,
        }
    }
}

impl WireUnwatchableKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Symlink, Self::Special];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Symlink => "symlink",
            Self::Special => "special",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireUnwatchableKind) -> WireUnwatchableKind {
        match v {
            WireUnwatchableKind::Symlink => WireUnwatchableKind::ALL[0],
            WireUnwatchableKind::Special => WireUnwatchableKind::ALL[1],
        }
    }
    const _: fn(WireUnwatchableKind) -> WireUnwatchableKind = all_complete;
};

impl std::fmt::Display for WireUnwatchableKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for WireResourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mirror of [`specter_core::DescentEntry`], the `entry` of
/// [`WireDiagnostic::PendingPathMaterialized`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireDescentEntry {
    Attach,
    Loss,
    Park,
}

impl From<DescentEntry> for WireDescentEntry {
    fn from(e: DescentEntry) -> Self {
        match e {
            DescentEntry::Attach => Self::Attach,
            DescentEntry::Loss => Self::Loss,
            DescentEntry::Park => Self::Park,
        }
    }
}

impl WireDescentEntry {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] = [Self::Attach, Self::Loss, Self::Park];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Attach => "attach",
            Self::Loss => "loss",
            Self::Park => "park",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireDescentEntry) -> WireDescentEntry {
        match v {
            WireDescentEntry::Attach => WireDescentEntry::ALL[0],
            WireDescentEntry::Loss => WireDescentEntry::ALL[1],
            WireDescentEntry::Park => WireDescentEntry::ALL[2],
        }
    }
    const _: fn(WireDescentEntry) -> WireDescentEntry = all_complete;
};

impl std::fmt::Display for WireDescentEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mirror of [`specter_core::DescentWitness`], the `witness` of
/// [`WireDiagnostic::PendingPathMaterialized`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireDescentWitness {
    Unobserved,
    Absent,
    Appeared,
}

impl From<DescentWitness> for WireDescentWitness {
    fn from(w: DescentWitness) -> Self {
        match w {
            DescentWitness::Unobserved => Self::Unobserved,
            DescentWitness::Absent => Self::Absent,
            DescentWitness::Appeared => Self::Appeared,
        }
    }
}

impl WireDescentWitness {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] = [Self::Unobserved, Self::Absent, Self::Appeared];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::Absent => "absent",
            Self::Appeared => "appeared",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireDescentWitness) -> WireDescentWitness {
        match v {
            WireDescentWitness::Unobserved => WireDescentWitness::ALL[0],
            WireDescentWitness::Absent => WireDescentWitness::ALL[1],
            WireDescentWitness::Appeared => WireDescentWitness::ALL[2],
        }
    }
    const _: fn(WireDescentWitness) -> WireDescentWitness = all_complete;
};

impl std::fmt::Display for WireDescentWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mirror of [`specter_core::MintEntry`], the `entry` of [`WireDiagnostic::DiscoveryMinted`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireMintEntry {
    Enumerated,
    Appeared,
}

impl From<MintEntry> for WireMintEntry {
    fn from(e: MintEntry) -> Self {
        match e {
            MintEntry::Enumerated => Self::Enumerated,
            MintEntry::Appeared => Self::Appeared,
        }
    }
}

impl WireMintEntry {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Enumerated, Self::Appeared];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Enumerated => "enumerated",
            Self::Appeared => "appeared",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireMintEntry) -> WireMintEntry {
        match v {
            WireMintEntry::Enumerated => WireMintEntry::ALL[0],
            WireMintEntry::Appeared => WireMintEntry::ALL[1],
        }
    }
    const _: fn(WireMintEntry) -> WireMintEntry = all_complete;
};

impl std::fmt::Display for WireMintEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireClaimKind {
    Anchor,
    WatchRootParent,
    DescentPrefix,
}

impl From<ClaimKind> for WireClaimKind {
    fn from(c: ClaimKind) -> Self {
        match c {
            ClaimKind::Anchor => Self::Anchor,
            ClaimKind::WatchRootParent => Self::WatchRootParent,
            ClaimKind::DescentPrefix => Self::DescentPrefix,
        }
    }
}

impl WireClaimKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] = [Self::Anchor, Self::WatchRootParent, Self::DescentPrefix];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Anchor => "anchor",
            Self::WatchRootParent => "watch_root_parent",
            Self::DescentPrefix => "descent_prefix",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireClaimKind) -> WireClaimKind {
        match v {
            WireClaimKind::Anchor => WireClaimKind::ALL[0],
            WireClaimKind::WatchRootParent => WireClaimKind::ALL[1],
            WireClaimKind::DescentPrefix => WireClaimKind::ALL[2],
        }
    }
    const _: fn(WireClaimKind) -> WireClaimKind = all_complete;
};

impl std::fmt::Display for WireClaimKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireSpliceFailureCause {
    TargetOutsideAnchorSubtree,
    SlotReapedMidGraft,
    IntermediateUncovered,
}

impl From<SpliceFailureCause> for WireSpliceFailureCause {
    fn from(c: SpliceFailureCause) -> Self {
        match c {
            SpliceFailureCause::TargetOutsideAnchorSubtree => Self::TargetOutsideAnchorSubtree,
            SpliceFailureCause::SlotReapedMidGraft => Self::SlotReapedMidGraft,
            SpliceFailureCause::IntermediateUncovered => Self::IntermediateUncovered,
        }
    }
}

impl WireSpliceFailureCause {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 3] =
        [Self::TargetOutsideAnchorSubtree, Self::SlotReapedMidGraft, Self::IntermediateUncovered];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::TargetOutsideAnchorSubtree => "target_outside_anchor_subtree",
            Self::SlotReapedMidGraft => "slot_reaped_mid_graft",
            Self::IntermediateUncovered => "intermediate_uncovered",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireSpliceFailureCause) -> WireSpliceFailureCause {
        match v {
            WireSpliceFailureCause::TargetOutsideAnchorSubtree => WireSpliceFailureCause::ALL[0],
            WireSpliceFailureCause::SlotReapedMidGraft => WireSpliceFailureCause::ALL[1],
            WireSpliceFailureCause::IntermediateUncovered => WireSpliceFailureCause::ALL[2],
        }
    }
    const _: fn(WireSpliceFailureCause) -> WireSpliceFailureCause = all_complete;
};

impl std::fmt::Display for WireSpliceFailureCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireDetachReason {
    ConfigDiffRemoved,
    ConfigDiffIdentityChanged,
    IpcDisabled,
    MatchVanished,
    TemplateDetached,
}

impl From<DetachReason> for WireDetachReason {
    fn from(r: DetachReason) -> Self {
        match r {
            DetachReason::ConfigDiffRemoved => Self::ConfigDiffRemoved,
            DetachReason::ConfigDiffIdentityChanged => Self::ConfigDiffIdentityChanged,
            DetachReason::IpcDisabled => Self::IpcDisabled,
            DetachReason::MatchVanished => Self::MatchVanished,
            DetachReason::TemplateDetached => Self::TemplateDetached,
        }
    }
}

impl WireDetachReason {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 5] = [
        Self::ConfigDiffRemoved,
        Self::ConfigDiffIdentityChanged,
        Self::IpcDisabled,
        Self::MatchVanished,
        Self::TemplateDetached,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigDiffRemoved => "config_diff_removed",
            Self::ConfigDiffIdentityChanged => "config_diff_identity_changed",
            Self::IpcDisabled => "ipc_disabled",
            Self::MatchVanished => "match_vanished",
            Self::TemplateDetached => "template_detached",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireDetachReason) -> WireDetachReason {
        match v {
            WireDetachReason::ConfigDiffRemoved => WireDetachReason::ALL[0],
            WireDetachReason::ConfigDiffIdentityChanged => WireDetachReason::ALL[1],
            WireDetachReason::IpcDisabled => WireDetachReason::ALL[2],
            WireDetachReason::MatchVanished => WireDetachReason::ALL[3],
            WireDetachReason::TemplateDetached => WireDetachReason::ALL[4],
        }
    }
    const _: fn(WireDetachReason) -> WireDetachReason = all_complete;
};

impl std::fmt::Display for WireDetachReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireBurstHelper {
    StartSeedBurst,
    StartStandardBurst,
    Note,
    ReseedBurst,
    TransitionToBatching,
    TransitionToVerifying,
    TransitionToDraining,
    TransitionToAwaiting,
    TransitionToRebasing,
}

impl From<BurstHelper> for WireBurstHelper {
    fn from(h: BurstHelper) -> Self {
        match h {
            BurstHelper::StartSeedBurst => Self::StartSeedBurst,
            BurstHelper::StartStandardBurst => Self::StartStandardBurst,
            BurstHelper::Note => Self::Note,
            BurstHelper::ReseedBurst => Self::ReseedBurst,
            BurstHelper::TransitionToBatching => Self::TransitionToBatching,
            BurstHelper::TransitionToVerifying => Self::TransitionToVerifying,
            BurstHelper::TransitionToDraining => Self::TransitionToDraining,
            BurstHelper::TransitionToAwaiting => Self::TransitionToAwaiting,
            BurstHelper::TransitionToRebasing => Self::TransitionToRebasing,
        }
    }
}

impl WireBurstHelper {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 9] = [
        Self::StartSeedBurst,
        Self::StartStandardBurst,
        Self::Note,
        Self::ReseedBurst,
        Self::TransitionToBatching,
        Self::TransitionToVerifying,
        Self::TransitionToDraining,
        Self::TransitionToAwaiting,
        Self::TransitionToRebasing,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::StartSeedBurst => "start_seed_burst",
            Self::StartStandardBurst => "start_standard_burst",
            Self::Note => "note",
            Self::ReseedBurst => "reseed_burst",
            Self::TransitionToBatching => "transition_to_batching",
            Self::TransitionToVerifying => "transition_to_verifying",
            Self::TransitionToDraining => "transition_to_draining",
            Self::TransitionToAwaiting => "transition_to_awaiting",
            Self::TransitionToRebasing => "transition_to_rebasing",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireBurstHelper) -> WireBurstHelper {
        match v {
            WireBurstHelper::StartSeedBurst => WireBurstHelper::ALL[0],
            WireBurstHelper::StartStandardBurst => WireBurstHelper::ALL[1],
            WireBurstHelper::Note => WireBurstHelper::ALL[2],
            WireBurstHelper::ReseedBurst => WireBurstHelper::ALL[3],
            WireBurstHelper::TransitionToBatching => WireBurstHelper::ALL[4],
            WireBurstHelper::TransitionToVerifying => WireBurstHelper::ALL[5],
            WireBurstHelper::TransitionToDraining => WireBurstHelper::ALL[6],
            WireBurstHelper::TransitionToAwaiting => WireBurstHelper::ALL[7],
            WireBurstHelper::TransitionToRebasing => WireBurstHelper::ALL[8],
        }
    }
    const _: fn(WireBurstHelper) -> WireBurstHelper = all_complete;
};

impl std::fmt::Display for WireBurstHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireProfileStateDiscriminant {
    Idle,
    Parked,
    Pending,
    ActivePreFire,
    ActivePostFire,
}

impl From<ProfileStateDiscriminant> for WireProfileStateDiscriminant {
    fn from(d: ProfileStateDiscriminant) -> Self {
        match d {
            ProfileStateDiscriminant::Idle => Self::Idle,
            ProfileStateDiscriminant::Parked => Self::Parked,
            ProfileStateDiscriminant::Pending => Self::Pending,
            ProfileStateDiscriminant::ActivePreFire => Self::ActivePreFire,
            ProfileStateDiscriminant::ActivePostFire => Self::ActivePostFire,
        }
    }
}

impl WireProfileStateDiscriminant {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 5] =
        [Self::Idle, Self::Parked, Self::Pending, Self::ActivePreFire, Self::ActivePostFire];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Parked => "parked",
            Self::Pending => "pending",
            Self::ActivePreFire => "active_pre_fire",
            Self::ActivePostFire => "active_post_fire",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireProfileStateDiscriminant) -> WireProfileStateDiscriminant {
        match v {
            WireProfileStateDiscriminant::Idle => WireProfileStateDiscriminant::ALL[0],
            WireProfileStateDiscriminant::Parked => WireProfileStateDiscriminant::ALL[1],
            WireProfileStateDiscriminant::Pending => WireProfileStateDiscriminant::ALL[2],
            WireProfileStateDiscriminant::ActivePreFire => WireProfileStateDiscriminant::ALL[3],
            WireProfileStateDiscriminant::ActivePostFire => WireProfileStateDiscriminant::ALL[4],
        }
    }
    const _: fn(WireProfileStateDiscriminant) -> WireProfileStateDiscriminant = all_complete;
};

impl std::fmt::Display for WireProfileStateDiscriminant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operator-display phase. Mirrors `specter_core::StateLabel`'s eight phases verbatim: `list`'s
/// `STATE`, and the tag of `show`'s state (`crate::ipc::protocol::WireState`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireStateLabel {
    Idle,
    Parked,
    Pending,
    Batching,
    Verifying,
    Draining,
    Awaiting,
    Rebasing,
}

impl From<StateLabel> for WireStateLabel {
    fn from(s: StateLabel) -> Self {
        match s {
            StateLabel::Idle => Self::Idle,
            StateLabel::Parked => Self::Parked,
            StateLabel::Pending => Self::Pending,
            StateLabel::Batching => Self::Batching,
            StateLabel::Verifying => Self::Verifying,
            StateLabel::Draining => Self::Draining,
            StateLabel::Awaiting => Self::Awaiting,
            StateLabel::Rebasing => Self::Rebasing,
        }
    }
}

impl WireStateLabel {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 8] = [
        Self::Idle,
        Self::Parked,
        Self::Pending,
        Self::Batching,
        Self::Verifying,
        Self::Draining,
        Self::Awaiting,
        Self::Rebasing,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Parked => "parked",
            Self::Pending => "pending",
            Self::Batching => "batching",
            Self::Verifying => "verifying",
            Self::Draining => "draining",
            Self::Awaiting => "awaiting",
            Self::Rebasing => "rebasing",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireStateLabel) -> WireStateLabel {
        match v {
            WireStateLabel::Idle => WireStateLabel::ALL[0],
            WireStateLabel::Parked => WireStateLabel::ALL[1],
            WireStateLabel::Pending => WireStateLabel::ALL[2],
            WireStateLabel::Batching => WireStateLabel::ALL[3],
            WireStateLabel::Verifying => WireStateLabel::ALL[4],
            WireStateLabel::Draining => WireStateLabel::ALL[5],
            WireStateLabel::Awaiting => WireStateLabel::ALL[6],
            WireStateLabel::Rebasing => WireStateLabel::ALL[7],
        }
    }
    const _: fn(WireStateLabel) -> WireStateLabel = all_complete;
};

impl std::fmt::Display for WireStateLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sub effect-scope projection. Mirrors `specter_core::EffectScope` verbatim; surfaces in the `show`
/// reaction payload (`crate::ipc::protocol::WireReaction` — `Spawn`'s `scope`, `Mint`'s
/// `minted_scope`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireEffectScope {
    SubtreeRoot,
    PerStableFile,
}

impl From<EffectScope> for WireEffectScope {
    fn from(s: EffectScope) -> Self {
        match s {
            EffectScope::SubtreeRoot => Self::SubtreeRoot,
            EffectScope::PerStableFile => Self::PerStableFile,
        }
    }
}

impl WireEffectScope {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::SubtreeRoot, Self::PerStableFile];

    /// Wire-form token — snake_case, mirroring the serde rename. The `show -o human` renderer carries
    /// its own hyphenated label table (`subtree-root` / `per-stable-file`) for the detail block;
    /// that view-local divergence stays in `show.rs`. This `as_str` is the uniform wire vocabulary
    /// for diag / JSON / future consumers.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::SubtreeRoot => "subtree_root",
            Self::PerStableFile => "per_stable_file",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireEffectScope) -> WireEffectScope {
        match v {
            WireEffectScope::SubtreeRoot => WireEffectScope::ALL[0],
            WireEffectScope::PerStableFile => WireEffectScope::ALL[1],
        }
    }
    const _: fn(WireEffectScope) -> WireEffectScope = all_complete;
};

impl std::fmt::Display for WireEffectScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reaction-discriminant projection of [`specter_core::Reaction`] — which kind of Sub a row
/// describes, without the variant payload. Surfaces in `ListRow.reaction` so the table can attribute
/// its n/a fire-stat cells (a `mint` row never fires) instead of leaving a bare `-` mysterious; the
/// `show` detail block carries the full per-variant payload (`crate::ipc::protocol::WireReaction`)
/// whose serde tag emits these same tokens — the lockstep is pinned by
/// `protocol::tests::sub_details_flattens_reaction_variants`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireReactionKind {
    Spawn,
    Mint,
}

impl From<&Reaction> for WireReactionKind {
    fn from(r: &Reaction) -> Self {
        match r {
            Reaction::Spawn { .. } => Self::Spawn,
            Reaction::Mint { .. } => Self::Mint,
        }
    }
}

impl WireReactionKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Spawn, Self::Mint];

    /// Wire-form token — snake_case, mirroring the serde rename. The `list -o human` REACTION column
    /// renders it verbatim through `Display`.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Mint => "mint",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireReactionKind) -> WireReactionKind {
        match v {
            WireReactionKind::Spawn => WireReactionKind::ALL[0],
            WireReactionKind::Mint => WireReactionKind::ALL[1],
        }
    }
    const _: fn(WireReactionKind) -> WireReactionKind = all_complete;
};

impl std::fmt::Display for WireReactionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Retirement-discipline projection of [`specter_core::AbsorbMode`]. Surfaces both in
/// [`WireDiagnostic::AbsorbArmed`] (so a `tail` sees the arm's mode) and in
/// [`WireAbsorbWindow::mode`] on the `show` detail block. The `show` human renderer maps it to the
/// operator labels `consume-on-first` / `persist`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireAbsorbMode {
    ConsumeOnFirst,
    PersistUntil,
}

impl From<AbsorbMode> for WireAbsorbMode {
    fn from(m: AbsorbMode) -> Self {
        match m {
            AbsorbMode::ConsumeOnFirst => Self::ConsumeOnFirst,
            AbsorbMode::PersistUntil => Self::PersistUntil,
        }
    }
}

impl WireAbsorbMode {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::ConsumeOnFirst, Self::PersistUntil];

    /// Wire-form token — snake_case, mirroring the serde rename. The `show -o human` renderer carries
    /// its own table for the `absorbing until …` line (hyphenated `consume-on-first` / bare
    /// `persist`); that view-local divergence stays in `show.rs`. This `as_str` is the uniform wire
    /// vocabulary for diag / JSON / future consumers.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ConsumeOnFirst => "consume_on_first",
            Self::PersistUntil => "persist_until",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireAbsorbMode) -> WireAbsorbMode {
        match v {
            WireAbsorbMode::ConsumeOnFirst => WireAbsorbMode::ALL[0],
            WireAbsorbMode::PersistUntil => WireAbsorbMode::ALL[1],
        }
    }
    const _: fn(WireAbsorbMode) -> WireAbsorbMode = all_complete;
};

impl std::fmt::Display for WireAbsorbMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `show`-detail projection of an armed [`specter_core::AbsorbWindow`].
///
/// Constructed field-by-field in the `show` projection (`crate::driver::ipc::project`) rather than
/// through a `From`: the window's expiry is an engine-monotonic [`std::time::Instant`] with no
/// wall-clock of its own, so the projection threads it through the driver's startup-anchor pair
/// (`project_wall`) to reach a [`WireTime`]. The projection is live-gated at the call site — an inert
/// window (`expiry <= now`) projects to `None`, never a stale `Some`. Surfaces as a spawn row's
/// `absorb` ([`crate::ipc::protocol::WireReaction::Spawn`]) and, as the window that lapses last, in
/// [`WireMintedAbsorbing`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireAbsorbWindow {
    /// Wall-clock projection of the window's expiry instant.
    pub(crate) expiry: WireTime,
    /// Retirement discipline — see [`WireAbsorbMode`].
    pub(crate) mode: WireAbsorbMode,
}

/// How a watch's last run ended, at the instant its last command completed: how many commands it
/// handed out, and beside them the failures among them, where any failed. A spawn row's `last_run`
/// on `show` and `list` ([`crate::ipc::protocol::WireReaction::Spawn`],
/// [`crate::ipc::protocol::ListRow`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastRun {
    pub(crate) at: WireTime,
    pub(crate) commands: NonZeroU32,
    #[serde(flatten)]
    pub(crate) failures: Option<WireFailures>,
}

/// The live `absorb` windows across a template's matches: how many, and the one that lapses last —
/// its expiry says when absorbing ends, and its mode is that window's own. A mint row's
/// `minted_absorbing` ([`crate::ipc::protocol::WireReaction::Mint`]), beside the `minted_live` that
/// bounds `armed`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireMintedAbsorbing {
    /// Matches whose Profile holds a live window.
    pub(crate) armed: usize,
    /// The window that lapses last, its keys inline beside `armed`.
    #[serde(flatten)]
    pub(crate) last: WireAbsorbWindow,
}

/// What last asked a burst for quiet ([`Unsettled`]): an event, or a read that found a change no
/// event announced.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireUnsettled {
    Event,
    Surprise,
}

impl From<Unsettled> for WireUnsettled {
    fn from(u: Unsettled) -> Self {
        match u {
            Unsettled::Event => Self::Event,
            Unsettled::Surprise => Self::Surprise,
        }
    }
}

impl WireUnsettled {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Event, Self::Surprise];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Surprise => "surprise",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireUnsettled) -> WireUnsettled {
        match v {
            WireUnsettled::Event => WireUnsettled::ALL[0],
            WireUnsettled::Surprise => WireUnsettled::ALL[1],
        }
    }
    const _: fn(WireUnsettled) -> WireUnsettled = all_complete;
};

impl std::fmt::Display for WireUnsettled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a burst's deadline cut short where it forced the run ([`Forced`]): what last opened the
/// window, and at which entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireForced {
    pub(crate) by: WireUnsettled,
    pub(crate) path: Option<WirePath>,
}

impl From<&Forced> for WireForced {
    fn from(f: &Forced) -> Self {
        Self { by: WireUnsettled::from(f.by), path: f.path.as_ref().map(WirePath::from) }
    }
}

impl std::fmt::Display for WireForced {
    /// One token, as a line's field takes it: `event(/srv/a/log)`, or the word alone where no one
    /// entry opened the window.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{}({path})", self.by),
            None => self.by.fmt(f),
        }
    }
}

/// So many, the first few named: how many there are, and the first [`Self::FIRST`] of them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireSome<T> {
    pub(crate) count: usize,
    pub(crate) first: Vec<T>,
}

impl<T> WireSome<T> {
    /// How many are named.
    const FIRST: usize = 3;

    /// `items`, counted, the first [`Self::FIRST`] of them named by `name`: the rest are only
    /// counted, so naming costs no more for a million than for three.
    pub(crate) fn of<U>(items: impl IntoIterator<Item = U>, name: impl FnMut(U) -> T) -> Self {
        let mut items = items.into_iter();
        let first: Vec<T> = items.by_ref().take(Self::FIRST).map(name).collect();
        Self { count: first.len() + items.count(), first }
    }

    /// How many it counts beyond those it names.
    pub(crate) const fn unnamed(&self) -> usize {
        self.count.saturating_sub(self.first.len())
    }
}

/// Paths owed a read, or the whole tree ([`specter_core::Owed`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub(crate) enum WireOwed {
    Whole,
    Paths {
        #[serde(flatten)]
        paths: WireSome<WirePath>,
    },
}

/// When a burst's window last opened, by what, and at which entry ([`specter_core::Opened`]), counted
/// back from the answer's instant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireOpened {
    pub(crate) quiet_ms: u64,
    pub(crate) opened_by: WireUnsettled,
    pub(crate) opened_path: Option<WirePath>,
}

/// What a burst before its run holds, whatever its phase: its window, the settle the window opens
/// for, its deadline, `0` once reached, and the directories it had cause to read and could not.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireBurst {
    /// `None` where nothing has asked the burst for quiet.
    #[serde(flatten)]
    pub(crate) opened: Option<WireOpened>,
    pub(crate) window_ms: u64,
    pub(crate) deadline_in_ms: u64,
    pub(crate) unread: WireSome<WirePath>,
}

/// What no kernel watch speaks for on a watch's tree ([`specter_engine::Unwatched`]): the classes
/// of change no event announces at any of its entries, and the entries that hold no kernel watch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireUnwatched {
    pub(crate) unannounced: WireClassSet,
    #[serde(flatten)]
    pub(crate) entries: WireSome<WirePath>,
}

/// A watch that holds an outer one's run back, by name: one the daemon holds, or one removed while
/// its commands run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireHolder {
    Watch(CompactString),
    Removed(CompactString),
}

/// Reload-trigger projection of [`crate::driver::ReloadTrigger`]. The enum lives here to keep every
/// wire shape (core- or bin-sourced) declared in one module; the `From` projection lives at the
/// source (`crate::driver::state`) so a new `ReloadTrigger` variant fails to compile at its
/// declaration site, keeping the wire layer a leaf (no `crate::driver` import here). Surfaces in
/// `StatusResponse.last_reload_via`.
///
/// `AutoReload` projects to operator-facing `auto` — the engine-internal `AutoReload` name carries
/// the "settle-expiry observed drift" mechanism that doesn't belong in the operator vocabulary.
/// `Startup` projects verbatim and surfaces when boot-time TOCTOU drift drove the reload (the
/// daemon's first config-handling action was an apply on freshly-detected drift, not a steady-state
/// operator pulse).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireReloadTrigger {
    Sighup,
    Auto,
    Ipc,
    Startup,
}

impl WireReloadTrigger {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 4] = [Self::Sighup, Self::Auto, Self::Ipc, Self::Startup];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Sighup => "sighup",
            Self::Auto => "auto",
            Self::Ipc => "ipc",
            Self::Startup => "startup",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireReloadTrigger) -> WireReloadTrigger {
        match v {
            WireReloadTrigger::Sighup => WireReloadTrigger::ALL[0],
            WireReloadTrigger::Auto => WireReloadTrigger::ALL[1],
            WireReloadTrigger::Ipc => WireReloadTrigger::ALL[2],
            WireReloadTrigger::Startup => WireReloadTrigger::ALL[3],
        }
    }
    const _: fn(WireReloadTrigger) -> WireReloadTrigger = all_complete;
};

impl std::fmt::Display for WireReloadTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KNOWN_WIRE_VARIANTS, WireAbsorbMode, WireBurstHelper, WireClaimKind, WireClassSet,
        WireDeparture, WireDescentEntry, WireDescentWitness, WireDetachReason, WireDiagnostic,
        WireEffectOutcome, WireEffectScope, WireEntryKind, WireForced, WireFsEvent, WireLevel,
        WireLine, WireMintEntry, WireOverflowScope, WirePath, WireProfileStateDiscriminant,
        WireReactionKind, WireReapTrigger, WireReloadTrigger, WireResourceKind, WireSome,
        WireSpliceFailureCause, WireStateLabel, WireSubRef, WireTermination, WireTime,
        WireUnsettled, WireUnwatchableKind, WireWatchFailure,
    };
    use crate::ipc::protocol::WireId;
    use crate::testkit::{diagnostic_lines, stream_lines};
    use serde_json::Value;
    use slotmap::KeyData;
    use specter_core::{
        AbsorbMode, BurstHelper, ClaimKind, ClassSet, Departure, DescentEntry, DescentWitness,
        DetachReason, EffectOutcome, EffectScope, EntryKind, FsEvent, MintEntry, OverflowScope,
        ProfileStateDiscriminant, ReapTrigger, ResourceId, ResourceKind, SpliceFailureCause,
        StateLabel, Termination, Unsettled, UnwatchableKind, WatchFailure,
    };
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    /// A `SystemTime` outside the renderable range clamps instead of failing. Pre-epoch serializes
    /// as the epoch literal (defends against NTP step-backwards, operator `date` reset, container
    /// clock skew); a value past the timestamp ceiling serializes as the ceiling.
    #[test]
    fn wire_time_clamps_to_renderable_range() {
        let pre = UNIX_EPOCH - Duration::from_secs(1);
        let wire = WireTime::from(pre);
        let json = serde_json::to_string(&wire).unwrap();
        assert_eq!(json, r#""1970-01-01T00:00:00Z""#);

        let epoch = WireTime::from(UNIX_EPOCH);
        assert_eq!(serde_json::to_string(&epoch).unwrap(), r#""1970-01-01T00:00:00Z""#);

        // 10000-01-01T00:00:00Z — past jiff's `Timestamp::MAX`, which is the rendered ceiling.
        let post = WireTime::from(UNIX_EPOCH + Duration::from_hours(70_389_528));
        assert_eq!(serde_json::to_string(&post).unwrap(), r#""9999-12-30T22:00:00Z""#);
    }

    /// `Deserialize` for [`WireTime`] is the symmetric gate — a token that is not a timestamp, or a
    /// non-canonical spelling of one, is rejected at the boundary rather than stored as opaque text.
    /// Pins that the wire layer validates *both* directions of the round-trip. One witness per
    /// rejection branch (parse failure, canonical-form mismatch); the parser's internal failure modes
    /// are jiff's contract, not ours.
    #[test]
    fn wire_time_rejects_malformed_and_non_canonical() {
        for (token, branch) in [
            (r#""not a date""#, "invalid RFC 3339"),
            // The same instant as the canonical `…Z` form, spelled with a numeric offset.
            (r#""2026-05-23T15:30:00+00:00""#, "non-canonical RFC 3339"),
        ] {
            let Err(err) = serde_json::from_str::<WireTime>(token) else {
                panic!("{token} must be rejected by WireTime::deserialize");
            };
            let msg = err.to_string();
            assert!(
                msg.contains(branch),
                "{token} should be rejected by the {branch:?} branch; got {msg:?}",
            );
        }
    }

    /// A well-formed RFC 3339 token round-trips through serde with byte-identical output — the
    /// deserialize gate accepts valid input and the Serialize impl preserves the bytes verbatim.
    /// The server-emit shape is pinned separately by [`wire_time_clamps_to_renderable_range`]; this
    /// test pins the complementary half (Deserialize ↔ Serialize byte stability).
    #[test]
    fn wire_time_round_trips_rfc3339() {
        let bytes = r#""2026-05-23T15:30:00Z""#;
        let parsed: WireTime = serde_json::from_str(bytes).expect("valid RFC 3339 deserialize");
        let again = serde_json::to_string(&parsed).expect("serialize");
        assert_eq!(again, bytes, "round-trip preserves wire bytes");
    }

    /// A non-UTF-8 path projects to U+FFFD-bearing UTF-8 at construct time and round-trips cleanly
    /// through serde — `serde_json` never sees the offending bytes, so the daemon-panic surface a
    /// non-UTF-8 path would open is structurally closed.
    ///
    /// The construct-time projection (`Path::to_string_lossy`) is the load-bearing barrier: a
    /// `WirePath` whose inner [`String`] already holds valid UTF-8 cannot panic at JSON-serialize
    /// time, regardless of how exotic the source `PathBuf` / `Arc<Path>` bytes are.
    ///
    /// Runs unix-only because [`OsStr::from_bytes`] is the standard way to manufacture non-UTF-8
    /// path bytes; the projection is the same on every platform but the witness needs a non-UTF-8
    /// `OsStr` to be meaningful.
    #[cfg(unix)]
    #[test]
    fn wire_path_projects_non_utf8_to_replacement_and_round_trips() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // 0xff 0xfe is an invalid UTF-8 prefix on every Unix.
        let raw: &OsStr = OsStr::from_bytes(&[0xff, 0xfe]);
        let path = Path::new(raw);
        let wire = WirePath::from(path);

        // U+FFFD is the lossy-projection sentinel. Path::to_string_lossy emits one per invalid byte
        // sequence; both bytes here form one invalid sequence (0xff is not a valid lead byte), so
        // each shows as its own replacement. Reach through Display to read the projected form back
        // as a String witness.
        let projected = wire.to_string();
        assert!(
            projected.chars().any(|c| c == '\u{FFFD}'),
            "non-UTF-8 path projects through U+FFFD; got {projected:?}",
        );

        // Construct-time validity ⇒ JSON-serialize cannot panic; the bytes survive a full round-trip
        // (structural equality on WirePath is via the inner String).
        let json = serde_json::to_string(&wire).expect("WirePath serialization is infallible");
        let back: WirePath = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, wire);
    }

    /// [`WireOverflowScope`]'s `Display` is asymmetric by design — the `Resource` arm carries an id
    /// (`resource/<n>`), the `Global` arm is the bare tag. Operators reading `scope=` on
    /// `SensorOverflow` lines distinguish daemon-wide overflow from a single-resource queue overrun
    /// by the absence of the trailing `/<id>`.
    #[test]
    fn wire_overflow_scope_display_resource_carries_id_global_is_bare() {
        assert_eq!(WireOverflowScope::Resource { resource: WireId(13) }.to_string(), "resource/13");
        assert_eq!(WireOverflowScope::Global.to_string(), "global");
    }

    /// [`WireWatchFailure`]'s `Display` carries `(errno=<n>)` for every arm — the raw kernel errno
    /// is the operator's index into `errno.h` and stays paired with the failure class in the rendered
    /// `failure=` field.
    #[test]
    fn wire_watch_failure_display_includes_errno() {
        assert_eq!(WireWatchFailure::Pressure { errno: 24 }.to_string(), "pressure(errno=24)");
        assert_eq!(WireWatchFailure::Resource { errno: 28 }.to_string(), "resource(errno=28)");
        assert_eq!(WireWatchFailure::Invariant { errno: 22 }.to_string(), "invariant(errno=22)");
    }

    /// How a command ended crosses the wire as a tagged word, one token on a line and an object in
    /// JSON, and comes back as itself: a failure as its termination's word, success as `ok`.
    #[test]
    fn an_ending_crosses_the_wire_as_its_tagged_word() {
        for (ended, token, json) in [
            (WireTermination::Internal, "internal", r#"{"kind":"internal"}"#),
            (WireTermination::Exit { code: 3 }, "exit(3)", r#"{"kind":"exit","code":3}"#),
            (
                WireTermination::Signal { signal: 15 },
                "signal(15)",
                r#"{"kind":"signal","signal":15}"#,
            ),
            (WireTermination::Stopped, "stopped", r#"{"kind":"stopped"}"#),
        ] {
            assert_eq!(ended.to_string(), token);
            assert_eq!(serde_json::to_string(&ended).expect("serialize"), json);
            let back: WireTermination = serde_json::from_str(json).expect("deserialize");
            assert_eq!(back, ended);
        }
        let exited = WireEffectOutcome::Failed(WireTermination::Exit { code: 3 });
        for (outcome, token, json) in [
            (WireEffectOutcome::Ok, "ok", r#"{"kind":"ok"}"#),
            (exited, "exit(3)", r#"{"kind":"exit","code":3}"#),
        ] {
            assert_eq!(outcome.to_string(), token);
            assert_eq!(serde_json::to_string(&outcome).expect("serialize"), json);
            let back: WireEffectOutcome = serde_json::from_str(json).expect("deserialize");
            assert_eq!(back, outcome);
        }
    }

    /// What a deadline cut short crosses the wire as one token on a line, its entry in parentheses
    /// where one opened the window, and as an object in JSON, and comes back as itself.
    #[test]
    fn a_forced_run_crosses_the_wire_as_its_word_and_entry() {
        let log = WirePath::from(Path::new("/srv/a/log"));
        for (forced, token, json) in [
            (
                WireForced { by: WireUnsettled::Event, path: Some(log) },
                "event(/srv/a/log)",
                r#"{"by":"event","path":"/srv/a/log"}"#,
            ),
            (
                WireForced { by: WireUnsettled::Surprise, path: None },
                "surprise",
                r#"{"by":"surprise","path":null}"#,
            ),
        ] {
            assert_eq!(forced.to_string(), token);
            assert_eq!(serde_json::to_string(&forced).expect("serialize"), json);
            let back: WireForced = serde_json::from_str(json).expect("deserialize");
            assert_eq!(back, forced);
        }
    }

    /// Each diagnostic crosses the wire as the line the table spells for it, each field under its
    /// own key.
    #[test]
    fn a_diagnostic_crosses_the_wire_as_its_line() {
        let at = WireTime::from(UNIX_EPOCH);
        for (diagnostic, line, _) in diagnostic_lines() {
            let projected = WireLine::new(at.clone(), WireDiagnostic::from(&diagnostic));
            assert_eq!(serde_json::to_value(projected).expect("serialize"), line, "{diagnostic:?}");
        }
    }

    /// Every line of the stream parses as a [`WireLine`] that writes it back, no key missing or
    /// added, its envelope leading, and the bytes it writes parse back to themselves. The bytes are
    /// parsed, not a [`Value`]: a `Value` keeps one of a key written twice, which the typed parse
    /// refuses.
    #[test]
    fn a_line_round_trips_via_serde() {
        for (line, _) in stream_lines() {
            let wire: WireLine = serde_json::from_value(line.clone()).expect("the line parses");
            let bytes = serde_json::to_string(&wire).expect("serialize");
            let written: Value = serde_json::from_str(&bytes).expect("the wire writes JSON");
            assert_eq!(written, line, "{bytes}");
            assert!(bytes.starts_with(r#"{"at":"#) && bytes.contains(r#","level":"#), "{bytes}");
            let back: WireLine = serde_json::from_str(&bytes).expect("the bytes parse back");
            assert_eq!(serde_json::to_string(&back).expect("re-serialize"), bytes);
        }
    }

    /// A line is as loud as its diagnostic's fork, where the table holds one of each: a refused watch
    /// by its failure's class, an attach by whether a template minted it, a descent's terminus by
    /// why the descent began and what it saw.
    #[test]
    fn a_line_takes_its_level_by_its_fork() {
        let refused = |failure| WireDiagnostic::WatchOpRejected { resource: WireId(1), failure };
        let found = |entry, witness| WireDiagnostic::PendingPathMaterialized {
            profile: WireId(1),
            anchor: WireId(2),
            entry,
            witness,
        };
        let attached = |minted_by| WireDiagnostic::SubAttached {
            sub: WireSubRef { sub: WireId(1), name: "watch".into(), minted_by },
            profile: WireId(2),
        };
        for (diag, level) in [
            (refused(WireWatchFailure::Pressure { errno: 24 }), WireLevel::Debug),
            (refused(WireWatchFailure::Resource { errno: 13 }), WireLevel::Warn),
            (refused(WireWatchFailure::Invariant { errno: 9 }), WireLevel::Error),
            (attached(None), WireLevel::Info),
            (attached(Some(WireId(2))), WireLevel::Debug),
            (found(WireDescentEntry::Attach, WireDescentWitness::Unobserved), WireLevel::Debug),
            (found(WireDescentEntry::Attach, WireDescentWitness::Appeared), WireLevel::Info),
            (found(WireDescentEntry::Loss, WireDescentWitness::Appeared), WireLevel::Info),
            (found(WireDescentEntry::Park, WireDescentWitness::Unobserved), WireLevel::Info),
        ] {
            assert_eq!(diag.level(), level, "{diag:?}");
        }
    }

    /// Drift guard for the snake-rename'd wire enums — exercises the same invariant as
    /// [`super::super::protocol::tests::wire_error_code_round_trips_every_variant`]: serialize →
    /// strip quotes → expect `as_str`; `Display` → expect `as_str`; deserialize round-trips
    /// identically. Each caller passes its enum's `ALL` array — complete by the per-enum tripwire
    /// (a new variant fails to compile until it joins `ALL`), so coverage never silently drops one.
    fn assert_snake_round_trip<E>(variants: &[E], as_str: fn(E) -> &'static str)
    where
        E: Copy
            + std::fmt::Debug
            + std::fmt::Display
            + Eq
            + serde::Serialize
            + serde::de::DeserializeOwned,
    {
        for &v in variants {
            let json = serde_json::to_string(&v).expect("serialize");
            let stripped = json
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .expect("JSON form is a bare quoted token");
            assert_eq!(stripped, as_str(v), "JSON form ({json}) must equal as_str() for {v:?}");
            assert_eq!(v.to_string(), as_str(v), "Display must write as_str() for {v:?}");
            let back: E = serde_json::from_str(&json).expect("deserialize wire form");
            assert_eq!(back, v);
        }
    }

    #[test]
    fn wire_departure_round_trips_every_variant() {
        assert_snake_round_trip(&WireDeparture::ALL, WireDeparture::as_str);
    }

    /// A change crosses the wire as the words of its classes, joined in one order whatever order
    /// the set was built in, and a departure as its own word; each comes back as the event it
    /// projects.
    #[test]
    fn a_fs_event_crosses_the_wire_as_its_words() {
        let cases = [
            (FsEvent::Changed(ClassSet::CONTENT), "content_changed"),
            (
                FsEvent::Changed(ClassSet::METADATA | ClassSet::CONTENT),
                "content_changed+metadata_changed",
            ),
            (
                FsEvent::Changed(ClassSet::METADATA | ClassSet::STRUCTURE | ClassSet::CONTENT),
                "structure_changed+content_changed+metadata_changed",
            ),
            (FsEvent::Gone(Departure::Removed), "removed"),
            (FsEvent::Gone(Departure::Renamed), "renamed"),
            (FsEvent::Gone(Departure::Revoked), "revoked"),
        ];
        for (event, words) in cases {
            let wire = WireFsEvent::from(event);
            assert_eq!(wire.to_string(), words, "{event:?}");
            let json = serde_json::to_string(&wire).expect("serialize");
            assert_eq!(json, format!("\"{words}\""), "{event:?}");
            let back: WireFsEvent = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, wire, "{event:?}");
        }
    }

    /// A token the projection never makes is refused: the classes out of their order, one twice,
    /// none, a word of no class, a departure joined to a class.
    #[test]
    fn a_fs_event_off_its_canonical_form_is_refused() {
        for token in [
            "metadata_changed+content_changed",
            "content_changed+content_changed",
            "",
            "content",
            "renamed+content_changed",
        ] {
            let json = format!("\"{token}\"");
            assert!(serde_json::from_str::<WireFsEvent>(&json).is_err(), "{token:?} admitted");
        }
    }

    /// A mask crosses the wire as the list of its classes' words, in one order whatever order the
    /// set was built in, and comes back as the set it projects.
    #[test]
    fn a_mask_crosses_the_wire_as_its_words() {
        let cases = [
            (ClassSet::EMPTY, serde_json::json!([])),
            (ClassSet::STRUCTURE, serde_json::json!(["structure"])),
            (ClassSet::METADATA | ClassSet::CONTENT, serde_json::json!(["content", "metadata"])),
            (
                ClassSet::METADATA | ClassSet::STRUCTURE | ClassSet::CONTENT,
                serde_json::json!(["structure", "content", "metadata"]),
            ),
        ];
        for (classes, words) in cases {
            let json = serde_json::to_value(WireClassSet(classes)).expect("serialize");
            assert_eq!(json, words, "{classes:?}");
            let back: WireClassSet = serde_json::from_value(json).expect("deserialize");
            assert_eq!(back, WireClassSet(classes), "{classes:?}");
        }
    }

    /// A list the projection never makes is refused: the classes out of their order, one twice, a
    /// word of no class, a change's word.
    #[test]
    fn a_mask_off_its_canonical_form_is_refused() {
        for list in [
            serde_json::json!(["content", "structure"]),
            serde_json::json!(["content", "content"]),
            serde_json::json!(["contents"]),
            serde_json::json!(["content_changed"]),
        ] {
            let refused = serde_json::from_value::<WireClassSet>(list.clone()).is_err();
            assert!(refused, "{list} admitted");
        }
    }

    /// Each word crosses the wire from its core twin, one to one: the core variants, listed in the
    /// order of the word enum's `ALL`, land on it in that order, and a variant added to both fails
    /// to compile here until it is listed. A fs event's words are
    /// [`a_fs_event_crosses_the_wire_as_its_words`]'s.
    #[test]
    fn each_word_crosses_the_wire_from_its_core_twin() {
        fn onto<C, W, const N: usize>(core: [C; N], wire: [W; N])
        where
            C: Copy + std::fmt::Debug,
            W: From<C> + Copy + std::fmt::Debug + Eq,
        {
            for (c, w) in core.into_iter().zip(wire) {
                assert_eq!(W::from(c), w, "{c:?}");
            }
        }
        onto([ReapTrigger::Immediate, ReapTrigger::DeferredFromBurst], WireReapTrigger::ALL);
        onto([ResourceKind::File, ResourceKind::Dir, ResourceKind::Unknown], WireResourceKind::ALL);
        onto(
            [EntryKind::File, EntryKind::Dir, EntryKind::Symlink, EntryKind::Special],
            WireEntryKind::ALL,
        );
        onto([UnwatchableKind::Symlink, UnwatchableKind::Special], WireUnwatchableKind::ALL);
        onto([MintEntry::Enumerated, MintEntry::Appeared], WireMintEntry::ALL);
        onto([DescentEntry::Attach, DescentEntry::Loss, DescentEntry::Park], WireDescentEntry::ALL);
        onto(
            [DescentWitness::Unobserved, DescentWitness::Absent, DescentWitness::Appeared],
            WireDescentWitness::ALL,
        );
        onto(
            [ClaimKind::Anchor, ClaimKind::WatchRootParent, ClaimKind::DescentPrefix],
            WireClaimKind::ALL,
        );
        onto(
            [
                SpliceFailureCause::TargetOutsideAnchorSubtree,
                SpliceFailureCause::SlotReapedMidGraft,
                SpliceFailureCause::IntermediateUncovered,
            ],
            WireSpliceFailureCause::ALL,
        );
        onto(
            [
                DetachReason::ConfigDiffRemoved,
                DetachReason::ConfigDiffIdentityChanged,
                DetachReason::IpcDisabled,
                DetachReason::MatchVanished,
                DetachReason::TemplateDetached,
            ],
            WireDetachReason::ALL,
        );
        onto(
            [
                BurstHelper::StartSeedBurst,
                BurstHelper::StartStandardBurst,
                BurstHelper::Note,
                BurstHelper::ReseedBurst,
                BurstHelper::TransitionToBatching,
                BurstHelper::TransitionToVerifying,
                BurstHelper::TransitionToDraining,
                BurstHelper::TransitionToAwaiting,
                BurstHelper::TransitionToRebasing,
            ],
            WireBurstHelper::ALL,
        );
        onto(
            [
                ProfileStateDiscriminant::Idle,
                ProfileStateDiscriminant::Parked,
                ProfileStateDiscriminant::Pending,
                ProfileStateDiscriminant::ActivePreFire,
                ProfileStateDiscriminant::ActivePostFire,
            ],
            WireProfileStateDiscriminant::ALL,
        );
        onto(
            [
                StateLabel::Idle,
                StateLabel::Parked,
                StateLabel::Pending,
                StateLabel::Batching,
                StateLabel::Verifying,
                StateLabel::Draining,
                StateLabel::Awaiting,
                StateLabel::Rebasing,
            ],
            WireStateLabel::ALL,
        );
        onto([EffectScope::SubtreeRoot, EffectScope::PerStableFile], WireEffectScope::ALL);
        onto([Unsettled::Event, Unsettled::Surprise], WireUnsettled::ALL);
        onto([AbsorbMode::ConsumeOnFirst, AbsorbMode::PersistUntil], WireAbsorbMode::ALL);
        // Four words carry a payload and have no `ALL`: each is spelled whole.
        onto(
            [EffectOutcome::Ok, EffectOutcome::Failed(Termination::Exit(3))],
            [WireEffectOutcome::Ok, WireEffectOutcome::Failed(WireTermination::Exit { code: 3 })],
        );
        onto(
            [
                Termination::Internal,
                Termination::Exit(3),
                Termination::Signal(15),
                Termination::Stopped,
            ],
            [
                WireTermination::Internal,
                WireTermination::Exit { code: 3 },
                WireTermination::Signal { signal: 15 },
                WireTermination::Stopped,
            ],
        );
        onto(
            [
                WatchFailure::Pressure { errno: 24 },
                WatchFailure::Unwatchable { errno: 13 },
                WatchFailure::Invariant { errno: 9 },
            ],
            [
                WireWatchFailure::Pressure { errno: 24 },
                WireWatchFailure::Resource { errno: 13 },
                WireWatchFailure::Invariant { errno: 9 },
            ],
        );
        let resource = ResourceId::from(KeyData::from_ffi(13));
        onto(
            [OverflowScope::Resource(resource), OverflowScope::Global],
            [
                WireOverflowScope::Resource { resource: WireId::from(resource) },
                WireOverflowScope::Global,
            ],
        );
    }

    #[test]
    fn wire_reap_trigger_round_trips_every_variant() {
        assert_snake_round_trip(&WireReapTrigger::ALL, WireReapTrigger::as_str);
    }

    #[test]
    fn wire_resource_kind_round_trips_every_variant() {
        assert_snake_round_trip(&WireResourceKind::ALL, WireResourceKind::as_str);
    }

    #[test]
    fn wire_entry_kind_round_trips_every_variant() {
        assert_snake_round_trip(&WireEntryKind::ALL, WireEntryKind::as_str);
    }

    #[test]
    fn wire_unwatchable_kind_round_trips_every_variant() {
        assert_snake_round_trip(&WireUnwatchableKind::ALL, WireUnwatchableKind::as_str);
    }

    #[test]
    fn wire_mint_entry_round_trips_every_variant() {
        assert_snake_round_trip(&WireMintEntry::ALL, WireMintEntry::as_str);
    }

    #[test]
    fn wire_descent_entry_round_trips_every_variant() {
        assert_snake_round_trip(&WireDescentEntry::ALL, WireDescentEntry::as_str);
    }

    #[test]
    fn wire_descent_witness_round_trips_every_variant() {
        assert_snake_round_trip(&WireDescentWitness::ALL, WireDescentWitness::as_str);
    }

    #[test]
    fn wire_claim_kind_round_trips_every_variant() {
        assert_snake_round_trip(&WireClaimKind::ALL, WireClaimKind::as_str);
    }

    #[test]
    fn wire_splice_failure_cause_round_trips_every_variant() {
        assert_snake_round_trip(&WireSpliceFailureCause::ALL, WireSpliceFailureCause::as_str);
    }

    #[test]
    fn wire_detach_reason_round_trips_every_variant() {
        assert_snake_round_trip(&WireDetachReason::ALL, WireDetachReason::as_str);
    }

    #[test]
    fn wire_burst_helper_round_trips_every_variant() {
        assert_snake_round_trip(&WireBurstHelper::ALL, WireBurstHelper::as_str);
    }

    #[test]
    fn wire_profile_state_discriminant_round_trips_every_variant() {
        assert_snake_round_trip(
            &WireProfileStateDiscriminant::ALL,
            WireProfileStateDiscriminant::as_str,
        );
    }

    #[test]
    fn wire_state_label_round_trips_every_variant() {
        assert_snake_round_trip(&WireStateLabel::ALL, WireStateLabel::as_str);
    }

    /// So many are counted, and the first three named: the rest are counted unnamed.
    #[test]
    fn some_names_the_first_three_of_what_it_counts() {
        let five = WireSome::of(1..=5, |n: u32| n * 10);
        assert_eq!(five, WireSome { count: 5, first: vec![10, 20, 30] });
        assert_eq!(five.unnamed(), 2);
        assert_eq!(WireSome::of(1..=2, |n: u32| n).unnamed(), 0);
    }

    #[test]
    fn wire_unsettled_round_trips_every_variant() {
        assert_snake_round_trip(&WireUnsettled::ALL, WireUnsettled::as_str);
    }

    #[test]
    fn wire_effect_scope_round_trips_every_variant() {
        assert_snake_round_trip(&WireEffectScope::ALL, WireEffectScope::as_str);
    }

    #[test]
    fn wire_absorb_mode_round_trips_every_variant() {
        assert_snake_round_trip(&WireAbsorbMode::ALL, WireAbsorbMode::as_str);
    }

    #[test]
    fn wire_reaction_kind_round_trips_every_variant() {
        assert_snake_round_trip(&WireReactionKind::ALL, WireReactionKind::as_str);
    }

    #[test]
    fn wire_reload_trigger_round_trips_every_variant() {
        assert_snake_round_trip(&WireReloadTrigger::ALL, WireReloadTrigger::as_str);
    }

    #[test]
    fn wire_level_round_trips_every_variant() {
        assert_snake_round_trip(&WireLevel::ALL, WireLevel::as_str);
    }

    /// [`KNOWN_WIRE_VARIANTS`] lists the stream's tags in the table's order, each once, and a line's
    /// `diag` is its variant's [`WireDiagnostic::variant_name`]: a variant without its tag or its
    /// line fails here.
    #[test]
    fn known_wire_variants_matches_variant_name() {
        let lines = stream_lines();
        let tags: Vec<&str> = lines
            .iter()
            .map(|(line, _)| {
                let wire: WireLine = serde_json::from_value(line.clone()).expect("the line parses");
                let tag = line["diag"].as_str().expect("a line names its tag");
                assert_eq!(wire.diag().variant_name(), tag);
                tag
            })
            .collect();
        assert_eq!(tags, KNOWN_WIRE_VARIANTS);
    }

    /// `docs/control.md`'s *Lines* holds one row for each tag the stream carries, in the order of
    /// their names, so a line added, renamed or removed moves the reference with it.
    #[test]
    fn the_reference_says_what_each_line_means() {
        let reference = include_str!("../../../../docs/control.md");
        let lines = reference.split("\n## Lines\n").nth(1).expect("control.md has its Lines");
        let table = lines.split("\n## ").next().expect("Lines ends at the next section");
        let tags: Vec<&str> =
            table.lines().filter_map(|row| row.strip_prefix("| `")?.split('`').next()).collect();
        let mut known = KNOWN_WIRE_VARIANTS.to_vec();
        known.sort_unstable();
        assert_eq!(tags, known);
    }
}
