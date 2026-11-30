//! Wire-side projection of `specter_core::Diagnostic` and every enum it transitively reaches.
//!
//! # The structural wall
//!
//! [`WireDiagnostic`]'s [`From<(&Diagnostic, &WireTime)>`] is an exhaustive `match` — no wildcard,
//! no fallback. A new [`specter_core::Diagnostic`] variant is a compile error here, and the same
//! discipline mirrors out across every per-core-type `Wire*` enum: a new core variant fails the
//! matching `From` arm. Adding a wire variant is a paired edit (declare it, write its `From` arm)
//! so no schema change can land silently.
//!
//! # Deserialize policy
//!
//! [`WireDiagnostic`] is **two-way**: the daemon serializes for the per-conn fan-out (the
//! [`From<(&Diagnostic, &WireTime)>`] projection at write time, called once per dispatch from
//! [`crate::driver::Hub::dispatch_to_subscribers`]), and operator clients (`specter tail`, `specter
//! wait`) deserialize the streamed JSON lines back into the typed enum. Every wire enum it
//! transitively reaches carries both `Serialize` and `Deserialize`; round-trip is structural over
//! the `#[serde]` tags.
//!
//! Adding a [`WireDiagnostic`] variant is a paired edit: declare it, write its [`From<(&Diagnostic,
//! &WireTime)>`] arm, add the matching arm in [`WireDiagnostic::variant_name`], and add a tag entry
//! in [`KNOWN_WIRE_VARIANTS`]. The first three edits are exhaustive `match` arms so the compiler
//! refuses the change without them; the fourth is pinned by a drift test that fails on either side
//! diverging from the witness set.
//!
//! # Round-trip completeness
//!
//! The field-less projection enums (every `Wire*` carrying a snake_case `as_str` — [`WireFsEvent`],
//! [`WireBurstHelper`], …) each declare a fixed-size `ALL` array of their variants, and the
//! round-trip tests iterate `ALL` rather than a hand-written variant slice. An adjacent `const`
//! tripwire keeps `ALL` exhaustive: its match gains one arm per variant, and a newly added variant's
//! arm indexes one slot past the fixed-size array — a hard `unconditional_panic` compile error —
//! until `ALL` grows to list it. Coverage therefore cannot silently drop a variant, which a distant
//! hand-written slice once did.
//!
//! `WireTime` owns one second-resolution RFC 3339 UTC renderer: the outgoing path renders through
//! it and the incoming path admits only a token it reproduces byte-for-byte, so every wire value
//! holds the one canonical shape by construction in *both* directions. A `SystemTime` outside the
//! renderable range (pre-epoch, or past the timestamp ceiling) is clamped on the server-side
//! projection.
//!
//! The inner storage is `Arc<str>`. The fan-out path builds one `WireTime` per `StepOutput` and the
//! `From<(&Diagnostic, &WireTime)>` projection bumps the refcount per diag — the timestamp renders
//! once per emission regardless of diag count.
//!
//! # Field ordering
//!
//! Every [`WireDiagnostic`] variant declares `at: WireTime` as its first field so it serializes
//! immediately after the `diag` tag. `jq` filters and operator inspection both benefit from a
//! predictable timestamp position.
//!
//! # Small-string idiom
//!
//! `CompactString` is the wire-uniform small-string idiom across the IPC layer. Request-side fields
//! ([`crate::ipc::protocol`]'s `WireRequest` Subscribe / Show name) and diag-side fields (the five
//! name-bearing variants on [`WireDiagnostic`]) both use it, so a hypothetical shared carrier
//! wouldn't have to pick — and the source-side core enum stores `CompactString` already, so the
//! projection is a refcount-free SSO-fit clone rather than a fresh `String` allocation per emission.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. Operator clients ship inside the same binary, so the wire surface
//! stays a bin-internal contract.

use compact_str::CompactString;
use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use specter_core::{
    AbsorbMode, BurstHelper, BurstIntent, ClaimKind, ClassSet, Departure, DetachReason, Diagnostic,
    EffectScope, EntryKind, FsEvent, MintEntry, OverflowScope, ProfileStateDiscriminant, Reaction,
    ReapTrigger, ResourceKind, SpliceFailureCause, StateLabel, UnwatchableKind, WatchFailure,
};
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
/// `StepOutput`; every per-diag [`From<(&Diagnostic, &WireTime)>`] projection bumps the refcount
/// instead of re-formatting. The `Display` consumer (status / list / show / tail human renderers)
/// writes the inner `&str` verbatim, so the only consumer outside the JSON wire path is also
/// zero-alloc.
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

/// JSON-line projection of `specter_core::Diagnostic` plus the fan-out path's `_missed` back-pressure
/// marker.
///
/// Internally tagged on `diag`; every variant's `at` field serializes immediately after the tag.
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
        at: WireTime,
        owner: WireId,
        correlation: u64,
    },
    StaleTimer {
        at: WireTime,
        id: u64,
    },
    EffectCompleteOutsideAwaiting {
        at: WireTime,
        sub: WireId,
        profile: WireId,
        minted_by: Option<WireId>,
    },
    EffectCompleteForUnknownSub {
        at: WireTime,
        sub: WireId,
    },
    DetachUnknownSub {
        at: WireTime,
        sub: WireId,
    },
    ConfigDiffUnknownSub {
        at: WireTime,
        name: CompactString,
    },
    ConfigDiffRebindFallbackAttach {
        at: WireTime,
        name: CompactString,
    },
    ProbeVanished {
        at: WireTime,
        profile: WireId,
        intent: WireBurstIntent,
    },
    ProbeFailed {
        at: WireTime,
        profile: WireId,
        intent: WireBurstIntent,
        errno: i32,
    },
    EventClassDropped {
        at: WireTime,
        resource: WireId,
        event: WireFsEvent,
        profile: WireId,
    },
    EventOutsideProofObject {
        at: WireTime,
        resource: WireId,
        event: WireFsEvent,
        profile: WireId,
    },
    EventOnUnwatchedResource {
        at: WireTime,
        resource: WireId,
    },
    EventNoConsumer {
        at: WireTime,
        resource: WireId,
    },
    WatchOpRejected {
        at: WireTime,
        resource: WireId,
        failure: WireWatchFailure,
    },
    BoundNotAsRead {
        at: WireTime,
        profile: WireId,
        resource: WireId,
    },
    PendingPathProbeVanished {
        at: WireTime,
        profile: WireId,
        prefix: WireId,
    },
    PendingPathProbeFailed {
        at: WireTime,
        profile: WireId,
        prefix: WireId,
        errno: i32,
    },
    PendingPathAwaitingSegment {
        at: WireTime,
        profile: WireId,
        prefix: WireId,
        segment: CompactString,
    },
    PendingPathUnwatchable {
        at: WireTime,
        profile: WireId,
        prefix: WireId,
        segment: CompactString,
        kind: WireUnwatchableKind,
    },
    PendingPathRetriesExhausted {
        at: WireTime,
        profile: WireId,
        prefix: WireId,
        retries: u8,
        errno: i32,
    },
    PendingPathMaterialized {
        at: WireTime,
        profile: WireId,
        anchor: WireId,
    },
    ReapPendingCancelled {
        at: WireTime,
        profile: WireId,
    },
    ProfileReaped {
        at: WireTime,
        profile: WireId,
        via: WireReapTrigger,
    },
    ProfileParked {
        at: WireTime,
        profile: WireId,
        /// The cached recovery channel (`watch_root_parent`), if any — `None` is a channel-less park
        /// whose recovery waits on an overflow, a re-attach, or detach.
        recovery: Option<WireId>,
    },
    ProfileClaimPurged {
        at: WireTime,
        profile: WireId,
        claim: WireClaimKind,
        resource: WireId,
        failure: WireWatchFailure,
    },
    AttachPathInvalid {
        at: WireTime,
        path: WirePath,
        /// Operator-visible explanation of *why* the path was rejected. The core-side carrier is a
        /// `&'static str` literal; on the wire it becomes an owned [`String`] so the symmetric client
        /// deserialize lifts cleanly into the same shape every other text field on this enum carries.
        hint: String,
    },
    AttachResourceStale {
        at: WireTime,
        resource: WireId,
    },
    AnchorKindMismatch {
        at: WireTime,
        profile: WireId,
        prior_kind: WireResourceKind,
        response_kind: WireResourceKind,
    },
    SpliceCrossedUncovered {
        at: WireTime,
        profile: WireId,
        target: WireId,
        cause: WireSpliceFailureCause,
    },
    EventAbsorbedByFireTail {
        at: WireTime,
        profile: WireId,
        resource: WireId,
        event: WireFsEvent,
    },
    AwaitGateDeadlineForceRebasing {
        at: WireTime,
        profile: WireId,
        outstanding: u32,
    },
    AwaitGateDeadlineReap {
        at: WireTime,
        profile: WireId,
        outstanding: u32,
    },
    QuiescenceCeilingUnreadable {
        at: WireTime,
        profile: WireId,
        first_unread: WirePath,
        intent: WireBurstIntent,
    },
    QuiescenceUnreadable {
        at: WireTime,
        profile: WireId,
        unread: WirePath,
        intent: WireBurstIntent,
    },
    QuiescenceCeilingForcedDespiteChange {
        at: WireTime,
        profile: WireId,
        intent: WireBurstIntent,
    },
    RebaseCeilingForced {
        at: WireTime,
        profile: WireId,
        intent: WireBurstIntent,
        observed_change: bool,
    },
    RebaseCeilingUnreadable {
        at: WireTime,
        profile: WireId,
        first_unread: WirePath,
        intent: WireBurstIntent,
    },
    ChangeOutsideEventMask {
        at: WireTime,
        profile: WireId,
        intent: WireBurstIntent,
        retries: u32,
    },
    SensorOverflow {
        at: WireTime,
        scope: WireOverflowScope,
    },
    PerFileDriftDroppedOnRecovery {
        at: WireTime,
        profile: WireId,
    },
    PerFileFireSkippedOnFreshSeed {
        at: WireTime,
        profile: WireId,
    },
    SubAttached {
        at: WireTime,
        sub: WireId,
        name: CompactString,
        minted_by: Option<WireId>,
    },
    SubFired {
        at: WireTime,
        sub: WireId,
        profile: WireId,
        count: u32,
        minted_by: Option<WireId>,
    },
    QuiescenceAbsorbed {
        at: WireTime,
        profile: WireId,
    },
    AbsorbArmed {
        at: WireTime,
        profile: WireId,
        mode: WireAbsorbMode,
    },
    SubDetached {
        at: WireTime,
        sub: WireId,
        profile: WireId,
        reason: WireDetachReason,
        minted_by: Option<WireId>,
    },
    SubRebound {
        at: WireTime,
        sub: WireId,
        minted_by: Option<WireId>,
    },
    RebindUnknownSub {
        at: WireTime,
        sub: WireId,
    },
    DiscoveryMinted {
        at: WireTime,
        template: WireId,
        path: WirePath,
        kind: WireResourceKind,
        entry: WireMintEntry,
    },
    DiscoveryUnsupportedAnchorKind {
        at: WireTime,
        template: WireId,
        path: WirePath,
        kind: WireEntryKind,
    },
    DiscoveryFanoutThreshold {
        at: WireTime,
        template: WireId,
        count: usize,
    },
    DiscoverySubReaped {
        at: WireTime,
        template: WireId,
        sub: WireId,
        path: WirePath,
    },
    DiscoveryDenied {
        at: WireTime,
        template: WireId,
        path: WirePath,
    },
    InvalidBurstTransition {
        at: WireTime,
        profile: WireId,
        helper: WireBurstHelper,
        observed: WireProfileStateDiscriminant,
    },
    WalkerContractViolated {
        at: WireTime,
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
        at: WireTime,
        count: u32,
    },
}

impl From<(&Diagnostic, &WireTime)> for WireDiagnostic {
    /// The wall-clock projection is the caller's concern — the fan-out path builds one [`WireTime`]
    /// per `StepOutput` ([`crate::driver::EngineDriver::forward_diagnostics`]) and threads
    /// `&WireTime` through every per-diag construction. Each arm bumps the `Arc<str>` refcount via
    /// [`Clone`] instead of re-formatting, so the timestamp renders once per emission regardless of
    /// diag count.
    fn from((d, at): (&Diagnostic, &WireTime)) -> Self {
        match d {
            Diagnostic::StaleProbeResponse { owner, correlation } => Self::StaleProbeResponse {
                at: at.clone(),
                owner: WireId::from(*owner),
                correlation: correlation.as_u64(),
            },
            Diagnostic::StaleTimer { id } => Self::StaleTimer { at: at.clone(), id: id.as_u64() },
            Diagnostic::EffectCompleteOutsideAwaiting { sub, profile, minted_by, .. } => {
                Self::EffectCompleteOutsideAwaiting {
                    at: at.clone(),
                    sub: WireId::from(*sub),
                    profile: WireId::from(*profile),
                    minted_by: minted_by.map(WireId::from),
                }
            }
            Diagnostic::EffectCompleteForUnknownSub { sub } => {
                Self::EffectCompleteForUnknownSub { at: at.clone(), sub: WireId::from(*sub) }
            }
            Diagnostic::DetachUnknownSub { sub } => {
                Self::DetachUnknownSub { at: at.clone(), sub: WireId::from(*sub) }
            }
            Diagnostic::ConfigDiffUnknownSub { name } => {
                Self::ConfigDiffUnknownSub { at: at.clone(), name: name.clone() }
            }
            Diagnostic::ConfigDiffRebindFallbackAttach { name } => {
                Self::ConfigDiffRebindFallbackAttach { at: at.clone(), name: name.clone() }
            }
            Diagnostic::ProbeVanished { profile, intent } => Self::ProbeVanished {
                at: at.clone(),
                profile: WireId::from(*profile),
                intent: WireBurstIntent::from(*intent),
            },
            Diagnostic::ProbeFailed { profile, intent, failure } => Self::ProbeFailed {
                at: at.clone(),
                profile: WireId::from(*profile),
                intent: WireBurstIntent::from(*intent),
                // Wire carries the operator-visible integer; the typed routing-target variant is
                // engine-internal.
                errno: failure.errno(),
            },
            Diagnostic::EventClassDropped { resource, event, profile } => Self::EventClassDropped {
                at: at.clone(),
                resource: WireId::from(*resource),
                event: WireFsEvent::from(*event),
                profile: WireId::from(*profile),
            },
            Diagnostic::EventOutsideProofObject { resource, event, profile } => {
                Self::EventOutsideProofObject {
                    at: at.clone(),
                    resource: WireId::from(*resource),
                    event: WireFsEvent::from(*event),
                    profile: WireId::from(*profile),
                }
            }
            Diagnostic::EventOnUnwatchedResource { resource } => {
                Self::EventOnUnwatchedResource { at: at.clone(), resource: WireId::from(*resource) }
            }
            Diagnostic::EventNoConsumer { resource } => {
                Self::EventNoConsumer { at: at.clone(), resource: WireId::from(*resource) }
            }
            Diagnostic::WatchOpRejected { resource, failure } => Self::WatchOpRejected {
                at: at.clone(),
                resource: WireId::from(*resource),
                failure: WireWatchFailure::from(*failure),
            },
            Diagnostic::BoundNotAsRead { profile, resource } => Self::BoundNotAsRead {
                at: at.clone(),
                profile: WireId::from(*profile),
                resource: WireId::from(*resource),
            },
            Diagnostic::PendingPathProbeVanished { profile, prefix } => {
                Self::PendingPathProbeVanished {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                }
            }
            Diagnostic::PendingPathProbeFailed { profile, prefix, failure } => {
                Self::PendingPathProbeFailed {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    errno: failure.errno(),
                }
            }
            Diagnostic::PendingPathAwaitingSegment { profile, prefix, segment } => {
                Self::PendingPathAwaitingSegment {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    segment: segment.clone(),
                }
            }
            Diagnostic::PendingPathUnwatchable { profile, prefix, segment, kind } => {
                Self::PendingPathUnwatchable {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    segment: segment.clone(),
                    kind: WireUnwatchableKind::from(*kind),
                }
            }
            Diagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno } => {
                Self::PendingPathRetriesExhausted {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prefix: WireId::from(*prefix),
                    retries: *retries,
                    errno: *errno,
                }
            }
            Diagnostic::PendingPathMaterialized { profile, anchor } => {
                Self::PendingPathMaterialized {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    anchor: WireId::from(*anchor),
                }
            }
            Diagnostic::ReapPendingCancelled { profile } => {
                Self::ReapPendingCancelled { at: at.clone(), profile: WireId::from(*profile) }
            }
            Diagnostic::ProfileReaped { profile, via } => Self::ProfileReaped {
                at: at.clone(),
                profile: WireId::from(*profile),
                via: WireReapTrigger::from(*via),
            },
            Diagnostic::ProfileParked { profile, recovery } => Self::ProfileParked {
                at: at.clone(),
                profile: WireId::from(*profile),
                recovery: recovery.map(WireId::from),
            },
            Diagnostic::ProfileClaimPurged { profile, claim, resource, failure } => {
                Self::ProfileClaimPurged {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    claim: WireClaimKind::from(*claim),
                    resource: WireId::from(*resource),
                    failure: WireWatchFailure::from(*failure),
                }
            }
            Diagnostic::AttachPathInvalid { path, hint } => Self::AttachPathInvalid {
                at: at.clone(),
                path: WirePath::from(path),
                hint: (*hint).to_owned(),
            },
            Diagnostic::AttachResourceStale { resource } => {
                Self::AttachResourceStale { at: at.clone(), resource: WireId::from(*resource) }
            }
            Diagnostic::AnchorKindMismatch { profile, prior_kind, response_kind } => {
                Self::AnchorKindMismatch {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    prior_kind: WireResourceKind::from(*prior_kind),
                    response_kind: WireResourceKind::from(*response_kind),
                }
            }
            Diagnostic::SpliceCrossedUncovered { profile, target, cause } => {
                Self::SpliceCrossedUncovered {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    target: WireId::from(*target),
                    cause: WireSpliceFailureCause::from(*cause),
                }
            }
            Diagnostic::EventAbsorbedByFireTail { profile, resource, event } => {
                Self::EventAbsorbedByFireTail {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    resource: WireId::from(*resource),
                    event: WireFsEvent::from(*event),
                }
            }
            Diagnostic::AwaitGateDeadlineForceRebasing { profile, outstanding } => {
                Self::AwaitGateDeadlineForceRebasing {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    outstanding: *outstanding,
                }
            }
            Diagnostic::AwaitGateDeadlineReap { profile, outstanding } => {
                Self::AwaitGateDeadlineReap {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    outstanding: *outstanding,
                }
            }
            Diagnostic::QuiescenceCeilingUnreadable { profile, first_unread, intent } => {
                Self::QuiescenceCeilingUnreadable {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    first_unread: WirePath::from(first_unread),
                    intent: WireBurstIntent::from(*intent),
                }
            }
            Diagnostic::QuiescenceUnreadable { profile, unread, intent } => {
                Self::QuiescenceUnreadable {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    unread: WirePath::from(unread),
                    intent: WireBurstIntent::from(*intent),
                }
            }
            Diagnostic::QuiescenceCeilingForcedDespiteChange { profile, intent } => {
                Self::QuiescenceCeilingForcedDespiteChange {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    intent: WireBurstIntent::from(*intent),
                }
            }
            Diagnostic::RebaseCeilingForced { profile, intent, observed_change } => {
                Self::RebaseCeilingForced {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    intent: WireBurstIntent::from(*intent),
                    observed_change: *observed_change,
                }
            }
            Diagnostic::RebaseCeilingUnreadable { profile, first_unread, intent } => {
                Self::RebaseCeilingUnreadable {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    first_unread: WirePath::from(first_unread),
                    intent: WireBurstIntent::from(*intent),
                }
            }
            Diagnostic::ChangeOutsideEventMask { profile, intent, retries } => {
                Self::ChangeOutsideEventMask {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    intent: WireBurstIntent::from(*intent),
                    retries: *retries,
                }
            }
            Diagnostic::SensorOverflow { scope } => {
                Self::SensorOverflow { at: at.clone(), scope: WireOverflowScope::from(*scope) }
            }
            Diagnostic::PerFileDriftDroppedOnRecovery { profile } => {
                Self::PerFileDriftDroppedOnRecovery {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                }
            }
            Diagnostic::PerFileFireSkippedOnFreshSeed { profile } => {
                Self::PerFileFireSkippedOnFreshSeed {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                }
            }
            Diagnostic::SubAttached { sub, name, minted_by } => Self::SubAttached {
                at: at.clone(),
                sub: WireId::from(*sub),
                name: name.clone(),
                minted_by: minted_by.map(WireId::from),
            },
            Diagnostic::SubFired { sub, profile, count, minted_by } => Self::SubFired {
                at: at.clone(),
                sub: WireId::from(*sub),
                profile: WireId::from(*profile),
                count: *count,
                minted_by: minted_by.map(WireId::from),
            },
            Diagnostic::QuiescenceAbsorbed { profile } => {
                Self::QuiescenceAbsorbed { at: at.clone(), profile: WireId::from(*profile) }
            }
            Diagnostic::AbsorbArmed { profile, mode } => Self::AbsorbArmed {
                at: at.clone(),
                profile: WireId::from(*profile),
                mode: WireAbsorbMode::from(*mode),
            },
            Diagnostic::SubDetached { sub, profile, reason, minted_by } => Self::SubDetached {
                at: at.clone(),
                sub: WireId::from(*sub),
                profile: WireId::from(*profile),
                reason: WireDetachReason::from(*reason),
                minted_by: minted_by.map(WireId::from),
            },
            Diagnostic::SubRebound { sub, minted_by } => Self::SubRebound {
                at: at.clone(),
                sub: WireId::from(*sub),
                minted_by: minted_by.map(WireId::from),
            },
            Diagnostic::RebindUnknownSub { sub } => {
                Self::RebindUnknownSub { at: at.clone(), sub: WireId::from(*sub) }
            }
            Diagnostic::DiscoveryMinted { template, path, kind, entry } => Self::DiscoveryMinted {
                at: at.clone(),
                template: WireId::from(*template),
                path: WirePath::from(path),
                kind: WireResourceKind::from(*kind),
                entry: WireMintEntry::from(*entry),
            },
            Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
                Self::DiscoveryUnsupportedAnchorKind {
                    at: at.clone(),
                    template: WireId::from(*template),
                    path: WirePath::from(path),
                    kind: WireEntryKind::from(*kind),
                }
            }
            Diagnostic::DiscoveryFanoutThreshold { template, count } => {
                Self::DiscoveryFanoutThreshold {
                    at: at.clone(),
                    template: WireId::from(*template),
                    count: *count,
                }
            }
            Diagnostic::DiscoverySubReaped { template, sub, path } => Self::DiscoverySubReaped {
                at: at.clone(),
                template: WireId::from(*template),
                sub: WireId::from(*sub),
                path: WirePath::from(path),
            },
            Diagnostic::DiscoveryDenied { template, path } => Self::DiscoveryDenied {
                at: at.clone(),
                template: WireId::from(*template),
                path: WirePath::from(path),
            },
            Diagnostic::InvalidBurstTransition { profile, helper, observed } => {
                Self::InvalidBurstTransition {
                    at: at.clone(),
                    profile: WireId::from(*profile),
                    helper: WireBurstHelper::from(*helper),
                    observed: WireProfileStateDiscriminant::from(*observed),
                }
            }
            Diagnostic::WalkerContractViolated { owner } => {
                Self::WalkerContractViolated { at: at.clone(), owner: WireId::from(*owner) }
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
            Self::EffectCompleteOutsideAwaiting { .. } => "effect_complete_outside_awaiting",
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
            Self::AwaitGateDeadlineForceRebasing { .. } => "await_gate_deadline_force_rebasing",
            Self::AwaitGateDeadlineReap { .. } => "await_gate_deadline_reap",
            Self::QuiescenceCeilingUnreadable { .. } => "quiescence_ceiling_unreadable",
            Self::QuiescenceUnreadable { .. } => "quiescence_unreadable",
            Self::QuiescenceCeilingForcedDespiteChange { .. } => {
                "quiescence_ceiling_forced_despite_change"
            }
            Self::RebaseCeilingForced { .. } => "rebase_ceiling_forced",
            Self::RebaseCeilingUnreadable { .. } => "rebase_ceiling_unreadable",
            Self::ChangeOutsideEventMask { .. } => "change_outside_event_mask",
            Self::SensorOverflow { .. } => "sensor_overflow",
            Self::PerFileDriftDroppedOnRecovery { .. } => "per_file_drift_dropped_on_recovery",
            Self::PerFileFireSkippedOnFreshSeed { .. } => "per_file_fire_skipped_on_fresh_seed",
            Self::SubAttached { .. } => "sub_attached",
            Self::SubFired { .. } => "sub_fired",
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
}

/// [`WireDiagnostic`] is structurally infallible to serialize: every variant payload is plain data
/// ([`WireTime`]'s manual `serialize_str` over an invariant-by-construction RFC-3339 token,
/// [`WireId`] / `Wire*` enum derives, [`CompactString`] / [`WirePath`] as quoted strings,
/// primitives). No field uses a `serialize_with` adapter that could return `Err`. Marks the
/// diag-fan-out path ([`crate::driver::Hub::dispatch_to_subscribers`]), the back-pressure `_missed`
/// marker emit (`crate::driver::ipc::conns::ConnState::try_dispatch_diag`), and the client `tail -o
/// json` re-emit ([`crate::ipc::client::tail`]) safe for [`crate::ipc::framing::encode_line`] without
/// an `.expect`-at-a-distance.
impl InfallibleSerialize for WireDiagnostic {}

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
    "effect_complete_outside_awaiting",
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
    "await_gate_deadline_force_rebasing",
    "await_gate_deadline_reap",
    "quiescence_ceiling_unreadable",
    "quiescence_unreadable",
    "quiescence_ceiling_forced_despite_change",
    "rebase_ceiling_forced",
    "rebase_ceiling_unreadable",
    "change_outside_event_mask",
    "sensor_overflow",
    "per_file_drift_dropped_on_recovery",
    "per_file_fire_skipped_on_fresh_seed",
    "sub_attached",
    "sub_fired",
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireBurstIntent {
    Standard,
    Seed,
}

impl From<BurstIntent> for WireBurstIntent {
    fn from(i: BurstIntent) -> Self {
        match i {
            BurstIntent::Standard => Self::Standard,
            BurstIntent::Seed => Self::Seed,
        }
    }
}

impl WireBurstIntent {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Standard, Self::Seed];

    /// Wire-form token — mirrors the snake_case serde rename. Exhaustive `match` so a new variant
    /// without a paired arm fails to compile, keeping the textual vocabulary single-source against
    /// the per-enum drift test. Mirrors [`super::protocol::WireErrorCode::as_str`]'s convention;
    /// every snake-only wire enum below carries the same pair (`as_str` +
    /// [`Display`](std::fmt::Display)) so renderers reach the wire form through the `{}` formatter
    /// with no intermediate helper.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Seed => "seed",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(v: WireBurstIntent) -> WireBurstIntent {
        match v {
            WireBurstIntent::Standard => WireBurstIntent::ALL[0],
            WireBurstIntent::Seed => WireBurstIntent::ALL[1],
        }
    }
    const _: fn(WireBurstIntent) -> WireBurstIntent = all_complete;
};

impl std::fmt::Display for WireBurstIntent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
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

/// Each class's wire word, in the order a change of several prints them.
const CLASS_WORDS: [(ClassSet, &str); 3] = [
    (ClassSet::STRUCTURE, "structure_changed"),
    (ClassSet::CONTENT, "content_changed"),
    (ClassSet::METADATA, "metadata_changed"),
];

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
                for (_, word) in CLASS_WORDS.iter().filter(|(class, _)| classes.contains(*class)) {
                    write!(f, "{joiner}{word}")?;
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
                CLASS_WORDS
                    .iter()
                    .find(|(_, known)| *known == word)
                    .map(|(class, _)| classes | *class)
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
            EntryKind::Other => Self::Other,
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
    TransitionToBatching,
    TransitionToVerifying,
    TransitionToDraining,
    TransitionToAwaiting,
    TransitionToRebasing,
    TransitionToSettling,
    AbsorbEventIntoFireTail,
    RestartBurstFromFireTailResidual,
}

impl From<BurstHelper> for WireBurstHelper {
    fn from(h: BurstHelper) -> Self {
        match h {
            BurstHelper::StartSeedBurst => Self::StartSeedBurst,
            BurstHelper::StartStandardBurst => Self::StartStandardBurst,
            BurstHelper::Note => Self::Note,
            BurstHelper::TransitionToBatching => Self::TransitionToBatching,
            BurstHelper::TransitionToVerifying => Self::TransitionToVerifying,
            BurstHelper::TransitionToDraining => Self::TransitionToDraining,
            BurstHelper::TransitionToAwaiting => Self::TransitionToAwaiting,
            BurstHelper::TransitionToRebasing => Self::TransitionToRebasing,
            BurstHelper::TransitionToSettling => Self::TransitionToSettling,
            BurstHelper::AbsorbEventIntoFireTail => Self::AbsorbEventIntoFireTail,
            BurstHelper::RestartBurstFromFireTailResidual => Self::RestartBurstFromFireTailResidual,
        }
    }
}

impl WireBurstHelper {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 11] = [
        Self::StartSeedBurst,
        Self::StartStandardBurst,
        Self::Note,
        Self::TransitionToBatching,
        Self::TransitionToVerifying,
        Self::TransitionToDraining,
        Self::TransitionToAwaiting,
        Self::TransitionToRebasing,
        Self::TransitionToSettling,
        Self::AbsorbEventIntoFireTail,
        Self::RestartBurstFromFireTailResidual,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::StartSeedBurst => "start_seed_burst",
            Self::StartStandardBurst => "start_standard_burst",
            Self::Note => "note",
            Self::TransitionToBatching => "transition_to_batching",
            Self::TransitionToVerifying => "transition_to_verifying",
            Self::TransitionToDraining => "transition_to_draining",
            Self::TransitionToAwaiting => "transition_to_awaiting",
            Self::TransitionToRebasing => "transition_to_rebasing",
            Self::TransitionToSettling => "transition_to_settling",
            Self::AbsorbEventIntoFireTail => "absorb_event_into_fire_tail",
            Self::RestartBurstFromFireTailResidual => "restart_burst_from_fire_tail_residual",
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
            WireBurstHelper::TransitionToBatching => WireBurstHelper::ALL[3],
            WireBurstHelper::TransitionToVerifying => WireBurstHelper::ALL[4],
            WireBurstHelper::TransitionToDraining => WireBurstHelper::ALL[5],
            WireBurstHelper::TransitionToAwaiting => WireBurstHelper::ALL[6],
            WireBurstHelper::TransitionToRebasing => WireBurstHelper::ALL[7],
            WireBurstHelper::TransitionToSettling => WireBurstHelper::ALL[8],
            WireBurstHelper::AbsorbEventIntoFireTail => WireBurstHelper::ALL[9],
            WireBurstHelper::RestartBurstFromFireTailResidual => WireBurstHelper::ALL[10],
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

/// Operator-display phase. Mirrors `specter_core::StateLabel`'s nine phases verbatim; landing here
/// keeps the wire projection layer cohesive even though `StateLabel` is not currently referenced by
/// [`Diagnostic`].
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
    Settling,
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
            StateLabel::Settling => Self::Settling,
        }
    }
}

impl WireStateLabel {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 9] = [
        Self::Idle,
        Self::Parked,
        Self::Pending,
        Self::Batching,
        Self::Verifying,
        Self::Draining,
        Self::Awaiting,
        Self::Rebasing,
        Self::Settling,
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
            Self::Settling => "settling",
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
            WireStateLabel::Settling => WireStateLabel::ALL[8],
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
        KNOWN_WIRE_VARIANTS, WireAbsorbMode, WireBurstHelper, WireBurstIntent, WireClaimKind,
        WireDeparture, WireDetachReason, WireDiagnostic, WireEffectScope, WireEntryKind,
        WireFsEvent, WireMintEntry, WireOverflowScope, WirePath, WireProfileStateDiscriminant,
        WireReactionKind, WireReapTrigger, WireReloadTrigger, WireResourceKind,
        WireSpliceFailureCause, WireStateLabel, WireTime, WireUnwatchableKind, WireWatchFailure,
    };
    use crate::ipc::protocol::WireId;
    use specter_core::{ClassSet, Departure, FsEvent};
    use std::collections::BTreeSet;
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

    /// Witness fixture covering every [`WireDiagnostic`] variant.
    ///
    /// Two cross-cutting pins read this list:
    ///
    /// 1. [`wire_diagnostic_round_trips_via_serde`] — serialize each witness, deserialize,
    ///    re-serialize, assert byte equality. Catches a serde derive macro regression on either half
    ///    of the round-trip.
    /// 2. [`known_wire_variants_matches_variant_name`] — every tag here matches its variant's
    ///    [`WireDiagnostic::variant_name`] and appears in [`KNOWN_WIRE_VARIANTS`] (and vice versa).
    ///
    /// A new [`WireDiagnostic`] variant needs (a) its `From<(&Diagnostic, &WireTime)>` arm
    /// (compile-time, exhaustive), (b) its `variant_name` arm (compile-time, exhaustive), (c) a tag
    /// in [`KNOWN_WIRE_VARIANTS`], and (d) a witness here. The drift test fails when (c) or (d) lag.
    fn variant_witnesses() -> Vec<WireDiagnostic> {
        let at = || WireTime::from(UNIX_EPOCH);
        vec![
            WireDiagnostic::StaleProbeResponse { at: at(), owner: WireId(1), correlation: 7 },
            WireDiagnostic::StaleTimer { at: at(), id: 9 },
            WireDiagnostic::EffectCompleteOutsideAwaiting {
                at: at(),
                sub: WireId(11),
                profile: WireId(22),
                minted_by: None,
            },
            WireDiagnostic::EffectCompleteForUnknownSub { at: at(), sub: WireId(13) },
            WireDiagnostic::DetachUnknownSub { at: at(), sub: WireId(17) },
            WireDiagnostic::ConfigDiffUnknownSub { at: at(), name: "foo".into() },
            WireDiagnostic::ConfigDiffRebindFallbackAttach { at: at(), name: "baz".into() },
            WireDiagnostic::ProbeVanished {
                at: at(),
                profile: WireId(31),
                intent: WireBurstIntent::Standard,
            },
            WireDiagnostic::ProbeFailed {
                at: at(),
                profile: WireId(32),
                intent: WireBurstIntent::Seed,
                errno: 5,
            },
            WireDiagnostic::EventClassDropped {
                at: at(),
                resource: WireId(40),
                event: WireFsEvent::Changed(ClassSet::CONTENT),
                profile: WireId(41),
            },
            WireDiagnostic::EventOutsideProofObject {
                at: at(),
                resource: WireId(45),
                event: WireFsEvent::Changed(ClassSet::STRUCTURE),
                profile: WireId(46),
            },
            WireDiagnostic::EventOnUnwatchedResource { at: at(), resource: WireId(42) },
            WireDiagnostic::EventNoConsumer { at: at(), resource: WireId(43) },
            WireDiagnostic::WatchOpRejected {
                at: at(),
                resource: WireId(44),
                failure: WireWatchFailure::Pressure { errno: 24 },
            },
            WireDiagnostic::BoundNotAsRead { at: at(), profile: WireId(45), resource: WireId(46) },
            WireDiagnostic::PendingPathProbeVanished {
                at: at(),
                profile: WireId(50),
                prefix: WireId(51),
            },
            WireDiagnostic::PendingPathProbeFailed {
                at: at(),
                profile: WireId(52),
                prefix: WireId(53),
                errno: 13,
            },
            WireDiagnostic::PendingPathAwaitingSegment {
                at: at(),
                profile: WireId(54),
                prefix: WireId(55),
                segment: "app.log".into(),
            },
            WireDiagnostic::PendingPathUnwatchable {
                at: at(),
                profile: WireId(54),
                prefix: WireId(55),
                segment: "app.fifo".into(),
                kind: WireUnwatchableKind::Special,
            },
            WireDiagnostic::PendingPathRetriesExhausted {
                at: at(),
                profile: WireId(56),
                prefix: WireId(57),
                retries: 3,
                errno: 24,
            },
            WireDiagnostic::PendingPathMaterialized {
                at: at(),
                profile: WireId(58),
                anchor: WireId(59),
            },
            WireDiagnostic::ReapPendingCancelled { at: at(), profile: WireId(60) },
            WireDiagnostic::ProfileReaped {
                at: at(),
                profile: WireId(61),
                via: WireReapTrigger::Immediate,
            },
            WireDiagnostic::ProfileParked {
                at: at(),
                profile: WireId(62),
                recovery: Some(WireId(63)),
            },
            WireDiagnostic::ProfileClaimPurged {
                at: at(),
                profile: WireId(70),
                claim: WireClaimKind::Anchor,
                resource: WireId(71),
                failure: WireWatchFailure::Resource { errno: 28 },
            },
            WireDiagnostic::AttachPathInvalid {
                at: at(),
                path: WirePath::from(Path::new("/tmp/x")),
                hint: "relative".into(),
            },
            WireDiagnostic::AttachResourceStale { at: at(), resource: WireId(90) },
            WireDiagnostic::AnchorKindMismatch {
                at: at(),
                profile: WireId(91),
                prior_kind: WireResourceKind::Dir,
                response_kind: WireResourceKind::File,
            },
            WireDiagnostic::SpliceCrossedUncovered {
                at: at(),
                profile: WireId(92),
                target: WireId(93),
                cause: WireSpliceFailureCause::TargetOutsideAnchorSubtree,
            },
            WireDiagnostic::EventAbsorbedByFireTail {
                at: at(),
                profile: WireId(100),
                resource: WireId(101),
                event: WireFsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA),
            },
            WireDiagnostic::AwaitGateDeadlineForceRebasing {
                at: at(),
                profile: WireId(110),
                outstanding: 1,
            },
            WireDiagnostic::AwaitGateDeadlineReap {
                at: at(),
                profile: WireId(111),
                outstanding: 2,
            },
            WireDiagnostic::QuiescenceCeilingUnreadable {
                at: at(),
                profile: WireId(120),
                first_unread: WirePath::from(Path::new("/tmp/x/y")),
                intent: WireBurstIntent::Standard,
            },
            WireDiagnostic::QuiescenceUnreadable {
                at: at(),
                profile: WireId(121),
                unread: WirePath::from(Path::new("/tmp/x/z")),
                intent: WireBurstIntent::Seed,
            },
            WireDiagnostic::QuiescenceCeilingForcedDespiteChange {
                at: at(),
                profile: WireId(123),
                intent: WireBurstIntent::Standard,
            },
            WireDiagnostic::RebaseCeilingForced {
                at: at(),
                profile: WireId(124),
                intent: WireBurstIntent::Seed,
                observed_change: true,
            },
            WireDiagnostic::RebaseCeilingUnreadable {
                at: at(),
                profile: WireId(122),
                first_unread: WirePath::from(Path::new("/tmp/z")),
                intent: WireBurstIntent::Seed,
            },
            WireDiagnostic::ChangeOutsideEventMask {
                at: at(),
                profile: WireId(125),
                intent: WireBurstIntent::Standard,
                retries: 4,
            },
            WireDiagnostic::SensorOverflow { at: at(), scope: WireOverflowScope::Global },
            WireDiagnostic::PerFileDriftDroppedOnRecovery { at: at(), profile: WireId(140) },
            WireDiagnostic::PerFileFireSkippedOnFreshSeed { at: at(), profile: WireId(141) },
            WireDiagnostic::SubAttached {
                at: at(),
                sub: WireId(150),
                name: "watch".into(),
                minted_by: None,
            },
            WireDiagnostic::SubFired {
                at: at(),
                sub: WireId(151),
                profile: WireId(152),
                count: 3,
                minted_by: Some(WireId(159)),
            },
            WireDiagnostic::QuiescenceAbsorbed { at: at(), profile: WireId(157) },
            WireDiagnostic::AbsorbArmed {
                at: at(),
                profile: WireId(158),
                mode: WireAbsorbMode::ConsumeOnFirst,
            },
            WireDiagnostic::SubDetached {
                at: at(),
                sub: WireId(153),
                profile: WireId(154),
                reason: WireDetachReason::TemplateDetached,
                minted_by: Some(WireId(160)),
            },
            WireDiagnostic::SubRebound { at: at(), sub: WireId(155), minted_by: None },
            WireDiagnostic::RebindUnknownSub { at: at(), sub: WireId(156) },
            WireDiagnostic::DiscoveryMinted {
                at: at(),
                template: WireId(190),
                path: WirePath::from(Path::new("/srv/app1/log")),
                kind: WireResourceKind::Dir,
                entry: WireMintEntry::Appeared,
            },
            WireDiagnostic::DiscoveryUnsupportedAnchorKind {
                at: at(),
                template: WireId(194),
                path: WirePath::from(Path::new("/srv/app1/current")),
                kind: WireEntryKind::Symlink,
            },
            WireDiagnostic::DiscoveryFanoutThreshold {
                at: at(),
                template: WireId(191),
                count: 1024,
            },
            WireDiagnostic::DiscoverySubReaped {
                at: at(),
                template: WireId(192),
                sub: WireId(193),
                path: WirePath::from(Path::new("/srv/app1/log")),
            },
            WireDiagnostic::DiscoveryDenied {
                at: at(),
                template: WireId(194),
                path: WirePath::from(Path::new("/srv/lost+found")),
            },
            WireDiagnostic::InvalidBurstTransition {
                at: at(),
                profile: WireId(180),
                helper: WireBurstHelper::TransitionToVerifying,
                observed: WireProfileStateDiscriminant::Idle,
            },
            WireDiagnostic::WalkerContractViolated { at: at(), owner: WireId(181) },
            WireDiagnostic::Missed { at: at(), count: 5 },
        ]
    }

    /// Every [`WireDiagnostic`] variant round-trips through serde identity: serialize → JSON bytes
    /// → deserialize → re-serialize → same bytes.
    ///
    /// Identity check is via re-serialization because [`WireDiagnostic`] is intentionally not
    /// `PartialEq` — adding the derive would propagate the bound to every transitively-reached enum
    /// and the canonical wire bytes already are the identity. A serde derive macro regression on
    /// either half of the round-trip fails this test.
    #[test]
    fn wire_diagnostic_round_trips_via_serde() {
        for w in variant_witnesses() {
            let bytes = serde_json::to_string(&w).expect("serialize");
            let back: WireDiagnostic =
                serde_json::from_str(&bytes).expect("deserialize the same bytes");
            let again = serde_json::to_string(&back).expect("re-serialize");
            assert_eq!(
                again,
                bytes,
                "round-trip identity broke for variant tagged {}",
                w.variant_name(),
            );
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
    fn wire_burst_intent_round_trips_every_variant() {
        assert_snake_round_trip(&WireBurstIntent::ALL, WireBurstIntent::as_str);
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

    /// [`KNOWN_WIRE_VARIANTS`] aligns with [`WireDiagnostic::variant_name`] and the
    /// [`variant_witnesses`] fixture: same set, same size, no duplicates. A new variant that lands
    /// without a tag entry (or a tag without a witness) fails here loudly.
    #[test]
    fn known_wire_variants_matches_variant_name() {
        let witnesses = variant_witnesses();

        // (a) Every witness's variant_name appears in KNOWN_WIRE_VARIANTS.
        for w in &witnesses {
            let tag = w.variant_name();
            assert!(
                KNOWN_WIRE_VARIANTS.contains(&tag),
                "{tag} reported by variant_name but absent from KNOWN_WIRE_VARIANTS",
            );
        }

        // (b) Counts agree — a stale entry in either side fails here.
        assert_eq!(
            witnesses.len(),
            KNOWN_WIRE_VARIANTS.len(),
            "witness count ({}) ≠ KNOWN_WIRE_VARIANTS count ({})",
            witnesses.len(),
            KNOWN_WIRE_VARIANTS.len(),
        );

        // (c) Set equality across both surfaces; catches duplicates and reorderings that (b) would
        // silently accept.
        let from_witness: BTreeSet<&str> =
            witnesses.iter().map(WireDiagnostic::variant_name).collect();
        let from_const: BTreeSet<&str> = KNOWN_WIRE_VARIANTS.iter().copied().collect();
        assert_eq!(
            from_witness, from_const,
            "set mismatch — variants in one source missing from the other",
        );
        assert_eq!(
            from_const.len(),
            KNOWN_WIRE_VARIANTS.len(),
            "duplicate entry in KNOWN_WIRE_VARIANTS",
        );
    }
}
