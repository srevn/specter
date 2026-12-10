//! A line of the diagnostic stream — when, how loud, and what — and the types of an answer that core
//! does not declare.
//!
//! # Round-trip completeness
//!
//! The field-less enums declared here (every `Wire*` carrying a `snake_case` `as_str` —
//! [`WireLevel`], [`WireReactionKind`], [`WireReloadTrigger`]) each declare a fixed-size `ALL` array
//! of their variants, which their round-trip tests iterate whole. An adjacent `const` tripwire keeps
//! `ALL` exhaustive: its match gains one arm per variant, and a newly added variant's arm indexes
//! one slot past the fixed-size array — a hard `unconditional_panic` compile error — until `ALL`
//! grows to list it. Coverage therefore cannot silently drop a variant.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. Operator clients ship inside the same binary, so the wire surface
//! stays a bin-internal contract.

use compact_str::CompactString;
use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use specter_core::{
    AbsorbMode, ClassSet, DescentEntry, DescentWitness, Diagnostic, Failures, Reaction, SubRef,
    WatchFailure, WindowTrigger,
};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::framing::InfallibleSerialize;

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
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireTime {
    /// Parse-on-deserialize: every incoming byte sequence must parse as a timestamp *and* be exactly
    /// what [`render`] produces for it before it becomes a `WireTime`. The gate reuses the
    /// server-side `From` projection's renderer, so the wire vocabulary is invariant in both
    /// directions; a future malformed daemon emit or a hostile client cannot smuggle arbitrary text
    /// — or a second spelling of a timestamp — past this gate.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let timestamp: Timestamp = raw
            .parse()
            .map_err(|e| serde::de::Error::custom(format!("invalid RFC 3339 timestamp: {e}")))?;
        let canonical = render(timestamp);
        if raw != canonical {
            return Err(serde::de::Error::custom(format!(
                "non-canonical RFC 3339 timestamp {raw:?}: expected {canonical:?}"
            )));
        }
        Ok(Self(Arc::from(raw)))
    }
}

impl From<SystemTime> for WireTime {
    fn from(system_time: SystemTime) -> Self {
        let timestamp = match Timestamp::try_from(system_time) {
            Ok(converted) if converted >= Timestamp::UNIX_EPOCH => converted,
            _ => {
                let clamped =
                    if system_time < UNIX_EPOCH { Timestamp::UNIX_EPOCH } else { Timestamp::MAX };
                tracing::warn!(
                    ?system_time,
                    %clamped,
                    "specter ipc: SystemTime outside the renderable range clamped",
                );
                clamped
            }
        };
        Self(Arc::from(render(timestamp)))
    }
}

/// The one shape every [`WireTime`] holds — RFC 3339 UTC at second resolution, fractional seconds
/// truncated. Shared by the `From<SystemTime>` projection and the [`Deserialize`] gate's
/// canonical-form check so the two cannot drift.
fn render(timestamp: Timestamp) -> String {
    format!("{timestamp:.0}")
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
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct WirePath(String);

impl From<&Path> for WirePath {
    fn from(path: &Path) -> Self {
        Self(path.to_string_lossy().into_owned())
    }
}

impl From<&PathBuf> for WirePath {
    /// Convenience for the common `WirePath::from(&driver_state.socket_path)` shape. Delegates to
    /// the `&Path` projection.
    fn from(path: &PathBuf) -> Self {
        Self::from(path.as_path())
    }
}

impl From<&Arc<Path>> for WirePath {
    /// A path as the engine holds it, read off its Tree by the answers' projections. Delegates to
    /// the `&Path` projection.
    fn from(path: &Arc<Path>) -> Self {
        Self::from(path.as_ref())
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

/// The stream's own word, in the key a line's tag has: how many lines a slow reader lost.
const MISSED: &str = "_missed";

/// A line of the stream, as the daemon writes it and as `tail` and `wait` read it back: when, how
/// loud, and what.
///
/// The daemon makes one with [`Self::new`], at the level [`level`] judges its diagnostic, or with
/// [`Self::missed`]; a line read back keeps the level it was written at. It is written `at`, then
/// `level`, then its body flat beside them: the human line's columns, time, level, tag and fields.
#[derive(Debug, Serialize)]
pub(crate) struct WireLine<'a> {
    /// The fan-out's wall clock, which every line of one step's output shares.
    at: WireTime,
    level: WireLevel,
    #[serde(flatten)]
    body: LineBody<'a>,
}

impl<'a> WireLine<'a> {
    /// The line `diagnostic` makes at `at`, at the level it is judged.
    pub(crate) const fn new(at: WireTime, diagnostic: &'a Diagnostic) -> Self {
        Self { at, level: level(diagnostic), body: LineBody::Diagnostic(Cow::Borrowed(diagnostic)) }
    }

    /// The marker for the `count` lines a slow reader lost since `since`, the first one's time: a
    /// warning.
    pub(crate) const fn missed(since: WireTime, count: u32) -> Self {
        Self { at: since, level: WireLevel::Warn, body: LineBody::Missed { count } }
    }

    pub(crate) const fn at(&self) -> &WireTime {
        &self.at
    }

    pub(crate) const fn level(&self) -> WireLevel {
        self.level
    }

    pub(crate) const fn body(&self) -> &LineBody<'a> {
        &self.body
    }
}

impl FromStr for WireLine<'static> {
    type Err = serde_json::Error;

    /// The line `text` holds, its level as it was written; a malformed line fails with what the read
    /// of its tag or of its fields met.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        /// What a line says it is.
        #[derive(Deserialize)]
        struct Tag<'a> {
            #[serde(borrow, rename = "diag")]
            tag: Cow<'a, str>,
        }

        /// A line whose body reads as a `B`, flat beside its time and its level, as it is written.
        #[derive(Deserialize)]
        struct Line<B> {
            at: WireTime,
            level: WireLevel,
            #[serde(flatten)]
            body: B,
        }

        #[derive(Deserialize)]
        struct Missed {
            count: u32,
        }

        // The tag decides what the rest is read as, so the text is read twice: serde shows no key
        // ahead of those it reads. A body read untagged after the marker would fail each malformed
        // diagnostic with one sentence, and a diagnostic read from the text alone, outside a line's
        // struct, would say no place for its error.
        let Tag { tag } = serde_json::from_str(text)?;
        if tag == MISSED {
            let Line { at, level, body: Missed { count } } = serde_json::from_str(text)?;
            Ok(Self { at, level, body: LineBody::Missed { count } })
        } else {
            let Line { at, level, body } = serde_json::from_str(text)?;
            Ok(Self { at, level, body: LineBody::Diagnostic(Cow::Owned(body)) })
        }
    }
}

/// A line cannot fail to serialize: a string it carries — its time, a word, a name — is a
/// `serialize_str`, a number a `serialize_u64` or a derive's, and a path or an event a `collect_str`
/// of a `Display` that fails only where its writer does (`serde_json` panics where a `Display` fails
/// and its writer did not); every variant written under a tag is a struct or a unit, the payloads a
/// tag goes beside. Every shape a line takes is a pinned row, which
/// `a_diagnostic_crosses_the_wire_as_its_line` and `the_marker_crosses_the_wire_as_its_line` write
/// through [`crate::ipc::framing::encode_line`].
impl InfallibleSerialize for WireLine<'_> {}

/// What a line says: the stream's count of the lines a slow reader lost, or a diagnostic, lent by
/// the daemon that says it and owned by a client that read it.
#[derive(Debug, Serialize)]
#[serde(tag = "diag")]
pub(crate) enum LineBody<'a> {
    // `MISSED`, spelled again: serde takes a literal alone.
    #[serde(rename = "_missed")]
    Missed { count: u32 },
    // Its own derive writes its tag under `diag`.
    #[serde(untagged)]
    Diagnostic(Cow<'a, Diagnostic>),
}

impl LineBody<'_> {
    /// Every tag the stream carries: each diagnostic's, in its table's order, then its own.
    pub(crate) fn tags() -> impl Iterator<Item = &'static str> {
        Diagnostic::TAGS.into_iter().chain([MISSED])
    }

    /// The tag it is told under, which `tail --filter` takes.
    pub(crate) fn tag(&self) -> &'static str {
        match self {
            Self::Missed { .. } => MISSED,
            Self::Diagnostic(diagnostic) => diagnostic.tag(),
        }
    }

    /// The diagnostic it says, if it says one.
    pub(crate) fn diagnostic(&self) -> Option<&Diagnostic> {
        match self {
            Self::Missed { .. } => None,
            Self::Diagnostic(diagnostic) => Some(diagnostic),
        }
    }
}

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
    const fn all_complete(variant: WireLevel) -> WireLevel {
        match variant {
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

/// How loud a diagnostic is: the one judgement the daemon's log takes it at, and `tail` prints and
/// paints. A refused watch is as loud as its failure's class: want of a resource is its watcher's
/// to warn of, once, so each refusal for it is a debug line. An attach a template minted is one a
/// match, many a pass, where a declared watch's is one a `[[watch]]` block. A descent's terminus is
/// as loud as what it ends: an attach that found its path there, as each watch's does at a start,
/// is a debug line; a path that appeared and a park that lifted are a watch's life.
pub(crate) const fn level(diagnostic: &Diagnostic) -> WireLevel {
    match diagnostic {
        // A violated invariant of the daemon's own.
        Diagnostic::AttachPathInvalid { .. }
        | Diagnostic::AnchorKindMismatch { .. }
        | Diagnostic::WalkerContractViolated { .. }
        | Diagnostic::WatchOpRejected { failure: WatchFailure::Invariant { .. }, .. } => {
            WireLevel::Error
        }

        // An edge met and handled: a read or a watch refused, a watch parked, a run in which a
        // command failed, an overflow, a race the daemon recovered from.
        Diagnostic::StaleTimer { .. }
        | Diagnostic::EffectCompleteUnawaited { .. }
        | Diagnostic::EffectCompleteForUnknownSub { .. }
        | Diagnostic::DetachUnknownSub { .. }
        | Diagnostic::ProbeVanished { .. }
        | Diagnostic::ProbeFailed { .. }
        | Diagnostic::EventOnUnwatchedResource { .. }
        | Diagnostic::WatchOpRejected { failure: WatchFailure::Unwatchable { .. }, .. }
        | Diagnostic::PendingPathProbeVanished { .. }
        | Diagnostic::PendingPathProbeFailed { .. }
        | Diagnostic::PendingPathUnwatchable { .. }
        | Diagnostic::PendingPathRetriesExhausted { .. }
        | Diagnostic::ProfileParked { .. }
        | Diagnostic::ProfileClaimPurged { .. }
        | Diagnostic::AttachResourceStale { .. }
        | Diagnostic::SpliceCrossedUncovered { .. }
        | Diagnostic::QuiescenceCeilingUnreadable { .. }
        | Diagnostic::QuiescenceUnreadable { .. }
        | Diagnostic::SensorOverflow
        | Diagnostic::RunFailed { .. }
        | Diagnostic::RebindUnknownSub { .. }
        | Diagnostic::DiscoveryUnsupportedAnchorKind { .. }
        | Diagnostic::DiscoveryFanoutThreshold { .. }
        | Diagnostic::DiscoveryDenied { .. }
        | Diagnostic::InvalidBurstTransition { .. } => WireLevel::Warn,

        // A watch's life: attached, fired, folded, rebound, detached, its anchor found.
        Diagnostic::ConfigDiffUnknownSub { .. }
        | Diagnostic::ConfigDiffRebindFallbackAttach { .. }
        | Diagnostic::PendingPathMaterialized {
            entry: DescentEntry::Loss | DescentEntry::Park,
            ..
        }
        | Diagnostic::PendingPathMaterialized { witness: DescentWitness::Appeared, .. }
        | Diagnostic::ProfileReaped { .. }
        | Diagnostic::SubAttached { sub: SubRef { minted_by: None, .. }, .. }
        | Diagnostic::SubFired { .. }
        | Diagnostic::QuiescenceAbsorbed { .. }
        | Diagnostic::AbsorbArmed { .. }
        | Diagnostic::SubDetached { .. }
        | Diagnostic::SubRebound { .. } => WireLevel::Info,

        // What a reader of the daemon's own steps wants: a stale probe answer is a supersede the
        // response gate is built for (an overflow's reseed, an arrival after a cancel, a fresh mint),
        // none an operator's to act on.
        Diagnostic::StaleProbeResponse { .. }
        | Diagnostic::WatchOpRejected { failure: WatchFailure::Pressure { .. }, .. }
        | Diagnostic::BoundNotAsRead { .. }
        | Diagnostic::PendingPathAwaitingSegment { .. }
        | Diagnostic::PendingPathMaterialized {
            entry: DescentEntry::Attach,
            witness: DescentWitness::Unobserved | DescentWitness::Absent,
            ..
        }
        | Diagnostic::ReapPendingCancelled { .. }
        | Diagnostic::SubAttached { sub: SubRef { minted_by: Some(_), .. }, .. }
        | Diagnostic::DiscoveryMinted { .. }
        | Diagnostic::DiscoverySubReaped { .. } => WireLevel::Debug,

        // One an event: an event a mask or a proof object drops, one no watch consumes, one a running
        // command's run absorbs.
        Diagnostic::EventClassDropped { .. }
        | Diagnostic::EventOutsideProofObject { .. }
        | Diagnostic::EventNoConsumer { .. }
        | Diagnostic::EventAbsorbedByRun { .. } => WireLevel::Trace,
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
    fn from(reaction: &Reaction) -> Self {
        match reaction {
            Reaction::Spawn { .. } => Self::Spawn,
            Reaction::Mint { .. } => Self::Mint,
        }
    }
}

impl WireReactionKind {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Spawn, Self::Mint];

    /// Wire-form token — `snake_case`, mirroring the serde rename. The `list -o human` REACTION
    /// column renders it verbatim through `Display`.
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
    const fn all_complete(variant: WireReactionKind) -> WireReactionKind {
        match variant {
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
    /// Retirement discipline — see [`AbsorbMode`].
    pub(crate) mode: AbsorbMode,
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
    pub(crate) failures: Option<Failures>,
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
    pub(crate) fn new<U>(items: impl IntoIterator<Item = U>, name: impl FnMut(U) -> T) -> Self {
        let mut items = items.into_iter();
        let first: Vec<T> = items.by_ref().take(Self::FIRST).map(name).collect();
        Self { count: first.len() + items.count(), first }
    }

    /// How many it counts beyond those it names.
    pub(crate) const fn unnamed(&self) -> usize {
        self.count.saturating_sub(self.first.len())
    }
}

/// Paths owed a read, or the whole tree ([`specter_core::PathScope`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub(crate) enum WirePathScope {
    Whole,
    Paths {
        #[serde(flatten)]
        paths: WireSome<WirePath>,
    },
}

/// When a burst's window last opened, by what, and at which entry ([`specter_core::WindowOpening`]),
/// counted back from the answer's instant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireWindowOpening {
    pub(crate) quiet_ms: u64,
    pub(crate) opened_by: WindowTrigger,
    pub(crate) opened_path: Option<WirePath>,
}

/// What a burst before its run holds, whatever its phase: its window, the settle the window opens
/// for, its deadline, `0` once reached, and the directories it had cause to read and could not.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireBurst {
    /// `None` where nothing has asked the burst for quiet.
    #[serde(flatten)]
    pub(crate) opened: Option<WireWindowOpening>,
    pub(crate) window_ms: u64,
    pub(crate) deadline_in_ms: u64,
    pub(crate) unread: WireSome<WirePath>,
}

/// What no kernel watch speaks for on a watch's tree ([`specter_engine::UnwatchedEntries`]): the
/// classes of change no event announces at any of its entries, and the entries that hold no kernel
/// watch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireUnwatchedEntries {
    pub(crate) unannounced: ClassSet,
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
    const fn all_complete(variant: WireReloadTrigger) -> WireReloadTrigger {
        match variant {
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
        LineBody, WireLevel, WireLine, WirePath, WireReactionKind, WireReloadTrigger, WireSome,
        WireTime,
    };
    use crate::ipc::framing::encode_line;
    use crate::testkit::{diagnostic_lines, missed_line, stream_lines};
    use serde_json::Value;
    use specter_core::{
        AbsorbMode, BurstHelper, ClaimKind, ClassSet, Departure, DescentEntry, DescentWitness,
        DetachReason, EffectScope, MintEntry, ProfileStateDiscriminant, ReapTrigger, ResourceKind,
        SpliceFailureCause, StateLabel, UnwatchableKind, WindowTrigger,
    };
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    /// A `SystemTime` outside the renderable range clamps instead of failing. Pre-epoch serializes
    /// as the epoch literal (defends against NTP step-backwards, operator `date` reset, container
    /// clock skew); a value past the timestamp ceiling serializes as the ceiling.
    #[test]
    fn wire_time_clamps_to_renderable_range() {
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(1);
        let wire = WireTime::from(pre_epoch);
        let json = serde_json::to_string(&wire).unwrap();
        assert_eq!(json, r#""1970-01-01T00:00:00Z""#);

        let epoch = WireTime::from(UNIX_EPOCH);
        assert_eq!(serde_json::to_string(&epoch).unwrap(), r#""1970-01-01T00:00:00Z""#);

        // 10000-01-01T00:00:00Z — past jiff's `Timestamp::MAX`, which is the rendered ceiling.
        let past_ceiling = WireTime::from(UNIX_EPOCH + Duration::from_hours(70_389_528));
        assert_eq!(serde_json::to_string(&past_ceiling).unwrap(), r#""9999-12-30T22:00:00Z""#);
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
            let Err(error) = serde_json::from_str::<WireTime>(token) else {
                panic!("{token} must be rejected by WireTime::deserialize");
            };
            let message = error.to_string();
            assert!(
                message.contains(branch),
                "{token} should be rejected by the {branch:?} branch; got {message:?}",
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

    /// Each diagnostic crosses the wire as the line the table spells for it, each field under its
    /// own key, in the bytes the fan-out frames: no shape a line takes fails to serialize.
    #[test]
    fn a_diagnostic_crosses_the_wire_as_its_line() {
        let at = WireTime::from(UNIX_EPOCH);
        for (diagnostic, line, _) in diagnostic_lines() {
            let bytes = encode_line(&WireLine::new(at.clone(), &diagnostic));
            let written: Value = serde_json::from_slice(&bytes).expect("a line is JSON");
            assert_eq!(written, line, "{diagnostic:?}");
        }
    }

    /// The stream's marker crosses the wire as the line [`missed_line`] spells for it, its level
    /// among its fields, written from its count in the bytes the fan-out frames.
    #[test]
    fn the_marker_crosses_the_wire_as_its_line() {
        let (count, line, _) = missed_line();
        let bytes = encode_line(&WireLine::missed(WireTime::from(UNIX_EPOCH), count));
        let written: Value = serde_json::from_slice(&bytes).expect("a line is JSON");
        assert_eq!(written, line);
    }

    /// Every line of the stream parses as a [`WireLine`] that writes it back, no key missing or
    /// added, its envelope leading, and the bytes it writes parse back to themselves. The bytes are
    /// parsed, not a [`Value`]: a `Value` keeps one of a key written twice, which the typed parse
    /// refuses.
    #[test]
    fn a_line_round_trips_via_serde() {
        for (line, _) in stream_lines() {
            let wire: WireLine = line.to_string().parse().expect("the line parses");
            let bytes = serde_json::to_string(&wire).expect("serialize");
            let written: Value = serde_json::from_str(&bytes).expect("the wire writes JSON");
            assert_eq!(written, line, "{bytes}");
            assert!(bytes.starts_with(r#"{"at":"#) && bytes.contains(r#","level":"#), "{bytes}");
            let back: WireLine = bytes.parse().expect("the bytes parse back");
            assert_eq!(serde_json::to_string(&back).expect("re-serialize"), bytes);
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
            let json = serde_json::to_value(classes).expect("serialize");
            assert_eq!(json, words, "{classes:?}");
            let back: ClassSet = serde_json::from_value(json).expect("deserialize");
            assert_eq!(back, classes, "{classes:?}");
        }
    }

    /// Each variant of a core enum whose word a line or an answer carries crosses the wire as the
    /// word its row spells, and reads back and displays as it. An enum's rows are as many as its
    /// `ALL` and in its order, so a variant added to it fails to compile here until its row is
    /// written.
    #[test]
    fn a_variant_crosses_the_wire_as_its_word() {
        fn assert_words<W, const N: usize>(rows: [(W, &str); N], all: [W; N])
        where
            W: Copy
                + std::fmt::Debug
                + std::fmt::Display
                + Eq
                + serde::Serialize
                + serde::de::DeserializeOwned,
        {
            for ((variant, word), listed) in rows.into_iter().zip(all) {
                assert_eq!(variant, listed, "{variant:?}");
                assert_eq!(serde_json::to_value(variant).expect("serialize"), word, "{variant:?}");
                assert_eq!(serde_json::from_value::<W>(word.into()).expect("deserialize"), variant);
                assert_eq!(variant.to_string(), word, "{variant:?}");
            }
        }
        assert_words(
            [
                (Departure::Removed, "removed"),
                (Departure::Renamed, "renamed"),
                (Departure::Revoked, "revoked"),
            ],
            Departure::ALL,
        );
        assert_words(
            [
                (ReapTrigger::Immediate, "immediate"),
                (ReapTrigger::DeferredFromBurst, "deferred_from_burst"),
            ],
            ReapTrigger::ALL,
        );
        assert_words(
            [
                (ResourceKind::File, "file"),
                (ResourceKind::Dir, "dir"),
                (ResourceKind::Unknown, "unknown"),
            ],
            ResourceKind::ALL,
        );
        assert_words(
            [(UnwatchableKind::Symlink, "symlink"), (UnwatchableKind::Special, "special")],
            UnwatchableKind::ALL,
        );
        assert_words(
            [(MintEntry::Enumerated, "enumerated"), (MintEntry::Appeared, "appeared")],
            MintEntry::ALL,
        );
        assert_words(
            [
                (DescentEntry::Attach, "attach"),
                (DescentEntry::Loss, "loss"),
                (DescentEntry::Park, "park"),
            ],
            DescentEntry::ALL,
        );
        assert_words(
            [
                (DescentWitness::Unobserved, "unobserved"),
                (DescentWitness::Absent, "absent"),
                (DescentWitness::Appeared, "appeared"),
            ],
            DescentWitness::ALL,
        );
        assert_words(
            [
                (ClaimKind::Anchor, "anchor"),
                (ClaimKind::WatchRootParent, "watch_root_parent"),
                (ClaimKind::DescentPrefix, "descent_prefix"),
            ],
            ClaimKind::ALL,
        );
        assert_words(
            [
                (SpliceFailureCause::TargetOutsideAnchorSubtree, "target_outside_anchor_subtree"),
                (SpliceFailureCause::SlotReapedMidGraft, "slot_reaped_mid_graft"),
                (SpliceFailureCause::IntermediateUncovered, "intermediate_uncovered"),
            ],
            SpliceFailureCause::ALL,
        );
        assert_words(
            [
                (DetachReason::ConfigDiffRemoved, "config_diff_removed"),
                (DetachReason::ConfigDiffIdentityChanged, "config_diff_identity_changed"),
                (DetachReason::IpcDisabled, "ipc_disabled"),
                (DetachReason::MatchVanished, "match_vanished"),
                (DetachReason::TemplateDetached, "template_detached"),
            ],
            DetachReason::ALL,
        );
        assert_words(
            [
                (BurstHelper::StartSeedBurst, "start_seed_burst"),
                (BurstHelper::StartStandardBurst, "start_standard_burst"),
                (BurstHelper::Note, "note"),
                (BurstHelper::ReseedBurst, "reseed_burst"),
                (BurstHelper::TransitionToBatching, "transition_to_batching"),
                (BurstHelper::TransitionToVerifying, "transition_to_verifying"),
                (BurstHelper::TransitionToDraining, "transition_to_draining"),
                (BurstHelper::TransitionToAwaiting, "transition_to_awaiting"),
                (BurstHelper::TransitionToRebasing, "transition_to_rebasing"),
            ],
            BurstHelper::ALL,
        );
        assert_words(
            [
                (ProfileStateDiscriminant::Idle, "idle"),
                (ProfileStateDiscriminant::Parked, "parked"),
                (ProfileStateDiscriminant::Pending, "pending"),
                (ProfileStateDiscriminant::ActivePreFire, "active_pre_fire"),
                (ProfileStateDiscriminant::ActivePostFire, "active_post_fire"),
            ],
            ProfileStateDiscriminant::ALL,
        );
        assert_words(
            [
                (StateLabel::Idle, "idle"),
                (StateLabel::Parked, "parked"),
                (StateLabel::Pending, "pending"),
                (StateLabel::Batching, "batching"),
                (StateLabel::Verifying, "verifying"),
                (StateLabel::Draining, "draining"),
                (StateLabel::Awaiting, "awaiting"),
                (StateLabel::Rebasing, "rebasing"),
            ],
            StateLabel::ALL,
        );
        assert_words(
            [
                (EffectScope::SubtreeRoot, "subtree_root"),
                (EffectScope::PerStableFile, "per_stable_file"),
            ],
            EffectScope::ALL,
        );
        assert_words(
            [(WindowTrigger::Event, "event"), (WindowTrigger::Surprise, "surprise")],
            WindowTrigger::ALL,
        );
        assert_words(
            [
                (AbsorbMode::ConsumeOnFirst, "consume_on_first"),
                (AbsorbMode::PersistUntil, "persist_until"),
            ],
            AbsorbMode::ALL,
        );
    }

    /// So many are counted, and the first three named: the rest are counted unnamed.
    #[test]
    fn some_names_the_first_three_of_what_it_counts() {
        let five = WireSome::new(1..=5, |n: u32| n * 10);
        assert_eq!(five, WireSome { count: 5, first: vec![10, 20, 30] });
        assert_eq!(five.unnamed(), 2);
        assert_eq!(WireSome::new(1..=2, |n: u32| n).unnamed(), 0);
    }

    /// Drift guard for the wire enums whose words no core enum carries — the same invariant as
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
        for &variant in variants {
            let json = serde_json::to_string(&variant).expect("serialize");
            let stripped = json
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .expect("JSON form is a bare quoted token");
            assert_eq!(
                stripped,
                as_str(variant),
                "JSON form ({json}) must equal as_str() for {variant:?}"
            );
            assert_eq!(
                variant.to_string(),
                as_str(variant),
                "Display must write as_str() for {variant:?}"
            );
            let back: E = serde_json::from_str(&json).expect("deserialize wire form");
            assert_eq!(back, variant);
        }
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

    /// Each line of the stream says the tag its body's table spells, and the lines' tags, a variant's
    /// rows together and counted once, are [`LineBody::tags`] in its order: a variant with no row
    /// fails here, and so does a row apart from its variant's.
    #[test]
    fn the_pinned_lines_say_every_tag_in_the_tables_order() {
        let mut tags: Vec<&str> = stream_lines()
            .into_iter()
            .map(|(row, _)| {
                let line: WireLine = row.to_string().parse().expect("the line parses");
                assert_eq!(row["diag"], line.body().tag(), "{row}");
                line.body().tag()
            })
            .collect();
        tags.dedup();
        assert_eq!(tags, LineBody::tags().collect::<Vec<_>>());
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
        let mut known: Vec<&str> = LineBody::tags().collect();
        known.sort_unstable();
        assert_eq!(tags, known);
    }
}
