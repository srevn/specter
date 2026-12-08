//! Operator IPC protocol — wire-side request shape, response carriers, wire-id newtype, and the
//! [`WireErrorCode`] closed-vocabulary enum.
//!
//! # Single-type request shape
//!
//! ```text
//!                        ┌─ JSON line ─┐
//! client ──write──> [WireRequest] ────────> driver (parses + dispatches inline)
//! ```
//!
//! [`WireRequest`] is the only request type the daemon ever sees: the mio-reactor driver reads bytes
//! off each per-conn stream, parses one `WireRequest` per line, and dispatches inline on the same
//! thread — no channel envelope, no per-request reply channel, no per-conn worker thread.
//!
//! Deserialize-only: operators address by name, not by id, so the daemon refuses to admit `WireId`
//! values from clients.
//!
//! # Response shape
//!
//! [`ResponsePayload`] is internally tagged on `kind`; every variant flattens into a single JSON
//! object keyed by `kind`, symmetric with [`super::wire::WireDiagnostic`]'s `diag` tag. Operators
//! filter the entire wire surface with one `jq` pattern.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. The driver IPC drain, projection helpers, and client verbs consume
//! each type at its own point of use.

use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use specter_core::{ProfileId, ResourceId, SubId};

use super::framing::InfallibleSerialize;
use super::wire::{
    WireAbsorbWindow, WireBurst, WireClassSet, WireEffectScope, WireHolder, WireLastRun,
    WireMintedAbsorbing, WirePath, WirePathScope, WireReactionKind, WireReloadTrigger, WireSome,
    WireStateLabel, WireTime, WireUnwatchableKind, WireUnwatchedEntries,
};
use std::num::NonZeroU32;

/// Operator-facing wire request — the shape the daemon parses from the socket and the client
/// constructs at write time.
///
/// The type carries name-only addressing by construction: no variant holds a [`WireId`] field, so
/// clients cannot round-trip a slotmap key whose generation has since expired engine-side (a fresh
/// disable/enable would reuse the slot index and the cached id would silently resolve to a different
/// Sub). The structural floor lives in the field shapes, not in a missing `Serialize` impl — both
/// directions of the wire round-trip the same JSON object.
///
/// Tagged internally on `op`; both the tag value and the field names use `snake_case` so the wire
/// form matches the operator vocabulary (`{"op":"status"}`, `{"op":"show","name":"foo"}`).
///
/// Unknown-field strictness lives at the wire boundary, not on the type:
/// [`crate::ipc::framing::parse_strict`] round-trip-validates every incoming request line so a typoed
/// JSON (`{"op":"subscribe","names":"build"}`) reaches the handler as [`WireErrorCode::Malformed`]
/// rather than silently dropping the typo'd field. The boundary discipline applies uniformly to
/// `WireRequest` (daemon read) and [`ResponsePayload`] (client read); `WireDiagnostic` is
/// deliberately exempt — streamed diagnostics stay forward-compatible with older `tail`/`wait`
/// clients.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum WireRequest {
    Status,
    List,
    Show {
        name: CompactString,
    },
    Disable {
        name: CompactString,
    },
    Enable {
        name: CompactString,
    },
    /// Arm an `absorb` window on each Profile the named watch fires on — its own, or each one a
    /// dynamic watch's template minted onto — folding the next fireable burst there into the baseline
    /// instead of firing (the signal that an expected replication is absorbed). `name` resolves to
    /// the watch's Sub driver-side; the wire carries no id, same name-only addressing as every other
    /// verb. `duration_ms` is the window length: `None` ⇒ the engine's default (one `settle`
    /// interval, consume-on-first); `Some(ms)` ⇒ a time-boxed window. The wire has no `Duration`
    /// type, so the duration rides as a scalar millisecond count (matching [`WireTime`]'s
    /// hand-rolled-scalar discipline); the driver rebuilds the `Duration` — and clamps it — before
    /// lifting `Input::ArmAbsorb`.
    Absorb {
        name: CompactString,
        #[serde(default)]
        duration_ms: Option<u64>,
    },
    Reload,
    /// Subscribe to the diagnostic stream. `name` is optional — `None` is an unfiltered tail;
    /// `Some(n)` scopes the subscription to the watch `n` names: the lines about its Sub, and about
    /// each Sub it minted. Resolving the name in the Subscribe handler collapses the historical
    /// resolve-then-subscribe race window for the `wait` verb.
    Subscribe {
        #[serde(default)]
        name: Option<CompactString>,
    },
}

/// Operator-facing response.
///
/// Internally tagged on `kind`, `snake_case`. Every variant serializes as a flat JSON object —
/// newtype-around-struct variants (`Status`, `List`, `Show`) inline their carrier's fields next to
/// `"kind"`; struct variants (`SubscribeAck`, `Err`) carry their own fields; unit variants (`Ok`)
/// carry only the tag.
///
/// `Deserialize` is symmetric with `Serialize` so client code can parse responses back from the wire
/// — every variant payload carries `Deserialize`. The wire schema is one canonical shape; the same
/// JSON object the daemon writes is what the client reads.
///
/// Unknown-field strictness on the client side lives at the wire boundary via
/// [`crate::ipc::framing::parse_strict`] — a future daemon field this client doesn't know about
/// reaches the verb handler as a parse error rather than silently dropping the value. Symmetric with
/// the daemon-side request gate (see [`WireRequest`]'s rustdoc).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ResponsePayload {
    Ok,
    Status(StatusResponse),
    List(ListResponse),
    Show(ShowResponse),
    /// Ack for a Subscribe; `sub` carries the resolved [`WireId`] when the request named a Sub,
    /// `None` for the unfiltered tail.
    SubscribeAck {
        sub: Option<WireId>,
    },
    /// Structured error: `code` is a closed-set [`WireErrorCode`] vocabulary the daemon emits —
    /// clients branch on it. `error` is the human-readable amplification.
    Err {
        code: WireErrorCode,
        error: String,
    },
}

/// Closed-set error vocabulary for [`ResponsePayload::Err::code`].
///
/// Every variant is a unit value; `#[serde(rename_all = "snake_case")]` makes the wire form a bare
/// quoted token (`"unknown_sub"`, `"already_subscribed"`, …) symmetric with the rest of the
/// wire-projection layer's discipline ([`WireFsEvent`](super::wire), [`WireStateLabel`](super::wire),
/// etc.). Serialize and Deserialize validate the same finite set, so a client receiving a
/// daemon-emitted error parses into the same typed variant the daemon constructed — no host type
/// behind the field, no separate adapter, no `Cow`.
///
/// [`Display`](std::fmt::Display) writes the exact wire form via [`Self::as_str`], so the client
/// renderer (`eprintln!("specter <verb>: {code}: {error}")`) emits the wire token verbatim.
///
/// The vocabulary is intentionally closed (no `#[serde(other)]` fallback): a client that hits a
/// daemon emitting a code it doesn't understand surfaces the failure loudly through the verb's
/// catch-all arm (`unexpected response: ...`), rather than silently parsing a future code into an
/// opaque sink. Request/response carriers favor strictness; diagnostic fan-out favors forgiveness.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireErrorCode {
    /// The verb named no Sub the engine holds: `absorb`, `disable` and a named subscribe resolve
    /// through the engine alone, so a disabled watch answers it too — save to `disable`, which
    /// answers [`Self::NotDisabled`] for a watch disabled at runtime.
    UnknownSub,
    /// `disable` or `absorb` named a Sub a dynamic watch minted, which neither verb addresses: its
    /// template's next pass would mint it again. The verbs take the dynamic watch's own name.
    /// `enable` never returns it — a minted name is never disabled.
    MintedSubNoOp,
    /// `enable` / `disable` precondition: the targeted Sub is not in the state the verb expects
    /// (`enable` against a Sub that is not runtime-disabled, or `disable` against one already
    /// disabled).
    NotDisabled,
    /// `enable` cleared the runtime override but the Sub is also TOML-disabled (or absent from the
    /// file entirely) — the daemon cannot re-attach until the operator edits the config and reloads.
    TomlDisabled,
    /// `reload` found a config the daemon refuses — unreadable, not TOML, or invalid — and runs on
    /// the one it holds. `error` is the loader's message, as the log says it.
    ReloadRefused,
    /// The daemon cannot take the connection: its cap of concurrent operator clients is reached, or
    /// it has no descriptor free.
    Busy,
    /// Daemon refused a response whose serialized bytes would exceed the per-conn write-queue accept
    /// cap. Symmetric with [`Self::Busy`]: both are cap-class failures, both close the conn after
    /// the structured Err line flushes, both let operator scripts branch on a single
    /// closed-vocabulary token rather than parsing an `UnexpectedEof`.
    ///
    /// Emitted by [`crate::driver::Hub::enqueue_response`]'s Refused arm; the structured line is
    /// queued into the per-conn reserve (sized so the Err always fits regardless of queue state)
    /// and `close_after_flush` is armed by the upstream `push_response`. The `error` field carries
    /// the byte counts as `response of N bytes exceeds per-conn cap of M bytes`, renderable verbatim
    /// by the operator client.
    ResponseTooBig,
    /// Request line failed JSON parse, or carries an unknown `op`.
    Malformed,
    /// `Subscribe` invoked on a conn that already flipped to subscriber role. Subscribe is one-shot
    /// per conn — a repeat call would silently overwrite the prior `name` filter and drop any pending
    /// back-pressure accounting. The handler refuses with this structured error so the operator sees
    /// a deterministic failure instead of an invisible state mutation.
    ///
    /// The wire vocabulary is pinned by `tests::wire_error_code_round_trips_every_variant`; the
    /// handler-side gate that reaches this variant lives on [`crate::driver::EngineDriver`]'s
    /// Subscribe arm.
    AlreadySubscribed,
    /// Daemon is winding down — mutating verbs (`Reload`, `Disable`, `Enable`, `Absorb`) refused.
    /// The gate fires iff `EngineDriver::first_termination.is_some()` — the operator pulsed SIGINT
    /// / SIGTERM and the actuator is in the middle of its SIGTERM → grace → SIGKILL → reap-drain
    /// pipeline. Read-only verbs (`Status`, `List`, `Show`, `Subscribe`) continue working so
    /// operators can observe in-flight shutdown via `specter tail`; the engine still emits
    /// diagnostics during shutdown (late effect completions, a rebase that could not read, etc.).
    ///
    /// Operator-script branch: a `code == "shutting_down"` Err surfaces "daemon is going away; don't
    /// retry against this PID"; the operator can re-issue the verb against the next boot. Subscribe
    /// stays accessible because its mutation is bin-local — flipping `conn.role` doesn't touch engine
    /// state and is safe to enact during shutdown.
    ShuttingDown,
}

impl WireErrorCode {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive, so
    /// `tests::wire_error_code_round_trips_every_variant` can never silently skip a code.
    const ALL: [Self; 10] = [
        Self::UnknownSub,
        Self::MintedSubNoOp,
        Self::NotDisabled,
        Self::TomlDisabled,
        Self::ReloadRefused,
        Self::Busy,
        Self::ResponseTooBig,
        Self::Malformed,
        Self::AlreadySubscribed,
        Self::ShuttingDown,
    ];

    /// Wire-form token for this variant — the same `code` field value the JSON shape carries. Mirrors
    /// the `#[serde(rename_all = "snake_case")]` projection exactly.
    ///
    /// Exhaustive `match` — a new variant without a paired arm fails to compile, keeping the wire
    /// vocabulary single-source against `tests::wire_error_code_round_trips_every_variant`'s
    /// JSON-form pin.
    ///
    /// Takes `self` by value: the enum is `Copy` and a single byte wide, so the by-value form is a
    /// register-passing convention rather than the indirection a `&self` borrow would imply.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownSub => "unknown_sub",
            Self::MintedSubNoOp => "minted_sub_no_op",
            Self::NotDisabled => "not_disabled",
            Self::TomlDisabled => "toml_disabled",
            Self::ReloadRefused => "reload_refused",
            Self::Busy => "busy",
            Self::ResponseTooBig => "response_too_big",
            Self::Malformed => "malformed",
            Self::AlreadySubscribed => "already_subscribed",
            Self::ShuttingDown => "shutting_down",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(variant: WireErrorCode) -> WireErrorCode {
        match variant {
            WireErrorCode::UnknownSub => WireErrorCode::ALL[0],
            WireErrorCode::MintedSubNoOp => WireErrorCode::ALL[1],
            WireErrorCode::NotDisabled => WireErrorCode::ALL[2],
            WireErrorCode::TomlDisabled => WireErrorCode::ALL[3],
            WireErrorCode::ReloadRefused => WireErrorCode::ALL[4],
            WireErrorCode::Busy => WireErrorCode::ALL[5],
            WireErrorCode::ResponseTooBig => WireErrorCode::ALL[6],
            WireErrorCode::Malformed => WireErrorCode::ALL[7],
            WireErrorCode::AlreadySubscribed => WireErrorCode::ALL[8],
            WireErrorCode::ShuttingDown => WireErrorCode::ALL[9],
        }
    }
    const _: fn(WireErrorCode) -> WireErrorCode = all_complete;
};

impl std::fmt::Display for WireErrorCode {
    /// Operator-visible rendering — writes the `snake_case` wire token verbatim via [`Self::as_str`].
    /// The client's `eprintln!("specter <verb>: {code}: {error}")` reaches here, so the human view
    /// and the JSON form share one source of truth.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable wire-side projection of a `specter-core` slotmap key: the number the key is known by
/// outside the engine ([`SubId::as_u64`]), which its `Display` prints on every log line.
///
/// One-way only: every [`From`] impl is *into* `WireId`. There is no `From<u64>` for the four core
/// key types because the daemon must not admit a [`WireId`] from a client: see [`WireRequest`].
///
/// `#[serde(transparent)]` collapses the JSON form to a bare integer (`42`), not a wrapped object
/// (`{"WireId":42}`).
///
/// `Deserialize` rounds out the wire shape so a client-side response carrier (`StatusResponse`, etc.)
/// parses the embedded ids back into `WireId` newtypes. The asymmetry around `From<SubId>` etc.
/// (one-way projections) is preserved: `Deserialize` is the wire shape, the `From` impls are the
/// engine-side projection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub(crate) struct WireId(pub(crate) u64);

impl From<SubId> for WireId {
    fn from(sub: SubId) -> Self {
        Self(sub.as_u64())
    }
}

impl From<ProfileId> for WireId {
    fn from(profile: ProfileId) -> Self {
        Self(profile.as_u64())
    }
}

impl From<ResourceId> for WireId {
    fn from(resource: ResourceId) -> Self {
        Self(resource.as_u64())
    }
}

/// Why an operator-declared Sub is currently not in the engine registry. Surfaced on
/// [`ListRow::disabled`] and [`ShowResponse::Disabled::source`] so operators distinguish "I disabled
/// this via IPC and haven't re-enabled" from "the TOML has `enabled = false`".
///
/// Lives in this module rather than alongside the other wire projections because the discrimination
/// is bin-local: there is no `specter-core` analogue to project from.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DisabledSource {
    /// Operator ran `specter disable <name>` via IPC and has not yet run `enable`. Cleared by
    /// `enable`, or implicitly by the TOML `[[watch]]` entry leaving the file entirely.
    Runtime,
    /// `[[watch]]` entry carries `enabled = false`. Cleared by the operator editing the config and
    /// triggering a reload.
    Toml,
}

impl DisabledSource {
    /// Every variant — the round-trip witness source; the tripwire below keeps it exhaustive.
    const ALL: [Self; 2] = [Self::Runtime, Self::Toml];

    /// Wire-form token — mirrors the `snake_case` serde rename. Surfaces in `list -o human`'s
    /// `DISABLED` column and `show -o human`'s disabled-arm parenthetical via its
    /// [`Display`](std::fmt::Display) impl; the renderer paths reach the wire form through `{}` with
    /// no intermediate helper.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Toml => "toml",
        }
    }
}

// `ALL`-completeness tripwire: a new variant's arm overruns the fixed-size `ALL` (a compile error)
// until `ALL` lists it. Defined, never called — the body's out-of-bounds index is checked anyway.
const _: () = {
    const fn all_complete(variant: DisabledSource) -> DisabledSource {
        match variant {
            DisabledSource::Runtime => DisabledSource::ALL[0],
            DisabledSource::Toml => DisabledSource::ALL[1],
        }
    }
    const _: fn(DisabledSource) -> DisabledSource = all_complete;
};

impl std::fmt::Display for DisabledSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Daemon-wide status snapshot. Surfaced by `specter status` — uptime, reload bookkeeping, Sub /
/// Profile / discovery counts, and the canonical paths the daemon is currently bound to.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct StatusResponse {
    /// Seconds since daemon boot — `DriverState.start_instant.elapsed()`.
    pub(crate) uptime_secs: u64,
    /// Wall-clock of daemon boot — sampled in the same constructor as `start_instant` so the two
    /// anchors agree.
    pub(crate) start_wall: WireTime,
    /// Cumulative successful reloads (SIGHUP + auto-reload + IPC).
    pub(crate) reload_count: u64,
    /// Most-recent reload — wall-clock + attribution as one observable. `None` before the first one
    /// fires. Flattens on the wire so the JSON form carries `last_reload_at` and `last_reload_via`
    /// directly alongside the other fields on the `Some` side; both keys are omitted entirely when
    /// `None`. Mirrors the source-side `Option<crate::driver::state::LastReload>`.
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reload: Option<WireLastReload>,
    /// `engine.subs().len()` — every currently-attached Sub.
    pub(crate) sub_total: usize,
    /// `config.disabled_names().0.len()` — TOML-disabled rows (`enabled = false`).
    pub(crate) sub_disabled_toml: usize,
    /// Operator-runtime-disabled Subs (`disabled_runtime.len()`).
    pub(crate) sub_disabled_runtime: usize,
    /// `engine.profiles().active_count()` — Profiles at work: a burst in flight, or a pending
    /// descent.
    pub(crate) profile_active: usize,
    /// Count of templates — the operator's "how many dynamic watches are live" view.
    pub(crate) discovery_active: usize,
    /// The kernel watches the watcher holds ([`specter_sensor::FsWatcher::count`]).
    pub(crate) kernel_watch_held: usize,
    /// The most kernel watches the watcher keeps to; `None` where it keeps no share.
    pub(crate) kernel_watch_share: Option<usize>,
    /// Currently-loaded config's source path. Every code path through `App::run` resolves one; a
    /// future stdin-TOML / ephemeral-config mode would widen this to `Option<WirePath>` honestly.
    pub(crate) config_path: WirePath,
    /// UNIX-socket path the IPC server is bound to.
    pub(crate) socket_path: WirePath,
}

/// Most-recent successful reload as one wire observable — wall-clock at the reload-record call site
/// plus the attribution enum that drove it. Mirrors `crate::driver::state::LastReload` on the wire;
/// the JSON form stays flat (the two inner fields inline directly alongside [`StatusResponse`]'s
/// siblings via `#[serde(flatten)]`) so operator scripts that parsed `status.last_reload_at` /
/// `status.last_reload_via` continue to read the same byte shape on the `Some` side. The `None` side
/// omits both keys entirely — the type-driven encoding of "never reloaded yet."
///
/// Field renames keep the Rust ergonomics (`last_reload.at`, `last_reload.via`) without touching
/// the JSON contract — see [`Self::at`] and [`Self::via`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastReload {
    /// Wall-clock of the most recent successful reload. Serializes as `last_reload_at` on the wire
    /// so the JSON form lines up with the flattened [`StatusResponse`] keys on the `Some` side.
    #[serde(rename = "last_reload_at")]
    pub(crate) at: WireTime,
    /// Trigger of the most recent successful reload. Serializes as `last_reload_via` on the wire so
    /// the JSON form lines up with the flattened [`StatusResponse`] keys on the `Some` side. Typed
    /// enum (not `&'static str`) so a future variant on [`super::wire::WireReloadTrigger`] is a
    /// compile error at the declaration site, in the same shape as the rest of the wire projection
    /// layer.
    #[serde(rename = "last_reload_via")]
    pub(crate) via: WireReloadTrigger,
}

/// `specter list` response — every attached Sub, each match of a dynamic watch under its
/// `<template_name>@<matched_path>` among them, and every runtime- and TOML-disabled watch: one row
/// per name, alphabetically.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ListResponse {
    pub(crate) rows: Vec<ListRow>,
}

/// One row in [`ListResponse`]. Fields scoped per row type:
///
/// - Attached `spawn` rows fill every field; `disabled` is `None`.
/// - Attached `mint` rows (discovery templates) carry `None` fire stats — a template mints Subs and
///   never fires an Effect, so there is no history to report; the `reaction` discriminator attributes
///   the n/a.
/// - Runtime-disabled rows fill `name` + `disabled = Some(Runtime)`; engine-derived fields are `None`
///   (the Sub is not in `engine.subs()`, so the Profile / state / anchor / counters do not exist).
/// - TOML-disabled rows fill `name` + `disabled = Some(Toml)`; same reason.
///
/// `Option<u64>` on the counter columns over plain `u64 = 0` for missing rows makes "field doesn't
/// apply" structural — JSON-schema generators distinguish "never fired" (`Some(0)`) from "cannot
/// fire" / "not attached" (`None`, split by `reaction` / `disabled`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ListRow {
    /// Operator-facing name. Static Subs: `[[watch]].name`. Minted Subs:
    /// `<template_name>@<matched_path>`.
    pub(crate) name: String,
    /// Eight-phase operator-display state. `None` for non-attached rows.
    pub(crate) state: Option<WireStateLabel>,
    /// Anchor path. `None` for non-attached rows (no Profile, no resource).
    pub(crate) anchor: Option<WirePath>,
    /// Wall-clock projection of the Sub's last Effect emission. `None` for never-fired Subs, `mint`
    /// rows, and non-attached rows.
    pub(crate) last_fired_at: Option<WireTime>,
    /// How the Sub's last run ended, and when. `None` before a first run has ended, for `mint` rows,
    /// and for non-attached rows.
    pub(crate) last_run: Option<WireLastRun>,
    /// Cumulative Effect emissions. `None` for `mint` rows and non-attached rows.
    pub(crate) fire_count: Option<u64>,
    /// Cumulative bursts that woke and owed no run, the view equal to the baseline — the Profile's,
    /// shared by each Sub on it. `None` for `mint` rows and non-attached rows.
    pub(crate) dedup_suppressed_count: Option<u64>,
    /// `Sub::settle().as_millis()` — the per-Sub debounce: the one the operator declared, or on a
    /// `mint` row the discovery walk's. A Profile's windows open for the least over its Subs. `None`
    /// for non-attached rows.
    pub(crate) settle_ms: Option<u64>,
    /// Which reaction kind this row's Sub carries — `spawn` (fires a program) or `mint` (a discovery
    /// template; its row's fire-stat `None`s are structural, not "never fired"). `None` for
    /// non-attached rows.
    pub(crate) reaction: Option<WireReactionKind>,
    /// Disable-source discriminator. `None` for attached rows.
    pub(crate) disabled: Option<DisabledSource>,
    /// `SubId` projection. `None` for non-attached rows.
    pub(crate) sub: Option<WireId>,
    /// `ProfileId` projection of the Sub's hosting Profile. `None` for non-attached rows.
    pub(crate) profile: Option<WireId>,
    /// `Sub::minted_by()` projection — `Some(_)` iff a template minted the Sub, `None` for
    /// operator-declared Subs (templates included) and for non-attached rows.
    pub(crate) minted_by: Option<WireId>,
}

/// `specter show <name>` response — internally tagged on `status` so the three operator outcomes
/// (Active / Disabled / Unknown) carry their own field set without an outer envelope.
///
/// The outer envelope is [`ResponsePayload::Show`], which tags on `kind`; the inner `status` tag
/// flattens alongside. Both tags appear in the same JSON object (`{"kind":"show","status":"active",
/// "name":"foo",…}`) — they do not collide, and the operator can dispatch on either independently.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum ShowResponse {
    /// Sub is in `engine.subs()` — the full [`SubDetails`] block, boxed: it outweighs the other two
    /// arms many times over.
    Active(Box<SubDetails>),
    /// Sub is operator-declared but not attached. `source` says why.
    Disabled { name: String, source: DisabledSource },
    /// Sub is not operator-declared at all (no `[[watch]]`, no runtime disable record).
    Unknown { name: String },
}

/// [`WireRequest`] is structurally infallible to serialize: every variant carries only plain-data
/// fields ([`CompactString`] / unit), every derived `Serialize` walks through `serialize_str` /
/// `serialize_unit` against in-memory values, and no field uses a `serialize_with` adapter that could
/// fail. Marks the client-side request path ([`crate::ipc::client::connect::write_request`]) safe
/// for the `Vec<u8>`-returning wrapper without an `.expect`-at-a-distance.
impl InfallibleSerialize for WireRequest {}

/// [`ResponsePayload`] is structurally infallible to serialize: the variant payloads are plain-data
/// structs ([`StatusResponse`], [`ListResponse`], [`ShowResponse`], [`SubDetails`]) whose fields
/// are primitives, [`String`], [`Option`], [`Vec`], [`WireId`], [`WireTime`] (manual `serialize_str`
/// over an invariant-by-construction RFC-3339 token), [`WirePath`] (transparent `String`),
/// [`WireClassSet`] (manual `collect_seq` over static words), or other `Wire*` enums and structs
/// built from them (closed-set derives). [`SubDetails`]'s flattened [`WireReaction`] and
/// [`WireState`] keep the property: internally-tagged serialization can fail only for variant
/// payloads that cannot carry an inline tag (newtype/tuple variants), and every variant of theirs,
/// as of the [`WirePathScope`] inside a state, is a struct or a unit. Marks the daemon-side response
/// paths ([`crate::driver::Hub::enqueue_response`] + [`crate::driver::Hub::drain_accept`]'s
/// best-effort Busy write to a refused client) safe for the wrapper.
impl InfallibleSerialize for ResponsePayload {}

/// `specter show <name>` detail block for an attached Sub.
///
/// The per-reaction payload (`scope` / `program` / fire and absorb stats, or the mint knobs and the
/// matches' windows) lives on the flattened [`WireReaction`], internally tagged `reaction` — a third
/// inline tag alongside `kind` and `status`, same one-flat-object discipline. The top-level fields
/// are exactly the ones that hold for *any* attached Sub.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct SubDetails {
    /// Operator-facing name.
    pub(crate) name: String,
    /// `SubId` projection.
    pub(crate) sub: WireId,
    /// Hosting `ProfileId` projection.
    pub(crate) profile: WireId,
    /// The state and what it waits for, flattened — see [`WireState`]. `None` signals an
    /// engine-invariant breach: the attached Sub's Profile is gone, as [`ListRow::state`] says it,
    /// or a path the state names resolves to none; the answer then holds no `state` key, where `list`
    /// says `null`. The IPC layer projects the breach rather than panicking the daemon out from under
    /// every concurrent operator session; its loudness lives engine-side (the `ProbeSlot` tripwire,
    /// the registries' `debug_assert!`).
    #[serde(flatten)]
    pub(crate) state: Option<WireState>,
    /// Anchor path (`engine.tree().path_of(profile.resource)`), held by the Profile however its
    /// anchor stands: a pending watch's resolves, as a lost one's does. `None` signals the breach a
    /// missing `state` does, as [`ListRow::anchor`] says it on `list` (`null`).
    pub(crate) anchor: Option<WirePath>,
    /// `Sub::settle().as_millis()` — this Sub's own debounce. On a `mint` row this is the discovery
    /// walk's debounce, distinct from the template knob `minted_settle_ms` the minted Subs inherit.
    pub(crate) settle_ms: u64,
    /// `Sub::minted_by()` projection — `Some(_)` iff a template minted the Sub, naming it apart from
    /// a declared Sub on the same anchor. Top-level rather than `spawn` payload: it is Sub identity,
    /// not reaction state.
    pub(crate) minted_by: Option<WireId>,
    /// Per-reaction payload, flattened — see [`WireReaction`].
    #[serde(flatten)]
    pub(crate) reaction: WireReaction,
}

/// A watch's state on `show`, and what it waits for — internally tagged `state` and flattened into
/// [`SubDetails`], so the label is a flat key, a token of [`WireStateLabel`] as on `list` (the
/// lockstep is pinned in this module's tests). A duration counts from the instant the answer was
/// made; the run and its count are the Profile's, every watch sharing its tree together.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum WireState {
    /// At rest: `left_unread` is what a read that could not be taken left, which the next change's
    /// burst reads.
    Idle { left_unread: Option<WirePathScope> },
    /// No anchor to watch: a change in `resumes_at`, its parent, resumes it (none at the root).
    Parked { resumes_at: Option<WirePath> },
    /// The anchor's path is not there yet: its next name, `awaits`, is not under `under`, or holds
    /// what no watch is put on (`unwatchable`).
    Pending { awaits: CompactString, under: WirePath, unwatchable: Option<WireUnwatchableKind> },
    /// Resting for its next read, due in `reads_in_ms`.
    Batching {
        #[serde(flatten)]
        burst: WireBurst,
        reads_in_ms: u64,
    },
    /// A read in flight for `read_ms`.
    Verifying {
        #[serde(flatten)]
        burst: WireBurst,
        read_ms: u64,
    },
    /// Settled, its run held back by the nested watches `held_by`.
    Draining {
        #[serde(flatten)]
        burst: WireBurst,
        held_by: WireSome<WireHolder>,
    },
    /// Its run's `commands`, `ended` of them answered.
    Awaiting { commands: NonZeroU32, ended: u32 },
    /// The read after its run, in flight for `read_ms`.
    Rebasing { read_ms: u64 },
}

/// Discriminant projection — the `show -o human` renderer paints the state through it, and the tag
/// tokens are [`WireStateLabel`]'s.
impl From<&WireState> for WireStateLabel {
    fn from(state: &WireState) -> Self {
        match state {
            WireState::Idle { .. } => Self::Idle,
            WireState::Parked { .. } => Self::Parked,
            WireState::Pending { .. } => Self::Pending,
            WireState::Batching { .. } => Self::Batching,
            WireState::Verifying { .. } => Self::Verifying,
            WireState::Draining { .. } => Self::Draining,
            WireState::Awaiting { .. } => Self::Awaiting,
            WireState::Rebasing { .. } => Self::Rebasing,
        }
    }
}

/// Per-reaction `show` payload — the wire projection of `specter_core::Reaction`, honest per variant:
/// a `spawn` row reports its own program, fire history and absorb window; a `mint` row (a template)
/// reports the knobs its minted Subs inherit, how many it holds and the absorb windows across them,
/// and carries no fire or fold stats of its own — a template fires attachments, never Effects, and
/// its own Profile, which reconciles, is never armed.
///
/// Internally tagged `reaction` and flattened into [`SubDetails`], so every payload key lands in
/// the same flat JSON object as the rest of the detail block. The `spawn` keys are bare (they
/// describe *this* Sub's reaction); every `mint` key carries the `minted_` prefix (they describe
/// the *minted* Subs) — the prefix keeps each key self-describing and keeps the template knob
/// `minted_settle_ms` from colliding with the top-level `settle_ms` in the flattened object. The
/// tag tokens are [`WireReactionKind`]'s vocabulary; the lockstep is pinned in this module's tests.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "reaction", rename_all = "snake_case")]
pub(crate) enum WireReaction {
    Spawn {
        /// `SpawnSpec.scope` projection.
        scope: WireEffectScope,
        /// The Profile's `max_settle`, shared by each Sub on it.
        max_settle_ms: u64,
        /// The Profile's mask: the classes of change that wake the watch.
        events: WireClassSet,
        /// What no kernel watch speaks for on the Profile's tree, shared by each Sub on it.
        unwatched: WireUnwatchedEntries,
        /// One line per `ActionProgram` instruction. Rendering rules live with the projection helper
        /// (`specter-bin`'s `ipc::project::program`); this field pins only the shape.
        program: Vec<String>,
        /// Wall-clock projection of the last Effect emission. `None` until the first fire.
        last_fired_at: Option<WireTime>,
        /// How the last run ended, and when. `None` until a first run has ended.
        last_run: Option<WireLastRun>,
        /// Cumulative fires — per-leaf for `PerStableFile`, per-burst for `SubtreeRoot`.
        fire_count: u64,
        /// Cumulative bursts that woke and owed no run, the view equal to the baseline — the
        /// Profile's, shared by each Sub on it.
        dedup_suppressed_count: u64,
        /// The Profile's armed `absorb` window, live-gated: `None` once its expiry has passed, though
        /// the engine's lazy expiry leaves it resident. Per Profile — every Sub on the Profile shares
        /// one window.
        absorb: Option<WireAbsorbWindow>,
        /// Folds the Profile has absorbed — the fold counterpart of `fire_count`, per Profile (a
        /// fold is), projected per Sub.
        absorb_count: u64,
    },
    Mint {
        /// Minted Subs' debounce — the template's `settle` knob (the `[[watch]].settle` the operator
        /// declared; the template's own debounce is the top-level `settle_ms`).
        minted_settle_ms: u64,
        /// Minted Subs' `max_settle`, from the identity each minted Profile is built from.
        minted_max_settle_ms: u64,
        /// Minted Subs' effect scope.
        minted_scope: WireEffectScope,
        /// Minted Subs' mask, from the same identity.
        minted_events: WireClassSet,
        /// Minted Subs' program, rendered like the `spawn` payload's `program`.
        minted_program: Vec<String>,
        /// The length of the template's minted set (`SubRegistry::minted`) at projection time.
        minted_live: usize,
        /// The live `absorb` windows across the matches; `None` while none is.
        minted_absorbing: Option<WireMintedAbsorbing>,
    },
}

/// Discriminant projection — the `show -o human` renderer's `reaction` line reads its token through
/// this, so the human vocabulary and the wire tag stay on [`WireReactionKind`]'s single source.
impl From<&WireReaction> for WireReactionKind {
    fn from(reaction: &WireReaction) -> Self {
        match reaction {
            WireReaction::Spawn { .. } => Self::Spawn,
            WireReaction::Mint { .. } => Self::Mint,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DisabledSource, ListResponse, ListRow, ResponsePayload, ShowResponse, StatusResponse,
        SubDetails, WireErrorCode, WireId, WireLastReload, WireReaction, WireRequest, WireState,
    };
    use crate::ipc::framing::parse_strict;
    use crate::ipc::wire::{
        WireAbsorbMode, WireAbsorbWindow, WireBurst, WireClassSet, WireEffectScope, WireFailures,
        WireHolder, WireLastRun, WireMintedAbsorbing, WirePath, WirePathScope, WireReactionKind,
        WireReloadTrigger, WireSome, WireStateLabel, WireTermination, WireTime,
        WireUnwatchableKind, WireUnwatchedEntries, WireWindowOpening, WireWindowTrigger,
    };
    use compact_str::CompactString;
    use serde::Deserialize;
    use slotmap::KeyData;
    use specter_core::{ClassSet, ProfileId, ResourceId, SubId};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    /// Every slotmap key family projects through `KeyData::as_ffi()` to the same canonical
    /// `WireId(u64)`. A regression in any `From` impl, or a future-added key family that grew an
    /// impl returning a different shape, fails here.
    ///
    /// The canonical value comes from `KeyData::as_ffi()` itself, not from the raw bits handed to
    /// `from_ffi`: `KeyData::from_ffi` normalizes the generation's high bit so a freshly minted key
    /// is non-default, so an arbitrary `u64 → from_ffi → as_ffi` round-trip is not guaranteed to
    /// preserve every bit.
    #[test]
    fn wire_id_round_trips_slotmap_as_ffi() {
        let raw: u64 = 0x1234_5678_9abc_def0;
        let canonical = KeyData::from_ffi(raw).as_ffi();
        assert_eq!(WireId::from(SubId::from(KeyData::from_ffi(raw))).0, canonical);
        assert_eq!(WireId::from(ProfileId::from(KeyData::from_ffi(raw))).0, canonical);
        assert_eq!(WireId::from(ResourceId::from(KeyData::from_ffi(raw))).0, canonical);
    }

    /// `WireRequest` deserializes the unit-shaped verbs, the name-bearing struct variants, and the
    /// absent-name form of Subscribe. `#[serde(default)]` on `Subscribe.name` is the load-bearing
    /// detail — missing field yields `None`, not parse failure.
    #[test]
    fn wire_request_parses_unit_and_struct_variants() {
        let parsed: WireRequest = serde_json::from_str(r#"{"op":"status"}"#).unwrap();
        assert!(matches!(parsed, WireRequest::Status));

        let parsed: WireRequest = serde_json::from_str(r#"{"op":"show","name":"foo"}"#).unwrap();
        match parsed {
            WireRequest::Show { name } => assert_eq!(name.as_str(), "foo"),
            other => panic!("expected Show, got {other:?}"),
        }

        let parsed: WireRequest = serde_json::from_str(r#"{"op":"subscribe"}"#).unwrap();
        match parsed {
            WireRequest::Subscribe { name } => assert_eq!(name, None),
            other => panic!("expected Subscribe(None), got {other:?}"),
        }

        let parsed: WireRequest =
            serde_json::from_str(r#"{"op":"subscribe","name":"foo"}"#).unwrap();
        match parsed {
            WireRequest::Subscribe { name } => {
                assert_eq!(name.as_deref(), Some("foo"));
            }
            other => panic!("expected Subscribe(Some), got {other:?}"),
        }
    }

    /// `WireRequest::Absorb` round-trips through serde with both the absent and present
    /// `duration_ms`. `#[serde(default)]` on `duration_ms` is the load-bearing detail — a bare
    /// `{"op":"absorb","name":"foo"}` parses with `duration_ms: None` (the engine's consume-on-first
    /// default), and an explicit `Some(n)` survives the serialize→deserialize cycle.
    #[test]
    fn wire_request_absorb_round_trips_optional_duration() {
        // Absent duration_ms ⇒ None (serde default).
        let parsed: WireRequest = serde_json::from_str(r#"{"op":"absorb","name":"foo"}"#).unwrap();
        match &parsed {
            WireRequest::Absorb { name, duration_ms } => {
                assert_eq!(name.as_str(), "foo");
                assert_eq!(*duration_ms, None, "omitted duration_ms ⇒ None");
            }
            other => panic!("expected Absorb, got {other:?}"),
        }
        let again = serde_json::to_string(&parsed).unwrap();
        let reparsed: WireRequest = serde_json::from_str(&again).unwrap();
        assert!(matches!(reparsed, WireRequest::Absorb { duration_ms: None, .. }));

        // Explicit duration_ms ⇒ Some(n), preserved across the cycle.
        let some = WireRequest::Absorb {
            name: CompactString::const_new("bar"),
            duration_ms: Some(30_000),
        };
        let json = serde_json::to_string(&some).unwrap();
        let back: WireRequest = serde_json::from_str(&json).unwrap();
        match back {
            WireRequest::Absorb { name, duration_ms } => {
                assert_eq!(name.as_str(), "bar");
                assert_eq!(duration_ms, Some(30_000));
            }
            other => panic!("expected Absorb, got {other:?}"),
        }
    }

    /// A typoed `op` is a parse failure — the wire surface refuses to silently match nothing. Catches
    /// operator typos (e.g. `sub_fire` for `status`) at the daemon boundary.
    #[test]
    fn wire_request_rejects_unknown_op() {
        assert!(serde_json::from_str::<WireRequest>(r#"{"op":"sub_fire"}"#).is_err());
        assert!(serde_json::from_str::<WireRequest>(r#"{"op":"STATUS"}"#).is_err());
        assert!(serde_json::from_str::<WireRequest>(r"{}").is_err());
    }

    /// `parse_strict` rejects a typoed payload field on a struct variant — the bug class the boundary
    /// gate exists to prevent. `{"op":"subscribe","names":"build"}` (note the trailing `s`) would
    /// silently parse with `name = None` under bare `serde_json::from_slice` and the daemon would
    /// subscribe unfiltered, ignoring the operator's intent. With the boundary gate the typo surfaces
    /// as an unknown-field rejection the [`crate::driver::ipc`] handler turns into
    /// [`WireErrorCode::Malformed`].
    ///
    /// Bare `from_slice` is exercised first to pin the bug shape (silent accept) the boundary gate
    /// fixes; the strict parse is the structural floor.
    #[test]
    fn parse_strict_rejects_typoed_payload_field_on_wire_request() {
        let bytes = br#"{"op":"subscribe","names":"build"}"#;
        // Baseline: bare serde silently accepts the typo, dropping `names`.
        let lenient: WireRequest = serde_json::from_slice(bytes).expect("bare parse succeeds");
        match lenient {
            WireRequest::Subscribe { name } => {
                assert_eq!(name, None, "bare parse silently drops the typoed `names` key");
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
        // Boundary: strict parse rejects.
        let error = parse_strict::<WireRequest>(bytes).expect_err("strict parse rejects typo");
        assert!(
            error.to_string().contains("unknown field `names`"),
            "rejection names the typoed field; got {error}",
        );
    }

    /// `parse_strict` rejects an unknown top-level field on a [`ResponsePayload`] — the daemon-bug
    /// class the client-side boundary gate ([`crate::ipc::client::connect::read_response`]) surfaces
    /// as [`std::io::ErrorKind::InvalidData`] rather than silently dropping the value. Symmetric
    /// protection with the daemon-side request gate.
    #[test]
    fn parse_strict_rejects_unknown_field_on_response_payload() {
        let bytes = br#"{"kind":"ok","stray":1}"#;
        let error =
            parse_strict::<ResponsePayload>(bytes).expect_err("strict parse rejects unknown");
        assert!(
            error.to_string().contains("unknown field `stray`"),
            "rejection names the unknown field; got {error}",
        );
    }

    /// `ResponsePayload`'s internal tag is the load-bearing wire commitment: every variant flattens
    /// into one JSON object keyed by `kind`. A retrofit to external tagging would change the
    /// operator-visible shape and fail this test.
    ///
    /// The Err arm exercises one [`WireErrorCode`] variant inline so the test's reach across
    /// [`ResponsePayload`] stays intact; every-variant coverage of the error-code vocabulary lives
    /// in [`wire_error_code_round_trips_every_variant`].
    #[test]
    fn response_payload_round_trips_internal_tag() {
        let ok = serde_json::to_string(&ResponsePayload::Ok).unwrap();
        assert_eq!(ok, r#"{"kind":"ok"}"#);

        let err = serde_json::to_string(&ResponsePayload::Err {
            code: WireErrorCode::UnknownSub,
            error: "no watch named foo".into(),
        })
        .unwrap();
        assert_eq!(err, r#"{"kind":"err","code":"unknown_sub","error":"no watch named foo"}"#);

        let round_trip: ResponsePayload = serde_json::from_str(&err).unwrap();
        match round_trip {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::UnknownSub);
                assert_eq!(error, "no watch named foo");
            }
            other => panic!("expected Err, got {other:?}"),
        }

        let ack = serde_json::to_string(&ResponsePayload::SubscribeAck { sub: None }).unwrap();
        assert_eq!(ack, r#"{"kind":"subscribe_ack","sub":null}"#);

        let ack_some =
            serde_json::to_string(&ResponsePayload::SubscribeAck { sub: Some(WireId(7)) }).unwrap();
        assert_eq!(ack_some, r#"{"kind":"subscribe_ack","sub":7}"#);

        let disabled = serde_json::to_string(&DisabledSource::Runtime).unwrap();
        assert_eq!(disabled, r#""runtime""#);
    }

    /// Every [`WireErrorCode`] variant projects to its `snake_case` wire token and round-trips
    /// identically through serde + [`WireErrorCode::as_str`] + [`std::fmt::Display`].
    ///
    /// One iteration pins three surfaces in lockstep: the JSON byte form clients parse, the
    /// `as_str()` table the daemon's Display reaches, and the renderer-visible `"specter <verb>:
    /// {code}: ..."` line. Coverage is `WireErrorCode::ALL`, kept exhaustive by its tripwire — a
    /// new variant fails that compile check until listed, and a renamed tag or drifted `as_str` arm
    /// fails this assert — so the round-trip needs no per-variant copy-paste pin.
    #[test]
    fn wire_error_code_round_trips_every_variant() {
        for &code in &WireErrorCode::ALL {
            let json = serde_json::to_string(&code).expect("serialize");
            let stripped = json
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .expect("JSON form is a bare quoted token");
            assert_eq!(
                stripped,
                code.as_str(),
                "JSON form ({json}) must equal as_str() ({}) for {code:?}",
                code.as_str(),
            );
            assert_eq!(code.to_string(), code.as_str(), "Display must write as_str() for {code:?}");
            let round_trip: WireErrorCode =
                serde_json::from_str(&json).expect("deserialize wire form");
            assert_eq!(round_trip, code);
        }

        // Spot-check the embedded shape: a `code` field deserialized from a daemon-emitted Err line
        // yields the matching variant.
        let err: ResponsePayload = serde_json::from_str(
            r#"{"kind":"err","code":"already_subscribed","error":"conn already in subscribe mode"}"#,
        )
        .unwrap();
        match err {
            ResponsePayload::Err { code, error } => {
                assert_eq!(code, WireErrorCode::AlreadySubscribed);
                assert_eq!(error, "conn already in subscribe mode");
            }
            other => panic!("expected Err(AlreadySubscribed), got {other:?}"),
        }
    }

    /// [`DisabledSource`] follows the same `as_str` ↔ serde-rename ↔ `Display` discipline as
    /// [`WireErrorCode`] — every variant projects to the wire token and round-trips identically.
    /// Mirrors the per-enum drift tests in [`super::super::wire::tests`].
    #[test]
    fn disabled_source_round_trips_every_variant() {
        for &source in &DisabledSource::ALL {
            let json = serde_json::to_string(&source).expect("serialize");
            let stripped = json
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .expect("JSON form is a bare quoted token");
            assert_eq!(stripped, source.as_str(), "JSON form must equal as_str()");
            assert_eq!(
                source.to_string(),
                source.as_str(),
                "Display must write as_str() for {source:?}"
            );
            let back: DisabledSource = serde_json::from_str(&json).expect("deserialize wire form");
            assert_eq!(back, source);
        }
    }

    /// `StatusResponse.last_reload` flattens onto the wire — `Some` inlines `last_reload_at` and
    /// `last_reload_via` next to the peer fields; `None` omits both keys entirely. No wrapper key
    /// (`last_reload`) ever appears in the JSON form, on either side. The wire shape is the lift's
    /// load-bearing contract: operator scripts that read `status.last_reload_at` /
    /// `status.last_reload_via` keep working unchanged on the `Some` side.
    #[test]
    fn status_response_flattens_last_reload_pair() {
        let with = sample_status(Some(WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(2)),
            via: WireReloadTrigger::Sighup,
        }));
        let json = serde_json::to_value(&with).expect("serialize");
        assert!(json.get("last_reload_at").is_some(), "Some inlines last_reload_at: {json}");
        assert!(json.get("last_reload_via").is_some(), "Some inlines last_reload_via: {json}");
        assert!(json.get("last_reload").is_none(), "no wrapper key appears: {json}");

        let without = sample_status(None);
        let json = serde_json::to_value(&without).expect("serialize");
        assert!(json.get("last_reload_at").is_none(), "None omits last_reload_at entirely: {json}");
        assert!(
            json.get("last_reload_via").is_none(),
            "None omits last_reload_via entirely: {json}",
        );
    }

    /// `StatusResponse` round-trips through serde with the flattened `last_reload` pair preserved
    /// on the `Some` side. The serialize-deserialize chain reaches the wire field renames (`at` ↔
    /// `last_reload_at`, `via` ↔ `last_reload_via`) in lockstep — a rename drift on either side fails
    /// this test rather than silently dropping the value.
    #[test]
    fn status_response_round_trips_last_reload_pair() {
        let original = sample_status(Some(WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(1)),
            via: WireReloadTrigger::Ipc,
        }));
        let json = serde_json::to_string(&original).expect("serialize");
        let parsed: StatusResponse = serde_json::from_str(&json).expect("deserialize");
        let last_reload = parsed.last_reload.as_ref().expect("Some on the round-trip side too");
        assert_eq!(last_reload.via, WireReloadTrigger::Ipc);
        assert_eq!(last_reload, original.last_reload.as_ref().expect("Some originally"));
    }

    /// A partial wire shape — one of the two `last_reload_*` keys present, the other absent — fails
    /// the strict boundary parse. The structural witness operates in two layers:
    ///
    /// 1. Bare [`serde_json::from_slice`] over the flattened `Option<WireLastReload>` silently
    ///    collapses partial input to `None`; serde's `flatten + default` machinery does not surface
    ///    the missing-sibling as a parse error.
    /// 2. [`parse_strict`] — the boundary every client response read routes through
    ///    ([`crate::ipc::client::connect::read_response`]) — catches the partial via its round-trip
    ///    walk: the parsed `StatusResponse` round-trips with the orphan key omitted, so the
    ///    original's `last_reload_at` (or `last_reload_via`) is reported as `unknown field` at the
    ///    boundary.
    ///
    /// The wire-side invariant therefore holds at the operator-facing surface even though the inner
    /// deserialize tolerates partial input — pinning both behaviors keeps the test honest about where
    /// the structural gate actually lives.
    #[test]
    fn status_response_partial_last_reload_shape_caught_at_boundary() {
        let at_only = partial_status_bytes("last_reload_via");
        let via_only = partial_status_bytes("last_reload_at");

        // Layer 1 — bare serde tolerates the partial shape by collapsing to `None`. The behavior is
        // a serde-flatten property, not a load-bearing wire invariant.
        let parsed: StatusResponse =
            serde_json::from_slice(&at_only).expect("bare serde tolerates partial flatten");
        assert!(parsed.last_reload.is_none(), "bare serde collapses partial flatten to None");

        // Layer 2 — `parse_strict` catches it. The boundary gate every client response read routes
        // through reports the orphan key as `unknown field` because the parsed `StatusResponse`
        // round-trips without it.
        let error = parse_strict::<StatusResponse>(&at_only)
            .expect_err("parse_strict catches partial last_reload_at");
        assert!(
            error.to_string().contains("last_reload_at"),
            "rejection names the orphan key; got {error}",
        );
        let error = parse_strict::<StatusResponse>(&via_only)
            .expect_err("parse_strict catches partial last_reload_via");
        assert!(
            error.to_string().contains("last_reload_via"),
            "rejection names the orphan key; got {error}",
        );
    }

    /// `SubDetails.reaction` flattens onto the wire as an internally-tagged payload: the `reaction`
    /// key carries the variant token (lockstep with [`WireReactionKind`]'s vocabulary — the `list`
    /// discriminator and the `show` tag must never drift apart), the `spawn` payload inlines its
    /// bare keys, and the `mint` payload inlines `minted_*` keys — crucially `minted_settle_ms`
    /// coexisting with the top-level `settle_ms` (the flatten would emit a duplicate JSON key if
    /// the template knob ever lost its prefix). Both variants round-trip through [`parse_strict`],
    /// pinning that serde's flatten + internal-tag machinery deserializes the shape the daemon emits.
    #[test]
    fn sub_details_flattens_reaction_variants() {
        let refused = ["/w/d219", "/w/d220", "/w/d221"].map(|p| WirePath::from(Path::new(p)));
        let spawn = sample_details(WireReaction::Spawn {
            scope: WireEffectScope::SubtreeRoot,
            max_settle_ms: 3_600_000,
            events: WireClassSet(ClassSet::STRUCTURE),
            unwatched: WireUnwatchedEntries {
                unannounced: WireClassSet(ClassSet::CONTENT),
                entries: WireSome { count: 181, first: refused.to_vec() },
            },
            program: vec!["[0] exec /bin/true".to_string()],
            last_fired_at: None,
            last_run: None,
            fire_count: 3,
            dedup_suppressed_count: 1,
            absorb: None,
            absorb_count: 1,
        });
        let json = serde_json::to_value(&spawn).expect("serialize");
        assert_eq!(
            (&json["max_settle_ms"], &json["events"], &json["unwatched"]),
            (
                &serde_json::json!(3_600_000),
                &serde_json::json!(["structure"]),
                &serde_json::json!({
                    "unannounced": ["content"],
                    "count": 181,
                    "first": ["/w/d219", "/w/d220", "/w/d221"],
                }),
            ),
            "the mask's keys sit inline, what no kernel watch speaks for one object: {json}",
        );
        assert_eq!(
            json.get("reaction").and_then(|v| v.as_str()),
            Some(WireReactionKind::Spawn.as_str()),
            "flatten tag carries the spawn token: {json}",
        );
        assert_eq!(
            (
                json.get("fire_count").and_then(serde_json::Value::as_u64),
                json.get("absorb_count").and_then(serde_json::Value::as_u64),
            ),
            (Some(3), Some(1)),
            "spawn payload inlines its bare keys, its absorb facts among them: {json}",
        );
        assert!(json.get("minted_live").is_none(), "spawn carries no mint keys: {json}");
        let bytes = serde_json::to_vec(&spawn).expect("serialize");
        let back: SubDetails = parse_strict(&bytes).expect("flattened spawn round-trips");
        assert!(matches!(
            back.reaction,
            WireReaction::Spawn {
                fire_count: 3,
                unwatched: WireUnwatchedEntries { entries: WireSome { count: 181, .. }, .. },
                ..
            }
        ));

        let mint = sample_details(WireReaction::Mint {
            minted_settle_ms: 500,
            minted_max_settle_ms: 7_200_000,
            minted_scope: WireEffectScope::PerStableFile,
            minted_events: WireClassSet(ClassSet::DEFAULT_PER_FILE),
            minted_program: vec!["[0] exec /bin/true".to_string()],
            minted_live: 2,
            minted_absorbing: Some(WireMintedAbsorbing {
                armed: 1,
                last: WireAbsorbWindow {
                    expiry: WireTime::from(UNIX_EPOCH),
                    mode: WireAbsorbMode::PersistUntil,
                },
            }),
        });
        let json = serde_json::to_value(&mint).expect("serialize");
        assert_eq!(
            json.get("reaction").and_then(|v| v.as_str()),
            Some(WireReactionKind::Mint.as_str()),
            "flatten tag carries the mint token: {json}",
        );
        assert_eq!(
            json.get("settle_ms").and_then(serde_json::Value::as_u64),
            Some(150),
            "the Sub's own settle stays top-level: {json}",
        );
        assert_eq!(
            json.get("minted_settle_ms").and_then(serde_json::Value::as_u64),
            Some(500),
            "the template knob lands prefixed beside it: {json}",
        );
        assert_eq!(
            (&json["minted_max_settle_ms"], &json["minted_events"]),
            (
                &serde_json::json!(7_200_000),
                &serde_json::json!(["structure", "content", "metadata"])
            ),
            "what the matches take of the mask, prefixed: {json}",
        );
        assert!(
            ["max_settle_ms", "events", "unwatched"].iter().all(|key| json.get(key).is_none()),
            "a mint row carries no mask of its own walk: {json}",
        );
        assert!(
            ["fire_count", "last_fired_at", "absorb", "absorb_count"]
                .iter()
                .all(|key| json.get(key).is_none()),
            "a mint row carries no fire or fold stats of its own: {json}",
        );
        assert_eq!(
            json.get("minted_absorbing"),
            Some(&serde_json::json!({
                "armed": 1,
                "expiry": "1970-01-01T00:00:00Z",
                "mode": "persist_until",
            })),
            "the matches' summary carries its last window's keys inline: {json}",
        );
        let bytes = serde_json::to_vec(&mint).expect("serialize");
        let back: SubDetails = parse_strict(&bytes).expect("flattened mint round-trips");
        assert!(matches!(back.reaction, WireReaction::Mint { minted_live: 2, .. }));
    }

    /// How a watch's last run ended crosses `show`'s strict parse as one nested object: its failures
    /// flat beside its count where any failed, and absent where none did.
    #[test]
    fn a_last_run_crosses_shows_strict_parse_with_and_without_failures() {
        let at = WireTime::from(UNIX_EPOCH);
        let commands = NonZeroU32::new(4).expect("four");
        let failed = WireFailures {
            failed: NonZeroU32::new(2).expect("two"),
            last: WireTermination::Exit { code: 1 },
        };
        for (failures, json) in [
            (
                Some(failed),
                serde_json::json!({
                    "at": "1970-01-01T00:00:00Z", "commands": 4,
                    "failed": 2, "last": {"kind": "exit", "code": 1},
                }),
            ),
            (None, serde_json::json!({"at": "1970-01-01T00:00:00Z", "commands": 4})),
        ] {
            let last_run = WireLastRun { at: at.clone(), commands, failures };
            let details = sample_details(WireReaction::Spawn {
                scope: WireEffectScope::SubtreeRoot,
                max_settle_ms: 3_600_000,
                events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
                unwatched: nothing_unwatched(),
                program: vec![],
                last_fired_at: None,
                last_run: Some(last_run.clone()),
                fire_count: 1,
                dedup_suppressed_count: 0,
                absorb: None,
                absorb_count: 0,
            });
            let bytes = serde_json::to_vec(&details).expect("serialize");
            let value: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
            assert_eq!(value.get("last_run"), Some(&json), "{value}");
            let back: SubDetails = parse_strict(&bytes).expect("the strict parse takes it");
            let WireReaction::Spawn { last_run: parsed, .. } = back.reaction else {
                panic!("a spawn row parses back as one")
            };
            assert_eq!(parsed, Some(last_run));
        }
    }

    /// What scripts read of a `show` and a `list` answer, the oracle's daemon tests among them
    /// (`tests/oracle/daemon.rs Shown`), parsed as they parse it: by key, at the top of the answer
    /// and of each row, past every key they do not read.
    #[test]
    fn show_and_list_hold_the_keys_their_readers_read() {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Shown {
            name: String,
            sub: u64,
            anchor: String,
            state: String,
            fire_count: u64,
            dedup_suppressed_count: u64,
            program: Vec<String>,
        }
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Listed {
            rows: Vec<Row>,
        }
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Row {
            name: String,
            sub: u64,
            anchor: String,
            state: String,
            fire_count: u64,
            dedup_suppressed_count: u64,
        }

        let anchor = || Some(WirePath::from(Path::new("/srv/app")));
        let show = ResponsePayload::Show(ShowResponse::Active(Box::new(SubDetails {
            state: Some(WireState::Idle { left_unread: None }),
            anchor: anchor(),
            ..sample_details(WireReaction::Spawn {
                scope: WireEffectScope::SubtreeRoot,
                max_settle_ms: 3_600_000,
                events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
                unwatched: nothing_unwatched(),
                program: vec!["[0] exec /bin/true".to_string()],
                last_fired_at: None,
                last_run: None,
                fire_count: 3,
                dedup_suppressed_count: 1,
                absorb: None,
                absorb_count: 0,
            })
        })));
        let shown: Shown = serde_json::from_slice(&serde_json::to_vec(&show).expect("serialize"))
            .expect("a script reads the show answer");
        assert_eq!(
            shown,
            Shown {
                name: "foo".to_string(),
                sub: 1,
                anchor: "/srv/app".to_string(),
                state: "idle".to_string(),
                fire_count: 3,
                dedup_suppressed_count: 1,
                program: vec!["[0] exec /bin/true".to_string()],
            },
        );

        let list = ResponsePayload::List(ListResponse {
            rows: vec![ListRow {
                name: "foo".to_string(),
                state: Some(WireStateLabel::Idle),
                anchor: anchor(),
                last_fired_at: None,
                last_run: None,
                fire_count: Some(3),
                dedup_suppressed_count: Some(1),
                settle_ms: Some(150),
                reaction: Some(WireReactionKind::Spawn),
                disabled: None,
                sub: Some(WireId(1)),
                profile: Some(WireId(2)),
                minted_by: None,
            }],
        });
        let listed: Listed = serde_json::from_slice(&serde_json::to_vec(&list).expect("serialize"))
            .expect("a script reads the list answer");
        assert_eq!(
            listed,
            Listed {
                rows: vec![Row {
                    name: "foo".to_string(),
                    sub: 1,
                    anchor: "/srv/app".to_string(),
                    state: "idle".to_string(),
                    fire_count: 3,
                    dedup_suppressed_count: 1,
                }],
            },
        );
    }

    /// A cross-variant stray key — a `mint` payload key on a `spawn` row — fails the strict boundary
    /// parse. Serde's flatten machinery silently ignores keys the matched variant doesn't consume
    /// (the deny-unknown-fields gap `parse_strict` exists to close), so the round-trip walk is the
    /// only wall against a daemon emitting, or an operator script forging, a chimera row.
    #[test]
    fn sub_details_cross_variant_key_caught_at_boundary() {
        let spawn = sample_details(WireReaction::Spawn {
            scope: WireEffectScope::SubtreeRoot,
            max_settle_ms: 3_600_000,
            events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
            unwatched: nothing_unwatched(),
            program: vec![],
            last_fired_at: None,
            last_run: None,
            fire_count: 0,
            dedup_suppressed_count: 0,
            absorb: None,
            absorb_count: 0,
        });
        let mut value = serde_json::to_value(&spawn).expect("serialize");
        value
            .as_object_mut()
            .expect("SubDetails serializes as a JSON object")
            .insert("minted_live".to_string(), serde_json::Value::from(3));
        let bytes = serde_json::to_vec(&value).expect("re-serialize");
        let error =
            parse_strict::<SubDetails>(&bytes).expect_err("strict parse rejects cross-variant key");
        assert!(
            error.to_string().contains("unknown field `minted_live`"),
            "rejection names the stray key; got {error}",
        );
    }

    /// Each state crosses `show`'s strict parse flattened into the details, its tag the token its
    /// label has on `list`, with its optional groups present or not; a holder is a word for what it
    /// is beside its name, and what is left unread says of what.
    #[test]
    fn sub_details_flattens_each_state() {
        let path = |p: &str| WirePath::from(Path::new(p));
        let burst = |opened| WireBurst {
            opened,
            window_ms: 200,
            deadline_in_ms: 5,
            unread: WireSome { count: 4, first: vec![path("/w/x")] },
        };
        let opened = || {
            Some(WireWindowOpening {
                quiet_ms: 37,
                opened_by: WireWindowTrigger::Surprise,
                opened_path: Some(path("/w/a")),
            })
        };
        let spawn = || WireReaction::Spawn {
            scope: WireEffectScope::SubtreeRoot,
            max_settle_ms: 3_600_000,
            events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
            unwatched: nothing_unwatched(),
            program: vec![],
            last_fired_at: None,
            last_run: None,
            fire_count: 0,
            dedup_suppressed_count: 0,
            absorb: None,
            absorb_count: 0,
        };
        let held_by = WireSome {
            count: 2,
            first: vec![WireHolder::Watch("inner".into()), WireHolder::Removed("old".into())],
        };
        for state in [
            WireState::Idle { left_unread: None },
            WireState::Idle { left_unread: Some(WirePathScope::Whole) },
            WireState::Idle {
                left_unread: Some(WirePathScope::Paths {
                    paths: WireSome { count: 2, first: vec![path("/w/a")] },
                }),
            },
            WireState::Parked { resumes_at: Some(path("/")) },
            WireState::Pending {
                awaits: "in".into(),
                under: path("/srv"),
                unwatchable: Some(WireUnwatchableKind::Special),
            },
            WireState::Batching { burst: burst(None), reads_in_ms: 19 },
            WireState::Verifying { burst: burst(opened()), read_ms: 3 },
            WireState::Draining { burst: burst(opened()), held_by: held_by.clone() },
            WireState::Awaiting { commands: NonZeroU32::MIN, ended: 0 },
            WireState::Rebasing { read_ms: 12 },
        ] {
            let details = SubDetails { state: Some(state.clone()), ..sample_details(spawn()) };
            let bytes = serde_json::to_vec(&details).expect("serialize");
            let value: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
            assert_eq!(value["state"], WireStateLabel::from(&state).as_str(), "{value}");
            let back: SubDetails = parse_strict(&bytes).expect("the strict parse takes it");
            assert_eq!(back.state, Some(state), "{value}");
        }

        let value = |state| {
            serde_json::to_value(SubDetails { state: Some(state), ..sample_details(spawn()) })
                .expect("serialize")
        };
        let draining = value(WireState::Draining { burst: burst(None), held_by });
        assert_eq!(
            draining["held_by"],
            serde_json::json!({"count": 2, "first": [{"watch": "inner"}, {"removed": "old"}]}),
        );
        assert_eq!(
            value(WireState::Idle { left_unread: Some(WirePathScope::Whole) })["left_unread"],
            { serde_json::json!({"of": "whole"}) }
        );
    }

    /// Construct a [`SubDetails`] with constant scaffolding so the flatten tests focus on the
    /// reaction payload. `settle_ms = 150` is the value the mint test asserts stays distinct from
    /// the prefixed template knob.
    fn sample_details(reaction: WireReaction) -> SubDetails {
        SubDetails {
            name: "foo".to_string(),
            sub: WireId(1),
            profile: WireId(2),
            state: None,
            anchor: None,
            settle_ms: 150,
            minted_by: None,
            reaction,
        }
    }

    /// What no kernel watch speaks for where the mask announces both classes and every entry holds
    /// one: nothing.
    fn nothing_unwatched() -> WireUnwatchedEntries {
        WireUnwatchedEntries {
            unannounced: WireClassSet(ClassSet::EMPTY),
            entries: WireSome { count: 0, first: vec![] },
        }
    }

    /// Construct a [`StatusResponse`] with constant scaffolding so the flatten / round-trip /
    /// partial-shape tests focus on `last_reload`. Defaults are minimal — the surrounding fields
    /// carry no semantic load for these tests.
    fn sample_status(last_reload: Option<WireLastReload>) -> StatusResponse {
        StatusResponse {
            uptime_secs: 0,
            start_wall: WireTime::from(UNIX_EPOCH),
            reload_count: 0,
            last_reload,
            sub_total: 0,
            sub_disabled_toml: 0,
            sub_disabled_runtime: 0,
            profile_active: 0,
            discovery_active: 0,
            kernel_watch_held: 0,
            kernel_watch_share: None,
            config_path: WirePath::from(Path::new("/etc/specter.toml")),
            socket_path: WirePath::from(Path::new("/tmp/specter.sock")),
        }
    }

    /// Serialize a fully-populated [`StatusResponse`] and drop `drop_key` from the JSON object,
    /// yielding the partial wire shape the strict boundary test asserts against. Building the bytes
    /// through serde rather than hand-typing the JSON keeps the test resilient to a future field
    /// rename / reorder on `StatusResponse`.
    fn partial_status_bytes(drop_key: &str) -> Vec<u8> {
        let complete = sample_status(Some(WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(2)),
            via: WireReloadTrigger::Sighup,
        }));
        let mut value = serde_json::to_value(&complete).expect("serialize");
        value
            .as_object_mut()
            .expect("StatusResponse serializes as a JSON object")
            .remove(drop_key)
            .unwrap_or_else(|| panic!("complete sample_status must contain {drop_key}"));
        serde_json::to_vec(&value).expect("re-serialize")
    }
}
