//! The operator's request and every answer, with each type an answer holds that no line does. A
//! line's types, and the [`WireTime`] a line and an answer both carry, are [`super::wire`]'s.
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
//! Deserialize-only: operators address by name, not by id, so no request carries a key.
//!
//! # Response shape
//!
//! [`ResponsePayload`] is internally tagged on `kind`; every variant flattens into a single JSON
//! object keyed by `kind`, symmetric with a line's `diag` tag ([`super::wire::WireLine`]). Operators
//! filter the entire wire surface with one `jq` pattern.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. The driver IPC drain, projection helpers, and client verbs consume
//! each type at its own point of use.

use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use specter_core::{
    AbsorbMode, ClassSet, DiagnosticTag, EffectScope, Failures, LossyPath, StateAccount,
    StateLabel, UnwatchableKind, UnwatchedAccount, WatchId,
};

use super::framing::InfallibleSerialize;
use super::wire::WireTime;
use std::num::NonZeroU32;

/// Operator-facing wire request — the shape the daemon parses from the socket and the client
/// constructs at write time.
///
/// The type carries name-only addressing by construction: no variant holds a key, so clients cannot
/// round-trip a slotmap key whose generation has since expired engine-side (a fresh disable/enable
/// would reuse the slot index and the cached id would silently resolve to a different watch). The
/// structural floor lives in the field shapes, not in a missing `Serialize` impl — both directions
/// of the wire round-trip the same JSON object.
///
/// Tagged internally on `op`; both the tag value and the field names use `snake_case` so the wire
/// form matches the operator vocabulary (`{"op":"status"}`, `{"op":"show","name":"foo"}`).
///
/// Unknown-field strictness lives at the wire boundary, not on the type:
/// [`crate::ipc::framing::parse_strict`] round-trip-validates every incoming request line so a typoed
/// JSON (`{"op":"subscribe","names":"build"}`) reaches the handler as [`WireErrorCode::Malformed`]
/// rather than silently dropping the typo'd field. The boundary discipline applies uniformly to
/// `WireRequest` (daemon read) and [`ResponsePayload`] (client read); a streamed line is deliberately
/// exempt ([`super::wire::WireLine`]) — it stays forward-compatible with older `tail`/`wait` clients.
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
    /// Arm an `absorb` window on each tree the named watch fires on — its own, or each one a dynamic
    /// watch's template minted onto — folding the next fireable burst there into the baseline instead
    /// of firing (the signal that an expected replication is absorbed). `name` resolves to the watch
    /// driver-side; the wire carries no id, same name-only addressing as every other verb.
    /// `duration_ms` is the window length: `None` ⇒ the engine's default (one `settle` interval,
    /// consume-on-first); `Some(ms)` ⇒ a time-boxed window. The wire has no `Duration` type, so the
    /// duration rides as a scalar millisecond count (matching [`WireTime`]'s hand-rolled-scalar
    /// discipline); the driver rebuilds the `Duration` — and clamps it — before lifting
    /// `Input::ArmAbsorb`.
    Absorb {
        name: CompactString,
        #[serde(default)]
        duration_ms: Option<u64>,
    },
    Reload,
    /// Subscribe to the diagnostic stream: to the lines about the watch `name` names, and about each
    /// match it minted, or to every line where it names none. The name is resolved as the connection
    /// subscribes, so no line about the watch falls between the two.
    Subscribe {
        #[serde(default)]
        name: Option<CompactString>,
        /// The tags the stream is held to; none holds it to no tag.
        #[serde(default)]
        tags: Vec<DiagnosticTag>,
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
    /// Ack for a Subscribe; `id` carries the resolved number when the request named a watch, `None`
    /// for the unfiltered tail.
    SubscribeAck {
        id: Option<WatchId>,
    },
    /// Structured error: `code` is a closed-set [`WireErrorCode`] vocabulary the daemon emits —
    /// clients branch on it. `error` is the human-readable amplification.
    Err {
        code: WireErrorCode,
        error: String,
    },
}

/// Closed-set error vocabulary for [`ResponsePayload::Err::code`]: a client prints a code as the
/// word the daemon sent (`specter <verb>: <code>: <error>`), and scripts branch on it.
///
/// A code of no row fails the client's read of the whole answer, which the verb says, so a client
/// never takes a code it does not know for one it does. Request/response carriers favor strictness;
/// diagnostic fan-out favors forgiveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireErrorCode {
    /// The verb named no watch the engine holds: `absorb`, `disable` and a named subscribe resolve
    /// through the engine alone, so a disabled watch answers it too — save to `disable`, which
    /// answers [`Self::NotDisabled`] for a watch disabled at runtime.
    UnknownWatch,
    /// `disable` or `absorb` named a match a dynamic watch minted, which neither verb addresses:
    /// its template's next pass would mint it again. The verbs take the dynamic watch's own name.
    /// `enable` never returns it — a minted name is never disabled.
    MintedWatchNoOp,
    /// `enable` / `disable` precondition: the targeted watch is not in the state the verb expects
    /// (`enable` against a watch that is not runtime-disabled, or `disable` against one already
    /// disabled).
    NotDisabled,
    /// `enable` cleared the runtime override but the watch is also TOML-disabled (or absent from
    /// the file entirely) — the daemon cannot re-attach until the operator edits the config and
    /// reloads.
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
    /// a deterministic failure instead of an invisible state mutation. The handler-side gate that
    /// reaches this variant lives on [`crate::driver::EngineDriver`]'s Subscribe arm.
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

specter_core::words!(WireErrorCode {
    UnknownWatch: "unknown_watch",
    MintedWatchNoOp: "minted_watch_no_op",
    NotDisabled: "not_disabled",
    TomlDisabled: "toml_disabled",
    ReloadRefused: "reload_refused",
    Busy: "busy",
    ResponseTooBig: "response_too_big",
    Malformed: "malformed",
    AlreadySubscribed: "already_subscribed",
    ShuttingDown: "shutting_down"
});

/// Why an operator-declared watch is currently not in the engine registry. Surfaced on
/// [`ListRow::disabled`] and [`ShowResponse::Disabled::source`] so operators distinguish "I disabled
/// this via IPC and haven't re-enabled" from "the TOML has `enabled = false`".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DisabledSource {
    /// Operator ran `specter disable <name>` via IPC and has not yet run `enable`. Cleared by
    /// `enable`, or implicitly by the TOML `[[watch]]` entry leaving the file entirely.
    Runtime,
    /// `[[watch]]` entry carries `enabled = false`. Cleared by the operator editing the config and
    /// triggering a reload.
    Toml,
}

specter_core::words!(DisabledSource { Runtime: "runtime", Toml: "toml" });

/// `specter status` response — the daemon's uptime and reloads, what it holds, and the config file
/// and socket it runs on.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct StatusResponse {
    /// Seconds since the daemon started, at the instant the request is answered.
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
    /// The operator's watches the engine holds, each match of a dynamic watch among them.
    pub(crate) attached_count: usize,
    /// The watches the config declares with `enabled = false`.
    pub(crate) watch_disabled_toml: usize,
    /// Operator-runtime-disabled watches (`disabled_runtime.len()`).
    pub(crate) watch_disabled_runtime: usize,
    /// Watches at work — a burst in flight, or a watch waiting for a name of its path — and the runs
    /// kept past their watches, whose commands are still out.
    pub(crate) watch_active: usize,
    /// The dynamic watches the engine holds.
    pub(crate) discovery_attached: usize,
    /// The kernel watches the watcher holds ([`specter_sensor::FsWatcher::count`]).
    pub(crate) kernel_watch_held: usize,
    /// The most kernel watches the watcher keeps to; `None` where it keeps no share.
    pub(crate) kernel_watch_share: Option<usize>,
    /// Currently-loaded config's source path.
    pub(crate) config_path: LossyPath,
    /// Whether a change of that file reloads it.
    pub(crate) config_watch: WireConfigWatch,
    /// UNIX-socket path the IPC server is bound to.
    pub(crate) socket_path: LossyPath,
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
    /// What drove the most recent successful reload. Serializes as `last_reload_via` on the wire so
    /// the JSON form lines up with the flattened [`StatusResponse`] keys on the `Some` side.
    #[serde(rename = "last_reload_via")]
    pub(crate) via: ReloadTrigger,
}

/// What drove a reload, in the word `status` says it: each caller that asks for a reload names its
/// own, and the driver records it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReloadTrigger {
    /// A SIGHUP.
    Sighup,
    /// The config file changed, seen by the daemon's own watch of it.
    Auto,
    /// `specter reload`.
    Ipc,
}

specter_core::words!(ReloadTrigger { Sighup: "sighup", Auto: "auto", Ipc: "ipc" });

/// How the daemon's own watch on its config file stands, or why it holds none: whether a change of
/// the file reloads it, as `status`'s `config` line says it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum WireConfigWatch {
    /// It stands, at rest or in a burst, its first read among them.
    Watched,
    /// Its path is not there yet, as [`StateAccount::Pending`] says it.
    Pending { awaits: CompactString, under: LossyPath, unwatchable: Option<UnwatchableKind> },
    /// A refusal stopped it, as [`StateAccount::Parked`] says it.
    Parked { resumes_at: Option<LossyPath> },
    /// `--no-config-watch`.
    Off,
    /// The file's path has no resolution a watch can stand at, and why.
    Unresolved { why: String },
}

/// `specter list` response — every attached watch, each match of a dynamic watch under its
/// `<template_name>@<matched_path>` among them, and every runtime- and TOML-disabled watch: one row
/// per name, alphabetically.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ListResponse {
    pub(crate) rows: Vec<ListRow>,
}

/// One row in [`ListResponse`]. Fields scoped per row type:
///
/// - Attached `spawn` rows fill every field; `disabled` is `None`.
/// - Attached `mint` rows (dynamic watches) carry `None` fire stats — a dynamic watch mints matches
///   and never fires an Effect, so there is no history to report; the `reaction` discriminator
///   attributes the n/a.
/// - Runtime-disabled rows fill `name` + `disabled = Some(Runtime)`; engine-derived fields are `None`
///   (the engine holds no watch by the name, so it has no state, anchor or counters).
/// - TOML-disabled rows fill `name` + `disabled = Some(Toml)`; same reason.
///
/// `Option<u64>` on the counter columns over plain `u64 = 0` for missing rows makes "field doesn't
/// apply" structural — JSON-schema generators distinguish "never fired" (`Some(0)`) from "cannot
/// fire" / "not attached" (`None`, split by `reaction` / `disabled`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ListRow {
    /// Operator-facing name. A static watch's: `[[watch]].name`. A match's:
    /// `<template_name>@<matched_path>`.
    pub(crate) name: String,
    /// Eight-phase operator-display state. `None` for non-attached rows.
    pub(crate) state: Option<StateLabel>,
    /// Anchor path. `None` for non-attached rows (no watch, no resource).
    pub(crate) anchor: Option<LossyPath>,
    /// Wall-clock projection of the watch's last Effect emission. `None` for a never-fired watch,
    /// `mint` rows, and non-attached rows.
    pub(crate) last_fired_at: Option<WireTime>,
    /// How the watch's last run ended, and when. `None` before a first run has ended, for `mint`
    /// rows, and for non-attached rows.
    pub(crate) last_run: Option<WireLastRun>,
    /// Cumulative Effect emissions. `None` for `mint` rows and non-attached rows.
    pub(crate) fire_count: Option<u64>,
    /// Cumulative bursts that woke and owed no run, the view equal to the baseline. `None` for `mint`
    /// rows and non-attached rows.
    pub(crate) dedup_suppressed_count: Option<u64>,
    /// Its own settle in milliseconds ([`specter_engine::WatchAccount::settle_spec`]). `None` for
    /// non-attached rows.
    pub(crate) settle_ms: Option<u64>,
    /// Which reaction kind this row's watch carries — `spawn` (fires a program) or `mint` (a
    /// discovery template; its row's fire-stat `None`s are structural, not "never fired"). `None`
    /// for non-attached rows.
    pub(crate) reaction: Option<WireReactionKind>,
    /// Disable-source discriminator. `None` for attached rows.
    pub(crate) disabled: Option<DisabledSource>,
    /// The watch, by its number. `None` for non-attached rows.
    pub(crate) id: Option<WatchId>,
    /// The dynamic watch a match was minted by, by its number
    /// ([`specter_engine::WatchAccount::template`]); `None` for a declared watch and for non-attached
    /// rows.
    pub(crate) minted_by: Option<WatchId>,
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
    /// The engine holds a watch by the name — the full [`WatchDetails`] block, boxed: it outweighs
    /// the other two arms many times over.
    Active(Box<WatchDetails>),
    /// The watch is operator-declared but not attached. `source` says why.
    Disabled { name: String, source: DisabledSource },
    /// The watch is not operator-declared at all (no `[[watch]]`, no runtime disable record).
    Unknown { name: String },
}

/// [`WireRequest`] is structurally infallible to serialize: every variant carries only plain-data
/// fields ([`CompactString`] / unit), every derived `Serialize` walks through `serialize_str` /
/// `serialize_unit` against in-memory values, and no field uses a `serialize_with` adapter that could
/// fail. Marks the client-side request path ([`crate::ipc::client::connect::write_request`]) safe
/// for the `Vec<u8>`-returning wrapper without an `.expect`-at-a-distance.
impl InfallibleSerialize for WireRequest {}

/// An answer cannot fail to serialize: a string it carries — a time, a word, a name — is a
/// `serialize_str`, a path a `collect_str` of a `Display` that fails only where its writer does, a
/// number a `serialize_u64` or a derive's, and a mask a sequence of its words; a payload a tag goes
/// beside, and a value flattened into another, is written as an object. Every shape an answer takes
/// is a pinned row, which `an_answer_crosses_the_wire_and_back_as_its_row` writes through
/// [`crate::ipc::framing::encode_line`].
impl InfallibleSerialize for ResponsePayload {}

/// `specter show <name>` detail block for an attached watch.
///
/// The per-reaction payload (`scope` / `program` / fire and absorb stats, or the mint knobs and the
/// matches' windows) lives on the flattened [`WireReaction`], internally tagged `reaction` — a third
/// inline tag alongside `kind` and `status`, same one-flat-object discipline. The top-level fields
/// are exactly the ones that hold for *any* attached watch.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WatchDetails {
    /// Operator-facing name.
    pub(crate) name: String,
    /// The watch, by its number.
    pub(crate) id: WatchId,
    /// The state and what it waits for, flattened — see [`StateAccount`].
    #[serde(flatten)]
    pub(crate) state: StateAccount,
    /// The path it watches, there or not: a pending watch's and a lost one's are said as a present
    /// one's.
    pub(crate) anchor: LossyPath,
    /// What no kernel watch speaks for on the watch's tree. On a `mint` row the tree is the discovery
    /// walk's; each match says its own.
    pub(crate) unwatched: UnwatchedAccount,
    /// Its own settle in milliseconds ([`specter_engine::WatchAccount::settle_spec`]): on a `mint`
    /// row its walk's, distinct from `minted_settle_ms`, which its matches take.
    pub(crate) settle_ms: u64,
    /// Its own `max_settle` in milliseconds: on a `mint` row its walk's, as `settle_ms` is.
    pub(crate) max_settle_ms: u64,
    /// The dynamic watch a match was minted by, by its number
    /// ([`specter_engine::WatchAccount::template`]); `None` for a declared watch. Top-level rather
    /// than in the `spawn` payload: it is the watch's identity, not its reaction.
    pub(crate) minted_by: Option<WatchId>,
    /// Per-reaction payload, flattened — see [`WireReaction`].
    #[serde(flatten)]
    pub(crate) reaction: WireReaction,
}

/// Per-reaction `show` payload — the wire projection of what a watch does
/// ([`specter_engine::ReactionAccount`]), honest per variant: a `spawn` row reports its own program,
/// fire history and absorb window; a `mint` row (a dynamic watch) reports the knobs its matches
/// inherit, how many it holds and the absorb windows across them, and carries no fire or fold stats
/// of its own — a template fires attachments, never Effects, and its own watch, which reconciles,
/// is never armed.
///
/// Internally tagged `reaction` and flattened into [`WatchDetails`], so every payload key lands in
/// the same flat JSON object as the rest of the detail block. The `spawn` keys are bare (they
/// describe *this* watch's reaction); every `mint` key carries the `minted_` prefix (they describe
/// its *matches*) — the prefix keeps each key self-describing and keeps the template knobs
/// `minted_settle_ms` and `minted_max_settle_ms` from colliding with the top-level `settle_ms` and
/// `max_settle_ms` in the flattened object.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "reaction", rename_all = "snake_case")]
pub(crate) enum WireReaction {
    Spawn {
        /// `SpawnSpec.scope`.
        scope: EffectScope,
        /// The watch's mask: the classes of change that wake the watch.
        events: ClassSet,
        /// One line per `ActionProgram` instruction. Rendering rules live with the projection helper
        /// (`crate::driver::ipc::project::program`); this field pins only the shape.
        program: Vec<String>,
        /// Wall-clock projection of the last Effect emission. `None` until the first fire.
        last_fired_at: Option<WireTime>,
        /// How the last run ended, and when. `None` until a first run has ended.
        last_run: Option<WireLastRun>,
        /// Cumulative fires — per-leaf for `PerStableFile`, per-burst for `SubtreeRoot`.
        fire_count: u64,
        /// Cumulative bursts that woke and owed no run, the view equal to the baseline.
        dedup_suppressed_count: u64,
        /// The watch's armed `absorb` window, live-gated: `None` once its expiry has passed, though
        /// the engine's lazy expiry leaves it resident.
        absorb: Option<WireAbsorbWindow>,
        /// Folds the watch has absorbed — the fold counterpart of `fire_count`.
        absorb_count: u64,
    },
    Mint {
        /// The matches' debounce — the template's `settle` knob (the `[[watch]].settle` the operator
        /// declared; the template's own debounce is the top-level `settle_ms`).
        minted_settle_ms: u64,
        /// The matches' `max_settle`, which bounds each one's bursts.
        minted_max_settle_ms: u64,
        /// The matches' effect scope.
        minted_scope: EffectScope,
        /// The matches' mask, which each hears its tree by.
        minted_events: ClassSet,
        /// The matches' program, rendered like the `spawn` payload's `program`.
        minted_program: Vec<String>,
        /// How many matches it holds ([`specter_engine::ReactionAccount::Mint`]'s `minted_count`).
        minted_live: usize,
        /// The live `absorb` windows across the matches; `None` while none is.
        minted_absorbing: Option<WireMintedAbsorbing>,
    },
}

impl WireReaction {
    /// The kind of watch it describes.
    pub(crate) const fn kind(&self) -> WireReactionKind {
        match self {
            Self::Spawn { .. } => WireReactionKind::Spawn,
            Self::Mint { .. } => WireReactionKind::Mint,
        }
    }
}

/// Which kind of watch a row describes, without its payload: `list`'s `reaction`, which says why a
/// `mint` row's fire columns are empty. Its word is the one [`WireReaction`] is tagged with, as
/// `tests::the_pinned_blocks_say_every_state_and_reaction_in_its_word` pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireReactionKind {
    Spawn,
    Mint,
}

specter_core::words!(WireReactionKind { Spawn: "spawn", Mint: "mint" });

/// How a watch's last run ended, at the instant its last command completed: how many commands it
/// handed out, and beside them the failures among them, where any failed. A spawn row's `last_run`
/// on `show` and `list` ([`WireReaction::Spawn`], [`ListRow`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastRun {
    pub(crate) at: WireTime,
    pub(crate) commands: NonZeroU32,
    #[serde(flatten)]
    pub(crate) failures: Option<Failures>,
}

/// `show`-detail projection of an armed [`specter_engine::AbsorbWindow`].
///
/// Constructed field-by-field in the `show` projection (`crate::driver::ipc::project`) rather than
/// through a `From`: the window's expiry is an engine-monotonic [`std::time::Instant`] with no
/// wall-clock of its own, so the projection threads it through the driver's startup-anchor pair
/// (`project_wall`) to reach a [`WireTime`]. The door lends a live window alone
/// ([`specter_engine::WatchAccount::absorb_windows`]): an inert one (`expiry <= now`) is never
/// projected. Surfaces as a spawn row's `absorb` ([`WireReaction::Spawn`]) and, as the window that
/// lapses last, in [`WireMintedAbsorbing`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireAbsorbWindow {
    /// Wall-clock projection of the window's expiry instant.
    pub(crate) expiry: WireTime,
    /// Retirement discipline — see [`AbsorbMode`].
    pub(crate) mode: AbsorbMode,
}

/// The live `absorb` windows across a template's matches: how many, and the one that lapses last —
/// its expiry says when absorbing ends, and its mode is that window's own. A mint row's
/// `minted_absorbing` ([`WireReaction::Mint`]), beside the `minted_live` that bounds `armed`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireMintedAbsorbing {
    /// Matches whose watch holds a live window.
    pub(crate) armed: usize,
    /// The window that lapses last, its keys inline beside `armed`.
    #[serde(flatten)]
    pub(crate) last: WireAbsorbWindow,
}

#[cfg(test)]
mod tests {
    use super::{
        DisabledSource, ListResponse, ListRow, ReloadTrigger, ResponsePayload, ShowResponse,
        StatusResponse, WatchDetails, WireAbsorbWindow, WireConfigWatch, WireErrorCode,
        WireLastReload, WireLastRun, WireMintedAbsorbing, WireReaction, WireReactionKind,
        WireRequest,
    };
    use crate::ipc::framing::{encode_line, parse_strict};
    use crate::ipc::wire::WireTime;
    use crate::testkit::id;
    use compact_str::CompactString;
    use serde_json::{Value, json};
    use specter_core::testkit::key;
    use specter_core::{
        AbsorbMode, BurstAccount, ClassSet, DiagnosticTag, EffectScope, Failures, Holder,
        LossyPath, Sample, ScopeAccount, StateAccount, StateLabel, Termination, UnwatchableKind,
        UnwatchedAccount, WindowAccount, WindowTrigger,
    };
    use std::ffi::OsStr;
    use std::num::NonZeroU32;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    /// `WireRequest` deserializes the unit-shaped verbs, the name-bearing struct variants, and the
    /// absent-name and absent-tags forms of Subscribe. `#[serde(default)]` on `Subscribe.name` and
    /// `Subscribe.tags` is the load-bearing detail — a missing field yields `None` or no tag, not
    /// parse failure. A tag of no line is refused with every tag.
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
            WireRequest::Subscribe { name, tags } => {
                assert_eq!(name, None);
                assert_eq!(tags, [] as [DiagnosticTag; 0], "no tag holds the stream to none");
            }
            other => panic!("expected Subscribe(None), got {other:?}"),
        }

        let parsed: WireRequest = serde_json::from_str(
            r#"{"op":"subscribe","name":"foo","tags":["watch_fired","watch_detached"]}"#,
        )
        .unwrap();
        match parsed {
            WireRequest::Subscribe { name, tags } => {
                assert_eq!(name.as_deref(), Some("foo"));
                assert_eq!(tags, [DiagnosticTag::WatchFired, DiagnosticTag::WatchDetached]);
            }
            other => panic!("expected Subscribe(Some), got {other:?}"),
        }

        let refusal =
            serde_json::from_str::<WireRequest>(r#"{"op":"subscribe","tags":["_missed"]}"#)
                .expect_err("the marker's word is no line's tag")
                .to_string();
        assert!(refusal.contains("`_missed`") && refusal.contains("`watch_fired`"), "{refusal}");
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
            WireRequest::Subscribe { name, .. } => {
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

    /// Each shape an answer takes crosses the wire as the JSON its row spells, in the bytes the
    /// daemon frames, and what a client's strict read takes from those bytes writes them again: no
    /// shape fails to serialize, and none reads back as another.
    #[test]
    fn an_answer_crosses_the_wire_and_back_as_its_row() {
        for (answer, json) in answers() {
            let bytes = encode_line(&answer);
            let written: Value = serde_json::from_slice(&bytes).expect("an answer is JSON");
            assert_eq!(written, json, "{answer:?}");
            let read: ResponsePayload = parse_strict(&bytes).expect("a client reads it");
            assert_eq!(str::from_utf8(&encode_line(&read)), str::from_utf8(&bytes));
        }
    }

    /// A watch's block says its state in its label's word and its reaction in its kind's word, the
    /// words `list` says them in, and the rows show every state and every reaction: one with no row
    /// fails here.
    #[test]
    fn the_pinned_blocks_say_every_state_and_reaction_in_its_word() {
        let mut labels = Vec::new();
        let mut kinds = Vec::new();
        for (answer, json) in answers() {
            let ResponsePayload::Show(ShowResponse::Active(details)) = answer else { continue };
            let label = details.state.label();
            assert_eq!(json["state"], label.as_str(), "{json}");
            labels.push(label);
            let kind = details.reaction.kind();
            assert_eq!(json["reaction"], kind.as_str(), "{json}");
            kinds.push(kind);
        }
        for label in StateLabel::ALL {
            assert!(labels.contains(&label), "no row shows a watch {label}");
        }
        for kind in WireReactionKind::ALL {
            assert!(kinds.contains(&kind), "no row shows a watch whose reaction is {kind}");
        }
    }

    /// A partial wire shape — one of the two `last_reload_*` keys present, the other absent — fails
    /// the strict boundary parse. The structural witness operates in two layers:
    ///
    /// 1. Bare [`serde_json::from_slice`] over the flattened `Option<WireLastReload>` silently
    ///    collapses partial input to `None`; serde's `flatten + default` machinery does not surface
    ///    the missing-sibling as a parse error.
    /// 2. [`parse_strict`] — the boundary every client response read routes through
    ///    ([`crate::ipc::client::connect::read_response`]) — catches the partial via its round-trip
    ///    walk: the parsed answer round-trips with the orphan key omitted, so the original's
    ///    `last_reload_at` (or `last_reload_via`) is reported as `unknown field` at the boundary.
    #[test]
    fn status_response_partial_last_reload_shape_caught_at_boundary() {
        let (_, reloaded) = answers()
            .into_iter()
            .find(|(_, json)| json.get("last_reload_at").is_some())
            .expect("a row says a reload");
        for (orphan, dropped) in
            [("last_reload_at", "last_reload_via"), ("last_reload_via", "last_reload_at")]
        {
            let mut partial = reloaded.clone();
            partial.as_object_mut().expect("an answer is an object").remove(dropped);
            let bytes = serde_json::to_vec(&partial).expect("JSON");
            let parsed: ResponsePayload =
                serde_json::from_slice(&bytes).expect("bare serde tolerates partial flatten");
            assert!(
                matches!(parsed, ResponsePayload::Status(StatusResponse { last_reload: None, .. })),
                "bare serde collapses partial flatten to None",
            );
            let error = parse_strict::<ResponsePayload>(&bytes)
                .expect_err("parse_strict catches the partial last_reload");
            assert!(error.to_string().contains(orphan), "rejection names the orphan; got {error}");
        }
    }

    /// A cross-variant stray key — a `mint` payload key on a `spawn` row — fails the strict boundary
    /// parse. Serde's flatten machinery silently ignores keys the matched variant doesn't consume
    /// (the deny-unknown-fields gap `parse_strict` exists to close), so the round-trip walk is the
    /// only wall against a daemon emitting, or an operator script forging, a chimera row.
    #[test]
    fn watch_details_cross_variant_key_caught_at_boundary() {
        let (_, mut block) = answers()
            .into_iter()
            .find(|(_, json)| json["reaction"] == "spawn")
            .expect("a row shows a watch that runs a program");
        block["minted_live"] = Value::from(3);
        let bytes = serde_json::to_vec(&block).expect("JSON");
        let error = parse_strict::<ResponsePayload>(&bytes)
            .expect_err("strict parse rejects cross-variant key");
        assert!(
            error.to_string().contains("unknown field `minted_live`"),
            "rejection names the stray key; got {error}",
        );
    }

    /// Each shape an answer takes, beside the JSON the daemon writes for it.
    ///
    /// A row holds a shape no other row holds: a key, a tag's word, an item of a list, or a `null`
    /// where a value can stand; a word a field holds is its enum's row in the words' table
    /// (`wire::tests::a_variant_crosses_the_wire_as_its_word`). An answer's rows sit together, in
    /// the order its type declares its variants in. A `status` row is a daemon's that never reloaded
    /// and watches its config file, but for what the row sets: a reload; each other state of that
    /// watch. A block's rows are one watch's, which runs a program and never fired, but for what
    /// each row sets, in the order the block declares its fields: each state; what holds no kernel
    /// watch; a match; a run; a dynamic watch. Every path ends in a byte that is not UTF-8, which
    /// the answer says as U+FFFD.
    fn answers() -> Vec<(ResponsePayload, Value)> {
        let path = |bytes: &[u8]| LossyPath::from(Path::new(OsStr::from_bytes(bytes)));
        let paths = |count, first: &[&[u8]]| Sample {
            count,
            first: first.iter().map(|bytes| path(bytes)).collect(),
        };
        let at = |secs| WireTime::from(UNIX_EPOCH + Duration::from_secs(secs));
        let commands = NonZeroU32::new(4).expect("four");
        let details = |state| WatchDetails {
            name: "foo".to_string(),
            id: key(1),
            state,
            anchor: path(b"/srv/app\xff"),
            unwatched: UnwatchedAccount { unannounced: ClassSet::EMPTY, entries: paths(0, &[]) },
            settle_ms: 500,
            max_settle_ms: 3_600_000,
            minted_by: None,
            reaction: WireReaction::Spawn {
                scope: EffectScope::SubtreeRoot,
                events: ClassSet::DEFAULT_SUBTREE_ROOT,
                program: vec![],
                last_fired_at: None,
                last_run: None,
                fire_count: 0,
                dedup_suppressed_count: 0,
                absorb: None,
                absorb_count: 0,
            },
        };
        let idle = || StateAccount::Idle { left_unread: None };
        let answer = |details| ResponsePayload::Show(ShowResponse::Active(Box::new(details)));
        let opening =
            |opened_by, opened_path| Some(WindowAccount { quiet_ms: 37, opened_by, opened_path });
        let burst =
            |opened, unread| BurstAccount { opened, window_ms: 200, deadline_in_ms: 9_000, unread };
        let status = |reload_count, last_reload, kernel_watch_share, config_watch| {
            ResponsePayload::Status(StatusResponse {
                uptime_secs: 90_061,
                start_wall: at(0),
                reload_count,
                last_reload,
                attached_count: 12,
                watch_disabled_toml: 1,
                watch_disabled_runtime: 2,
                watch_active: 4,
                discovery_attached: 5,
                kernel_watch_held: 1_024,
                kernel_watch_share,
                config_path: path(b"/etc/specter.toml\xff"),
                config_watch,
                socket_path: path(b"/run/specter.sock\xff"),
            })
        };
        let attached = |name: &str, reaction| ListRow {
            name: name.to_string(),
            state: Some(StateLabel::Batching),
            anchor: Some(path(b"/srv/app\xff")),
            last_fired_at: Some(at(60)),
            last_run: Some(WireLastRun { at: at(65), commands, failures: None }),
            fire_count: Some(7),
            dedup_suppressed_count: Some(2),
            settle_ms: Some(500),
            reaction: Some(reaction),
            disabled: None,
            id: Some(key(11)),
            minted_by: None,
        };
        vec![
            (ResponsePayload::Ok, json!({"kind": "ok"})),
            (status(0, None, None, WireConfigWatch::Watched), status_answer(json!({}))),
            (
                status(
                    3,
                    Some(WireLastReload { at: at(120), via: ReloadTrigger::Sighup }),
                    Some(8_192),
                    WireConfigWatch::Watched,
                ),
                status_answer(json!({
                    "reload_count": 3, "last_reload_at": "1970-01-01T00:02:00Z",
                    "last_reload_via": "sighup", "kernel_watch_share": 8_192,
                })),
            ),
            (
                status(
                    0,
                    None,
                    None,
                    WireConfigWatch::Pending {
                        awaits: "specter.toml".into(),
                        under: path(b"/etc\xff"),
                        unwatchable: None,
                    },
                ),
                status_answer(json!({"config_watch": {
                    "state": "pending", "awaits": "specter.toml", "under": "/etc\u{fffd}",
                    "unwatchable": null,
                }})),
            ),
            (
                status(
                    0,
                    None,
                    None,
                    WireConfigWatch::Pending {
                        awaits: "specter.toml".into(),
                        under: path(b"/etc\xff"),
                        unwatchable: Some(UnwatchableKind::Symlink),
                    },
                ),
                status_answer(json!({"config_watch": {
                    "state": "pending", "awaits": "specter.toml", "under": "/etc\u{fffd}",
                    "unwatchable": "symlink",
                }})),
            ),
            (
                status(0, None, None, WireConfigWatch::Parked { resumes_at: None }),
                status_answer(json!({"config_watch": {"state": "parked", "resumes_at": null}})),
            ),
            (
                status(
                    0,
                    None,
                    None,
                    WireConfigWatch::Parked { resumes_at: Some(path(b"/etc\xff")) },
                ),
                status_answer(json!({
                    "config_watch": {"state": "parked", "resumes_at": "/etc\u{fffd}"},
                })),
            ),
            (
                status(0, None, None, WireConfigWatch::Off),
                status_answer(json!({"config_watch": {"state": "off"}})),
            ),
            (
                status(
                    0,
                    None,
                    None,
                    WireConfigWatch::Unresolved {
                        why: "resolves to /srv/\u{fffd}, which is not UTF-8".to_string(),
                    },
                ),
                status_answer(json!({"config_watch": {
                    "state": "unresolved", "why": "resolves to /srv/\u{fffd}, which is not UTF-8",
                }})),
            ),
            (
                ResponsePayload::List(ListResponse {
                    rows: vec![
                        attached("build", WireReactionKind::Spawn),
                        ListRow {
                            last_fired_at: None,
                            last_run: None,
                            fire_count: None,
                            dedup_suppressed_count: None,
                            settle_ms: Some(150),
                            ..attached("disc", WireReactionKind::Mint)
                        },
                        ListRow {
                            minted_by: Some(key(33)),
                            ..attached("disc@/srv/a", WireReactionKind::Spawn)
                        },
                        ListRow {
                            name: "off".to_string(),
                            state: None,
                            anchor: None,
                            last_fired_at: None,
                            last_run: None,
                            fire_count: None,
                            dedup_suppressed_count: None,
                            settle_ms: None,
                            reaction: None,
                            disabled: Some(DisabledSource::Runtime),
                            id: None,
                            minted_by: None,
                        },
                    ],
                }),
                json!({"kind": "list", "rows": [
                    {
                        "name": "build", "state": "batching", "anchor": "/srv/app\u{fffd}",
                        "last_fired_at": "1970-01-01T00:01:00Z",
                        "last_run": {"at": "1970-01-01T00:01:05Z", "commands": 4},
                        "fire_count": 7, "dedup_suppressed_count": 2, "settle_ms": 500,
                        "reaction": "spawn", "disabled": null, "id": id(11), "minted_by": null,
                    },
                    {
                        "name": "disc", "state": "batching", "anchor": "/srv/app\u{fffd}",
                        "last_fired_at": null, "last_run": null, "fire_count": null,
                        "dedup_suppressed_count": null, "settle_ms": 150, "reaction": "mint",
                        "disabled": null, "id": id(11), "minted_by": null,
                    },
                    {
                        "name": "disc@/srv/a", "state": "batching", "anchor": "/srv/app\u{fffd}",
                        "last_fired_at": "1970-01-01T00:01:00Z",
                        "last_run": {"at": "1970-01-01T00:01:05Z", "commands": 4},
                        "fire_count": 7, "dedup_suppressed_count": 2, "settle_ms": 500,
                        "reaction": "spawn", "disabled": null, "id": id(11),
                        "minted_by": id(33),
                    },
                    {
                        "name": "off", "state": null, "anchor": null, "last_fired_at": null,
                        "last_run": null, "fire_count": null, "dedup_suppressed_count": null,
                        "settle_ms": null, "reaction": null, "disabled": "runtime", "id": null,
                        "minted_by": null,
                    },
                ]}),
            ),
            (answer(details(idle())), block(json!({"state": "idle", "left_unread": null}))),
            (
                answer(details(StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) })),
                block(json!({"state": "idle", "left_unread": {"of": "whole"}})),
            ),
            (
                answer(details(StateAccount::Idle {
                    left_unread: Some(ScopeAccount::Paths(paths(
                        5,
                        &[b"/w/a\xff", b"/w/b\xff", b"/w/c\xff"],
                    ))),
                })),
                block(json!({
                    "state": "idle",
                    "left_unread": {
                        "of": "paths", "count": 5,
                        "first": ["/w/a\u{fffd}", "/w/b\u{fffd}", "/w/c\u{fffd}"],
                    },
                })),
            ),
            (
                answer(details(StateAccount::Parked { resumes_at: None })),
                block(json!({"state": "parked", "resumes_at": null})),
            ),
            (
                answer(details(StateAccount::Parked { resumes_at: Some(path(b"/srv\xff")) })),
                block(json!({"state": "parked", "resumes_at": "/srv\u{fffd}"})),
            ),
            (
                answer(details(StateAccount::Pending {
                    awaits: "incoming".into(),
                    under: path(b"/srv/data\xff"),
                    unwatchable: None,
                })),
                block(json!({
                    "state": "pending", "awaits": "incoming", "under": "/srv/data\u{fffd}",
                    "unwatchable": null,
                })),
            ),
            (
                answer(details(StateAccount::Pending {
                    awaits: "incoming".into(),
                    under: path(b"/srv/data\xff"),
                    unwatchable: Some(UnwatchableKind::Symlink),
                })),
                block(json!({
                    "state": "pending", "awaits": "incoming", "under": "/srv/data\u{fffd}",
                    "unwatchable": "symlink",
                })),
            ),
            (
                answer(details(StateAccount::Batching {
                    burst: burst(
                        opening(WindowTrigger::Event, Some(path(b"/srv/media/new\xff"))),
                        paths(4, &[b"/w/p\xff"]),
                    ),
                    reads_in_ms: 163,
                })),
                block(json!({
                    "state": "batching", "quiet_ms": 37, "opened_by": "event",
                    "opened_path": "/srv/media/new\u{fffd}", "window_ms": 200,
                    "deadline_in_ms": 9_000, "unread": {"count": 4, "first": ["/w/p\u{fffd}"]},
                    "reads_in_ms": 163,
                })),
            ),
            (
                answer(details(StateAccount::Batching {
                    burst: burst(None, paths(0, &[])),
                    reads_in_ms: 0,
                })),
                block(json!({
                    "state": "batching", "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []}, "reads_in_ms": 0,
                })),
            ),
            (
                answer(details(StateAccount::Verifying {
                    burst: burst(opening(WindowTrigger::Surprise, None), paths(0, &[])),
                    read_ms: 3_456,
                })),
                block(json!({
                    "state": "verifying", "quiet_ms": 37, "opened_by": "surprise",
                    "opened_path": null, "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []}, "read_ms": 3_456,
                })),
            ),
            (
                answer(details(StateAccount::Draining {
                    burst: burst(None, paths(0, &[])),
                    held_by: Sample {
                        count: 1_000,
                        first: vec![Holder::Watch("inner".into()), Holder::Removed("old".into())],
                    },
                })),
                block(json!({
                    "state": "draining", "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []},
                    "held_by": {"count": 1_000, "first": [{"watch": "inner"}, {"removed": "old"}]},
                })),
            ),
            (
                answer(details(StateAccount::Awaiting { commands, ended: 2 })),
                block(json!({"state": "awaiting", "commands": 4, "ended": 2})),
            ),
            (
                answer(details(StateAccount::Rebasing { read_ms: 12 })),
                block(json!({"state": "rebasing", "read_ms": 12})),
            ),
            (
                answer(WatchDetails {
                    unwatched: UnwatchedAccount {
                        unannounced: ClassSet::CONTENT,
                        entries: paths(181, &[b"/w/d219\xff", b"/w/d220\xff", b"/w/d221\xff"]),
                    },
                    ..details(idle())
                }),
                block(json!({
                    "state": "idle", "left_unread": null,
                    "unwatched": {
                        "unannounced": ["content"], "count": 181,
                        "first": ["/w/d219\u{fffd}", "/w/d220\u{fffd}", "/w/d221\u{fffd}"],
                    },
                })),
            ),
            (
                answer(WatchDetails {
                    name: "disc@/srv/a".to_string(),
                    minted_by: Some(key(9)),
                    ..details(idle())
                }),
                block(json!({
                    "state": "idle", "left_unread": null, "name": "disc@/srv/a",
                    "minted_by": id(9),
                })),
            ),
            (
                answer(WatchDetails {
                    reaction: WireReaction::Spawn {
                        scope: EffectScope::SubtreeRoot,
                        events: ClassSet::DEFAULT_SUBTREE_ROOT,
                        program: vec!["[0] exec /bin/true".to_string()],
                        last_fired_at: Some(at(60)),
                        last_run: Some(WireLastRun {
                            at: at(65),
                            commands,
                            failures: Some(Failures {
                                count: NonZeroU32::MIN,
                                last: Termination::Exit { code: 1 },
                            }),
                        }),
                        fire_count: 7,
                        dedup_suppressed_count: 2,
                        absorb: Some(WireAbsorbWindow {
                            expiry: at(3_600),
                            mode: AbsorbMode::PersistUntil,
                        }),
                        absorb_count: 1,
                    },
                    ..details(idle())
                }),
                block(json!({
                    "state": "idle", "left_unread": null,
                    "program": ["[0] exec /bin/true"], "last_fired_at": "1970-01-01T00:01:00Z",
                    "last_run": {
                        "at": "1970-01-01T00:01:05Z", "commands": 4,
                        "failed": 1, "last": {"kind": "exit", "code": 1},
                    },
                    "fire_count": 7, "dedup_suppressed_count": 2,
                    "absorb": {"expiry": "1970-01-01T01:00:00Z", "mode": "persist_until"},
                    "absorb_count": 1,
                })),
            ),
            (
                answer(WatchDetails {
                    settle_ms: 150,
                    max_settle_ms: 2_000,
                    reaction: WireReaction::Mint {
                        minted_settle_ms: 500,
                        minted_max_settle_ms: 7_200_000,
                        minted_scope: EffectScope::PerStableFile,
                        minted_events: ClassSet::DEFAULT_PER_FILE,
                        minted_program: vec!["[0] exec /bin/true".to_string()],
                        minted_live: 3,
                        minted_absorbing: None,
                    },
                    ..details(idle())
                }),
                json!({
                    "kind": "show", "status": "active", "name": "foo", "id": id(1),
                    "state": "idle", "left_unread": null,
                    "anchor": "/srv/app\u{fffd}",
                    "unwatched": {"unannounced": [], "count": 0, "first": []},
                    "settle_ms": 150, "max_settle_ms": 2_000, "minted_by": null, "reaction": "mint",
                    "minted_settle_ms": 500, "minted_max_settle_ms": 7_200_000,
                    "minted_scope": "per_stable_file",
                    "minted_events": ["structure", "content", "metadata"],
                    "minted_program": ["[0] exec /bin/true"], "minted_live": 3,
                    "minted_absorbing": null,
                }),
            ),
            (
                answer(WatchDetails {
                    settle_ms: 150,
                    max_settle_ms: 2_000,
                    reaction: WireReaction::Mint {
                        minted_settle_ms: 500,
                        minted_max_settle_ms: 7_200_000,
                        minted_scope: EffectScope::PerStableFile,
                        minted_events: ClassSet::DEFAULT_PER_FILE,
                        minted_program: vec!["[0] exec /bin/true".to_string()],
                        minted_live: 3,
                        minted_absorbing: Some(WireMintedAbsorbing {
                            armed: 2,
                            last: WireAbsorbWindow {
                                expiry: at(3_600),
                                mode: AbsorbMode::ConsumeOnFirst,
                            },
                        }),
                    },
                    ..details(idle())
                }),
                json!({
                    "kind": "show", "status": "active", "name": "foo", "id": id(1),
                    "state": "idle", "left_unread": null,
                    "anchor": "/srv/app\u{fffd}",
                    "unwatched": {"unannounced": [], "count": 0, "first": []},
                    "settle_ms": 150, "max_settle_ms": 2_000, "minted_by": null, "reaction": "mint",
                    "minted_settle_ms": 500, "minted_max_settle_ms": 7_200_000,
                    "minted_scope": "per_stable_file",
                    "minted_events": ["structure", "content", "metadata"],
                    "minted_program": ["[0] exec /bin/true"], "minted_live": 3,
                    "minted_absorbing": {
                        "armed": 2, "expiry": "1970-01-01T01:00:00Z", "mode": "consume_on_first",
                    },
                }),
            ),
            (
                ResponsePayload::Show(ShowResponse::Disabled {
                    name: "foo".to_string(),
                    source: DisabledSource::Runtime,
                }),
                json!({"kind": "show", "status": "disabled", "name": "foo", "source": "runtime"}),
            ),
            (
                ResponsePayload::Show(ShowResponse::Unknown { name: "foo".to_string() }),
                json!({"kind": "show", "status": "unknown", "name": "foo"}),
            ),
            (
                ResponsePayload::SubscribeAck { id: None },
                json!({"kind": "subscribe_ack", "id": null}),
            ),
            (
                ResponsePayload::SubscribeAck { id: Some(key(7)) },
                json!({"kind": "subscribe_ack", "id": id(7)}),
            ),
            (
                ResponsePayload::Err {
                    code: WireErrorCode::UnknownWatch,
                    error: "no watch named foo".to_string(),
                },
                json!({"kind": "err", "code": "unknown_watch", "error": "no watch named foo"}),
            ),
        ]
    }

    /// `status`'s answer of a daemon that never reloaded, keeps no share of kernel watches and
    /// watches its config file, with `keys` set over it.
    fn status_answer(keys: Value) -> Value {
        let Value::Object(keys) = keys else { panic!("a row sets its keys in an object") };
        let mut answer = json!({
            "kind": "status", "uptime_secs": 90_061, "start_wall": "1970-01-01T00:00:00Z",
            "reload_count": 0, "attached_count": 12, "watch_disabled_toml": 1,
            "watch_disabled_runtime": 2, "watch_active": 4, "discovery_attached": 5,
            "kernel_watch_held": 1_024, "kernel_watch_share": null,
            "config_path": "/etc/specter.toml\u{fffd}", "config_watch": {"state": "watched"},
            "socket_path": "/run/specter.sock\u{fffd}",
        });
        for (key, value) in keys {
            answer[key] = value;
        }
        answer
    }

    /// `show`'s block of the watch `foo`, which runs a program and never fired, with `keys`, its
    /// state's among them, set over it.
    fn block(keys: Value) -> Value {
        let Value::Object(keys) = keys else { panic!("a row sets its keys in an object") };
        let mut block = json!({
            "kind": "show", "status": "active", "name": "foo", "id": id(1),
            "anchor": "/srv/app\u{fffd}",
            "unwatched": {"unannounced": [], "count": 0, "first": []}, "settle_ms": 500,
            "minted_by": null, "reaction": "spawn", "scope": "subtree_root",
            "max_settle_ms": 3_600_000, "events": ["structure", "content"], "program": [],
            "last_fired_at": null, "last_run": null, "fire_count": 0,
            "dedup_suppressed_count": 0, "absorb": null, "absorb_count": 0,
        });
        for (key, value) in keys {
            block[key] = value;
        }
        block
    }
}
