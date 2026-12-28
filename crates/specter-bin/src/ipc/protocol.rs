//! The operator's request and every answer, with each type an answer holds that no line does. A
//! line's types, and the [`WireTime`] a line and an answer both carry, are [`super::wire`]'s.
//!
//! [`ResponsePayload`] is internally tagged on `kind`; every variant flattens into a single JSON
//! object keyed by `kind`, symmetric with a line's `diag` tag ([`super::wire::WireLine`]). Operators
//! filter the entire wire surface with one `jq` pattern.

use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use specter_core::{
    AbsorbAccount, Action, ClassSet, ConfigRefusal, DiagnosticTag, EffectScope, Failures,
    LossyPath, ReloadTrigger, Sample, StateAccount, StateLabel, SubtreeScan, UnwatchableKind,
    UnwatchedAccount, WatchName,
};

use super::framing::InfallibleSerialize;
use super::wire::WireTime;
use std::num::NonZeroU32;
use std::sync::Arc;

/// Operator-facing wire request — the shape the daemon parses from the socket and the client
/// constructs at write time.
///
/// A watch is asked for by its name, as every answer and line tells it. The name is a text here,
/// where theirs is a [`WatchName`]: whose it is, if anyone's, is the daemon's to find.
///
/// Tagged internally on `op`; both the tag value and the field names use `snake_case` so the wire
/// form matches the operator vocabulary (`{"op":"status"}`, `{"op":"show","name":"foo"}`).
///
/// Unknown-field strictness lives at the wire boundary, not on the type:
/// [`crate::ipc::framing::parse_strict`] round-trip-validates every incoming request line so a typoed
/// JSON (`{"op":"subscribe","names":"build"}`) reaches the handler as [`WireErrorCode::Malformed`]
/// rather than silently dropping the typo'd field. The boundary discipline applies uniformly to
/// `WireRequest` (daemon read) and [`ResponsePayload`] (client read).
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
    /// of firing (the signal that an expected replication is absorbed). `duration_ms` is the window
    /// length: `None` ⇒ the engine's default (one `settle` interval, consume-on-first); `Some(ms)`
    /// ⇒ a time-boxed window. The wire has no `Duration` type, so the duration rides as a scalar
    /// millisecond count (matching [`WireTime`]'s hand-rolled-scalar discipline); the driver rebuilds
    /// the `Duration` before lifting `Input::ArmAbsorb`.
    Absorb {
        name: CompactString,
        #[serde(default)]
        duration_ms: Option<u64>,
    },
    Reload,
    /// Subscribe to the diagnostic stream: to the lines about the watch `name` names, and about each
    /// match of it, or to every line where it names none. The name is looked up as the connection
    /// subscribes, so no line about the watch falls between the two, and kept: the stream goes on
    /// under it whichever watch has it.
    Subscribe {
        #[serde(default)]
        name: Option<CompactString>,
        /// The tags the stream is held to; none holds it to no tag.
        #[serde(default)]
        tags: Vec<DiagnosticTag>,
    },
}

/// A request cannot fail to serialize: a verb's word, a name and a tag are a `serialize_str`, a
/// duration a `serialize_u64`, and no field uses a `serialize_with` adapter that could fail. Every
/// shape a request takes is a pinned row, which `a_request_crosses_the_wire_and_back_as_its_row`
/// writes through [`crate::ipc::framing::encode_line`].
impl InfallibleSerialize for WireRequest {}

/// Operator-facing response.
///
/// Internally tagged on `kind`, `snake_case`. Every variant serializes as a flat JSON object —
/// newtype-around-struct variants (`Status`, `List`, `Show`) inline their carrier's fields next to
/// `"kind"`; the struct variant (`Err`) carries its own fields; the unit variant (`Ok`) only the tag.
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
    /// What was asked is done: a verb that moves something, or a subscribe, whose lines follow.
    Ok,
    /// Boxed, as [`WatchStatus::Attached`] is: it outweighs every other many times over.
    Status(Box<StatusResponse>),
    List(ListResponse),
    Show(ShowResponse),
    /// Structured error: `code` is a closed-set [`WireErrorCode`] vocabulary the daemon emits —
    /// clients branch on it. `error` is the human-readable amplification.
    Err {
        code: WireErrorCode,
        error: String,
    },
}

/// An answer cannot fail to serialize: a string it carries — a time, a word, a name, a glob, an
/// argument — is a `serialize_str`, a path a `collect_str` of a `Display` that fails only where its
/// writer does, a number, a command's `timeout` among them, a `serialize_u64` or a derive's, and a
/// mask a sequence of its words; a payload a tag goes beside, and a value flattened into another,
/// is written as an object. Every shape an answer takes is a pinned row, which
/// `an_answer_crosses_the_wire_and_back_as_its_row` writes through
/// [`crate::ipc::framing::encode_line`].
impl InfallibleSerialize for ResponsePayload {}

/// Closed-set error vocabulary for [`ResponsePayload::Err::code`]: a client prints a code as the
/// word the daemon sent (`specter <verb>: <code>: <error>`), and scripts branch on it.
///
/// A code of no row fails the client's read of the whole answer, which the verb says, so a client
/// never takes a code it does not know for one it does. Request/response carriers favor strictness;
/// diagnostic fan-out favors forgiveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireErrorCode {
    /// Nothing has the name the verb was asked of: no `[[watch]]`, and no match of a dynamic watch.
    UnknownWatch,
    /// The block of the name is off, and `error` says by whose word: there is no watch for a
    /// subscribe to follow, or `enable` took `disable`'s word back and the file's stands.
    Disabled,
    /// `disable`, `enable` or `absorb` named a match, which no block declares: its dynamic watch's
    /// next walk would find it again. The verbs take that one's name, which `error` says.
    IsAMatch,
    /// `reload` found a config the daemon refuses — unreadable, not TOML, or invalid — and runs on
    /// the one it holds. `error` says each mistake by the file and its line there.
    ReloadRefused,
    /// The daemon cannot take the connection: its cap of concurrent operator clients is reached, or
    /// it has no descriptor free.
    Busy,
    /// Request line failed JSON parse, or carries an unknown `op`.
    Malformed,
    /// `subscribe` on a connection whose client had subscribed: the first subscription stands.
    AlreadySubscribed,
    /// A stop has begun, and the verbs that move the engine (`disable`, `enable`, `absorb`, `reload`)
    /// are refused: this daemon will not take them, and the next one may. The verbs that read and a
    /// subscribe are answered still, so an operator can `specter tail` the stop.
    ShuttingDown,
}

specter_core::words!(WireErrorCode {
    UnknownWatch: "unknown_watch",
    Disabled: "disabled",
    IsAMatch: "is_a_match",
    ReloadRefused: "reload_refused",
    Busy: "busy",
    Malformed: "malformed",
    AlreadySubscribed: "already_subscribed",
    ShuttingDown: "shutting_down"
});

/// By whose word a `[[watch]]` is off, as the loader judges it
/// ([`Loader::disabled_source`](crate::loader::Loader::disabled_source)), so an operator tells what
/// they held off by a verb from what the file does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DisabledSource {
    /// `specter disable`'s, until `enable`, or until a reload takes a file without the block.
    Runtime,
    /// The file's alone (`enabled = false`), until a reload takes one that enables it.
    Toml,
}

specter_core::words!(DisabledSource { Runtime: "runtime", Toml: "toml" });

/// `specter status` response — the daemon's uptime and reloads, what it holds, and the config file
/// and socket it runs on.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct StatusResponse {
    /// Seconds from `start_wall` to the answer, by the same clock, so that the two add up.
    pub(crate) uptime_secs: u64,
    /// Wall-clock of daemon boot.
    pub(crate) start_wall: WireTime,
    /// Cumulative successful reloads (SIGHUP + auto-reload + IPC).
    pub(crate) reload_count: u64,
    /// The last of them. `None` before the first.
    pub(crate) last_reload: Option<WireLastReload>,
    /// The operator's watches the engine holds, each match of a dynamic watch among them.
    pub(crate) attached_count: usize,
    /// The blocks the file alone holds off ([`DisabledSource::Toml`]).
    pub(crate) watch_disabled_toml: usize,
    /// The blocks `specter disable` holds off, the file as well or not ([`DisabledSource::Runtime`]).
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
    /// What the last reload refused that file for. `None` where it took the file, and before the
    /// first.
    pub(crate) config_refused: Option<WireLastRefusal>,
    /// UNIX-socket path the IPC server is bound to.
    pub(crate) socket_path: LossyPath,
}

/// When a reload last took the config file, and what asked for it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastReload {
    pub(crate) at: WireTime,
    pub(crate) via: ReloadTrigger,
}

/// When a reload last refused the config file, and for what: its mistakes, the first few of them
/// told.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastRefusal {
    pub(crate) at: WireTime,
    #[serde(flatten)]
    pub(crate) refusals: Sample<ConfigRefusal>,
}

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

/// `specter list` response — every attached watch, each match of a dynamic watch among them, and
/// every runtime- and TOML-disabled watch: one row per name, alphabetically.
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
    pub(crate) name: WatchName,
    /// Eight-phase operator-display state. `None` for non-attached rows.
    pub(crate) state: Option<StateLabel>,
    /// Anchor path. `None` for non-attached rows (no watch, no resource).
    pub(crate) anchor: Option<LossyPath>,
    /// Wall-clock of the watch's last Effect emission. `None` for a never-fired watch, `mint` rows,
    /// and non-attached rows.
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
    /// Which reaction kind this row's watch carries — `spawn` (runs its actions) or `mint` (a
    /// discovery template; its row's fire-stat `None`s are structural, not "never fired"). `None`
    /// for non-attached rows.
    pub(crate) reaction: Option<WireReactionKind>,
    /// Disable-source discriminator. `None` for attached rows.
    pub(crate) disabled: Option<DisabledSource>,
}

/// `specter show <name>` response: what the daemon knows of the watch, then its block, whole. A name
/// nothing has is refused, as by every verb ([`WireErrorCode::UnknownWatch`]).
///
/// One flat object: `kind` is the answer's tag, `status` the watch's, and no key stands for two of
/// its parts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ShowResponse {
    pub(crate) name: WatchName,
    pub(crate) watch_kind: WireWatchKind,
    #[serde(flatten)]
    pub(crate) status: WatchStatus,
    #[serde(flatten)]
    pub(crate) block: WireBlock,
}

/// What a watch is of: one path, a pattern, or one match of a pattern.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireWatchKind {
    Static,
    Dynamic,
    Match,
}

specter_core::words!(WireWatchKind { Static: "static", Dynamic: "dynamic", Match: "match" });

/// Whether a watch is on.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum WatchStatus {
    /// The engine holds it. Boxed: it outweighs the other many times over.
    Attached(Box<WatchDetails>),
    /// It is off, by `disabled`'s word.
    Disabled { disabled: DisabledSource },
}

/// What the engine says of a watch it holds.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WatchDetails {
    /// Its state and what it waits for. A dynamic watch's is of its walk for matches, whose pace is
    /// the daemon's own and not its block's.
    #[serde(flatten)]
    pub(crate) state: StateAccount,
    /// The path it watches, there or not: where its block's leads, a pattern's up to its first glob,
    /// or, a match's, its own place.
    pub(crate) anchor: LossyPath,
    /// What no kernel watch speaks for on its tree. A dynamic watch's tree is the directories it
    /// looks for matches in; each match says its own.
    pub(crate) unwatched: UnwatchedAccount,
    #[serde(flatten)]
    pub(crate) reaction: WireReaction,
}

/// What a watch's reaction has left ([`specter_engine::ReactionAccount`]): its runs, or, of a dynamic
/// watch, which runs nothing itself, the matches it holds. No tag parts the two: each has a key the
/// other lacks.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum WireReaction {
    Spawn {
        /// Wall-clock of the last Effect emission. `None` until the first fire.
        last_fired_at: Option<WireTime>,
        /// How the last run ended, and when. `None` until a first run has ended.
        last_run: Option<WireLastRun>,
        /// Cumulative fires — per-leaf for `PerStableFile`, per-burst for `SubtreeRoot`.
        fire_count: u64,
        /// Cumulative bursts that woke and owed no run, the view equal to the baseline.
        suppressed_count: u64,
        /// Folds the watch has absorbed — the fold counterpart of `fire_count`.
        absorb_count: u64,
        /// The watch's `absorb` window; `None` where it takes in nothing
        /// ([`specter_engine::WatchAccount::absorb_windows`]).
        absorb: Option<AbsorbAccount>,
    },
    Mint {
        /// How many matches it holds.
        matches: usize,
        /// The `absorb` windows across them; `None` where there is none.
        absorb: Option<WireMatchesAbsorb>,
    },
}

/// The `absorb` windows across a dynamic watch's matches: how many, and the one that ends last.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireMatchesAbsorb {
    /// Matches whose watch tells of a window.
    pub(crate) armed: usize,
    /// The window that ends last, its keys inline beside `armed`.
    #[serde(flatten)]
    pub(crate) last: AbsorbAccount,
}

/// How a watch's last run ended, and when its last command completed: how many commands it handed
/// out, and beside them the failures among them, where any failed. The `last_run` of a watch that
/// runs actions, on `show` and `list` ([`WireReaction::Spawn`], [`ListRow`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct WireLastRun {
    pub(crate) at: WireTime,
    pub(crate) commands: NonZeroU32,
    #[serde(flatten)]
    pub(crate) failures: Option<Failures>,
}

/// A `[[watch]]` in the file's keys, each as it runs: one the file leaves out at its default, a list
/// of globs sorted, each once, `recursive = false` as the one level of `max_depth` it is, and a
/// duration in milliseconds. A match's is its dynamic watch's.
///
/// Each conditional its `actions` nest is two levels of JSON, and a client's reader takes 128: past
/// some sixty deep, the answer cannot be read.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WireBlock {
    /// Its path, or its pattern whole.
    pub(crate) path: String,
    pub(crate) scope: EffectScope,
    pub(crate) events: ClassSet,
    #[serde(flatten)]
    pub(crate) scan: SubtreeScan,
    pub(crate) settle_ms: u64,
    pub(crate) max_settle_ms: u64,
    pub(crate) actions: Arc<[Action]>,
}

/// Which kind of watch a row describes, without its payload: `list`'s `reaction`, which says why a
/// `mint` row's fire columns are empty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireReactionKind {
    Spawn,
    Mint,
}

specter_core::words!(WireReactionKind { Spawn: "spawn", Mint: "mint" });

#[cfg(test)]
mod tests {
    use super::{
        DisabledSource, ListResponse, ListRow, ResponsePayload, ShowResponse, StatusResponse,
        WatchDetails, WatchStatus, WireBlock, WireConfigWatch, WireErrorCode, WireLastRefusal,
        WireLastReload, WireLastRun, WireMatchesAbsorb, WireReaction, WireReactionKind,
        WireRequest, WireWatchKind,
    };
    use crate::ipc::framing::{encode_line, parse_strict};
    use crate::ipc::wire::WireTime;
    use compact_str::CompactString;
    use serde_json::{Value, json};
    use specter_core::testkit::{exec, globs, watch_name};
    use specter_core::{
        AbsorbAccount, AbsorbMode, Action, BurstAccount, ClassSet, ConfigRefusal, DiagnosticTag,
        EffectScope, ExecAction, Failures, Holder, LossyPath, MultiStage, ReloadTrigger, Sample,
        ScopeAccount, StateAccount, StateLabel, SubtreeScan, Termination, UnwatchableKind,
        UnwatchedAccount, WindowAccount, WindowTrigger,
    };
    use std::ffi::OsStr;
    use std::num::NonZeroU32;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    /// Each shape a request takes crosses the wire as the JSON its row spells, in the bytes a client
    /// frames, and what the daemon's strict read takes from those bytes writes them again: no shape
    /// fails to serialize, and none reads back as another.
    #[test]
    fn a_request_crosses_the_wire_and_back_as_its_row() {
        for (request, json) in requests() {
            let bytes = encode_line(&request);
            let written: Value = serde_json::from_slice(&bytes).expect("a request is JSON");
            assert_eq!(written, json, "{request:?}");
            let read: WireRequest = parse_strict(&bytes).expect("the daemon reads it");
            assert_eq!(str::from_utf8(&encode_line(&read)), str::from_utf8(&bytes));
        }
    }

    /// A client of the socket's own may leave out a key that holds none: an `absorb` of no duration
    /// and a stream of every line read as the binary's client writes them.
    #[test]
    fn a_request_may_leave_out_a_key_that_holds_none() {
        for (short, whole) in [
            (
                json!({"op": "absorb", "name": "build"}),
                json!({"op": "absorb", "name": "build", "duration_ms": null}),
            ),
            (json!({"op": "subscribe"}), json!({"op": "subscribe", "name": null, "tags": []})),
        ] {
            let read: WireRequest =
                parse_strict(short.to_string().as_bytes()).expect("the daemon reads it");
            assert_eq!(serde_json::to_value(&read).expect("a request is JSON"), whole);
        }
    }

    /// An `op` no verb has, and a tag no line has, fail the parse: the wire surface refuses to
    /// silently match nothing. The refusal of a tag names every tag there is.
    #[test]
    fn wire_request_rejects_an_unknown_op_or_tag() {
        assert!(serde_json::from_str::<WireRequest>(r#"{"op":"sub_fire"}"#).is_err());
        assert!(serde_json::from_str::<WireRequest>(r#"{"op":"STATUS"}"#).is_err());
        assert!(serde_json::from_str::<WireRequest>(r"{}").is_err());

        let refusal =
            serde_json::from_str::<WireRequest>(r#"{"op":"subscribe","tags":["_missed"]}"#)
                .expect_err("the marker's word is no line's tag")
                .to_string();
        assert!(refusal.contains("`_missed`") && refusal.contains("`watch_fired`"), "{refusal}");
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
    /// shape fails to serialize, none writes a key twice, and none reads back as another.
    #[test]
    fn an_answer_crosses_the_wire_and_back_as_its_row() {
        for (answer, json) in answers() {
            let bytes = encode_line(&answer);
            let written: Value = serde_json::from_slice(&bytes).expect("an answer is JSON");
            assert_eq!(written, json, "{answer:?}");
            // A `Value` keeps one of a key two flattened parts write, and says it in fewer bytes.
            assert_eq!(written.to_string().len() + 1, bytes.len(), "{answer:?}");
            let read: ResponsePayload = parse_strict(&bytes).expect("a client reads it");
            assert_eq!(str::from_utf8(&encode_line(&read)), str::from_utf8(&bytes));
        }
    }

    /// `docs/control.md`'s *Error codes* holds one row for each code, in the order the enum declares
    /// them, so a code added, renamed or removed moves the reference with it.
    #[test]
    fn the_reference_says_what_each_code_means() {
        let reference = include_str!("../../../../docs/control.md");
        let codes = reference.split("\n## Error codes\n").nth(1).expect("control.md has its codes");
        let table = codes.split("\n## ").next().expect("they end at the next section");
        let rows: Vec<&str> = table
            .lines()
            .filter_map(|row| Some(row.strip_prefix("| `")?.split_once('`')?.0))
            .collect();
        assert_eq!(rows, WireErrorCode::ALL.map(WireErrorCode::as_str));
    }

    /// A watch's answer says its state in its label's word, the word `list` says it in, and the rows
    /// show every state: one with no row fails here.
    #[test]
    fn the_pinned_answers_say_every_state_in_its_word() {
        let mut labels = Vec::new();
        for (answer, json) in answers() {
            let ResponsePayload::Show(ShowResponse {
                status: WatchStatus::Attached(details), ..
            }) = answer
            else {
                continue;
            };
            let label = details.state.label();
            assert_eq!(json["state"], label.as_str(), "{json}");
            labels.push(label);
        }
        for label in StateLabel::ALL {
            assert!(labels.contains(&label), "no row shows a watch {label}");
        }
    }

    /// A client refuses an answer to `show` that its types do not hold: a key they lack, as one of
    /// another kind of watch is, however deep its actions nest; and what no config makes, a pipe of
    /// one stage, an action of no kind, an argument or a glob that is none. Serde passes over a key
    /// where a type is flattened or reads under no tag, so the walk of [`parse_strict`] is all that
    /// holds the first.
    #[test]
    fn a_show_answer_its_types_do_not_hold_is_refused() {
        let (_, whole) = answers()
            .into_iter()
            .find(|(_, json)| json["max_depth"].is_u64())
            .expect("a row's block writes every key");
        let stage = || json!({"exec": ["tar"], "timeout_ms": 1});
        let no_action = "data did not match any variant of untagged enum Action";
        for (object, key, value, why) in [
            ("", "matches", json!(3), "unknown field `matches` at ``"),
            ("/actions/0", "stray", json!(1), "unknown field `stray` at `.actions[0]`"),
            (
                "/actions/1/then/0/pipe/1",
                "stray",
                json!(1),
                "unknown field `stray` at `.actions[1].then[0].pipe[1]`",
            ),
            ("/actions/1/then/0", "pipe", json!([stage()]), no_action),
            ("", "actions", json!([{"run": ["tar"]}]), no_action),
            ("/actions/0", "exec", json!(["${specter.paht}"]), no_action),
            ("", "include", json!(["[bad"]), "is no glob: unclosed character class; missing ']'"),
        ] {
            let mut forged = whole.clone();
            forged.pointer_mut(object).expect("the answer holds the object")[key] = value;
            let refusal = parse_strict::<ResponsePayload>(forged.to_string().as_bytes())
                .expect_err("the strict read refuses it");
            assert_eq!(refusal.to_string(), why, "{object}/{key}");
        }
    }

    /// Each shape a request takes, beside the JSON a client writes for it: a verb a row, in the order
    /// its type declares them in, and a second where a key may hold none.
    fn requests() -> Vec<(WireRequest, Value)> {
        let name = || CompactString::const_new("build");
        let tags = || vec![DiagnosticTag::WatchFired, DiagnosticTag::WatchDetached];
        vec![
            (WireRequest::Status, json!({"op": "status"})),
            (WireRequest::List, json!({"op": "list"})),
            (WireRequest::Show { name: name() }, json!({"op": "show", "name": "build"})),
            (WireRequest::Disable { name: name() }, json!({"op": "disable", "name": "build"})),
            (WireRequest::Enable { name: name() }, json!({"op": "enable", "name": "build"})),
            (
                WireRequest::Absorb { name: name(), duration_ms: Some(30_000) },
                json!({"op": "absorb", "name": "build", "duration_ms": 30_000}),
            ),
            (
                WireRequest::Absorb { name: name(), duration_ms: None },
                json!({"op": "absorb", "name": "build", "duration_ms": null}),
            ),
            (WireRequest::Reload, json!({"op": "reload"})),
            (
                WireRequest::Subscribe { name: Some(name()), tags: tags() },
                json!({
                    "op": "subscribe", "name": "build", "tags": ["watch_fired", "watch_detached"],
                }),
            ),
            (
                WireRequest::Subscribe { name: None, tags: vec![] },
                json!({"op": "subscribe", "name": null, "tags": []}),
            ),
        ]
    }

    /// Each shape an answer takes, beside the JSON the daemon writes for it.
    ///
    /// A row holds a shape no other row holds: a key, a tag's word, an item of a list, or a `null`
    /// where a value can stand; a word a field holds is its enum's row in the words' table
    /// (`wire::tests::a_variant_crosses_the_wire_as_its_word`). An answer's rows sit together, in
    /// the order its type declares its variants in. A `status` row is a daemon's that never reloaded
    /// and watches its config file, but for what the row sets: a reload; each other state of that
    /// watch; the file refused, read or not. A `show` row is a static watch's that never fired, its
    /// block bare, but for what the row sets: each state; what holds no kernel watch; a run; each
    /// other kind of watch; one that is off; a block that writes every key. Every path ends in a
    /// byte that is not UTF-8, which the answer says as U+FFFD, but for a block's, which is text.
    fn answers() -> Vec<(ResponsePayload, Value)> {
        let path = |bytes: &[u8]| LossyPath::from(Path::new(OsStr::from_bytes(bytes)));
        let paths = |count, first: &[&[u8]]| Sample {
            count,
            first: first.iter().map(|bytes| path(bytes)).collect(),
        };
        let at = |secs| WireTime::from(UNIX_EPOCH + Duration::from_secs(secs));
        let commands = NonZeroU32::new(4).expect("four");
        let details = |state| WatchDetails {
            state,
            anchor: path(b"/srv/app\xff"),
            unwatched: UnwatchedAccount { unannounced: ClassSet::EMPTY, entries: paths(0, &[]) },
            reaction: WireReaction::Spawn {
                last_fired_at: None,
                last_run: None,
                fire_count: 0,
                suppressed_count: 0,
                absorb_count: 0,
                absorb: None,
            },
        };
        let idle = || StateAccount::Idle { left_unread: None };
        let watched = |details| ShowResponse {
            name: watch_name("foo"),
            watch_kind: WireWatchKind::Static,
            status: WatchStatus::Attached(Box::new(details)),
            block: WireBlock {
                path: "/srv/app".to_owned(),
                scope: EffectScope::SubtreeRoot,
                events: ClassSet::DEFAULT_SUBTREE_ROOT,
                scan: SubtreeScan::default(),
                settle_ms: 500,
                max_settle_ms: 3_600_000,
                actions: Arc::default(),
            },
        };
        let show = |details| ResponsePayload::Show(watched(details));
        let opening =
            |opened_by, opened_path| Some(WindowAccount { quiet_ms: 37, opened_by, opened_path });
        let burst =
            |opened, unread| BurstAccount { opened, window_ms: 200, deadline_in_ms: 9_000, unread };
        let fresh = || StatusResponse {
            uptime_secs: 90_061,
            start_wall: at(0),
            reload_count: 0,
            last_reload: None,
            attached_count: 12,
            watch_disabled_toml: 1,
            watch_disabled_runtime: 2,
            watch_active: 4,
            discovery_attached: 5,
            kernel_watch_held: 1_024,
            kernel_watch_share: None,
            config_path: path(b"/etc/specter.toml\xff"),
            config_watch: WireConfigWatch::Watched,
            config_refused: None,
            socket_path: path(b"/run/specter.sock\xff"),
        };
        let status = |status| ResponsePayload::Status(Box::new(status));
        let refused = |line| {
            let why = "path `x` must be absolute".to_owned();
            let refusals = Sample { count: 4, first: vec![ConfigRefusal { line, why }] };
            Some(WireLastRefusal { at: at(180), refusals })
        };
        let attached = |name: &str, reaction| ListRow {
            name: watch_name(name),
            state: Some(StateLabel::Batching),
            anchor: Some(path(b"/srv/app\xff")),
            last_fired_at: Some(at(60)),
            last_run: Some(WireLastRun { at: at(65), commands, failures: None }),
            fire_count: Some(7),
            dedup_suppressed_count: Some(2),
            settle_ms: Some(500),
            reaction: Some(reaction),
            disabled: None,
        };
        let due = |argv: &[&str]| ExecAction { timeout: Duration::from_secs(90), ..exec(argv) };
        let pipe = MultiStage::new(vec![due(&["tar"]), due(&["ssh", "it's \"x\"\n"])]);
        let pipe = pipe.expect("two stages");
        vec![
            (ResponsePayload::Ok, json!({"kind": "ok"})),
            (status(fresh()), status_answer(json!({}))),
            (
                status(StatusResponse {
                    reload_count: 3,
                    last_reload: Some(WireLastReload { at: at(120), via: ReloadTrigger::Sighup }),
                    kernel_watch_share: Some(8_192),
                    ..fresh()
                }),
                status_answer(json!({
                    "reload_count": 3,
                    "last_reload": {"at": "1970-01-01T00:02:00Z", "via": "sighup"},
                    "kernel_watch_share": 8_192,
                })),
            ),
            (
                status(StatusResponse {
                    config_watch: WireConfigWatch::Pending {
                        awaits: "specter.toml".into(),
                        under: path(b"/etc\xff"),
                        unwatchable: None,
                    },
                    ..fresh()
                }),
                status_answer(json!({"config_watch": {
                    "state": "pending", "awaits": "specter.toml", "under": "/etc\u{fffd}",
                    "unwatchable": null,
                }})),
            ),
            (
                status(StatusResponse {
                    config_watch: WireConfigWatch::Pending {
                        awaits: "specter.toml".into(),
                        under: path(b"/etc\xff"),
                        unwatchable: Some(UnwatchableKind::Symlink),
                    },
                    ..fresh()
                }),
                status_answer(json!({"config_watch": {
                    "state": "pending", "awaits": "specter.toml", "under": "/etc\u{fffd}",
                    "unwatchable": "symlink",
                }})),
            ),
            (
                status(StatusResponse {
                    config_watch: WireConfigWatch::Parked { resumes_at: None },
                    ..fresh()
                }),
                status_answer(json!({"config_watch": {"state": "parked", "resumes_at": null}})),
            ),
            (
                status(StatusResponse {
                    config_watch: WireConfigWatch::Parked { resumes_at: Some(path(b"/etc\xff")) },
                    ..fresh()
                }),
                status_answer(json!({
                    "config_watch": {"state": "parked", "resumes_at": "/etc\u{fffd}"},
                })),
            ),
            (
                status(StatusResponse { config_watch: WireConfigWatch::Off, ..fresh() }),
                status_answer(json!({"config_watch": {"state": "off"}})),
            ),
            (
                status(StatusResponse {
                    config_watch: WireConfigWatch::Unresolved {
                        why: "resolves to /srv/\u{fffd}, which is not UTF-8".to_string(),
                    },
                    ..fresh()
                }),
                status_answer(json!({"config_watch": {
                    "state": "unresolved", "why": "resolves to /srv/\u{fffd}, which is not UTF-8",
                }})),
            ),
            (
                status(StatusResponse { config_refused: refused(Some(3)), ..fresh() }),
                status_answer(json!({"config_refused": {
                    "at": "1970-01-01T00:03:00Z", "count": 4,
                    "first": [{"line": 3, "why": "path `x` must be absolute"}],
                }})),
            ),
            (
                status(StatusResponse { config_refused: refused(None), ..fresh() }),
                status_answer(json!({"config_refused": {
                    "at": "1970-01-01T00:03:00Z", "count": 4,
                    "first": [{"line": null, "why": "path `x` must be absolute"}],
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
                            name: watch_name("off"),
                            state: None,
                            anchor: None,
                            last_fired_at: None,
                            last_run: None,
                            fire_count: None,
                            dedup_suppressed_count: None,
                            settle_ms: None,
                            reaction: None,
                            disabled: Some(DisabledSource::Runtime),
                        },
                    ],
                }),
                json!({"kind": "list", "rows": [
                    {
                        "name": "build", "state": "batching", "anchor": "/srv/app\u{fffd}",
                        "last_fired_at": "1970-01-01T00:01:00Z",
                        "last_run": {"at": "1970-01-01T00:01:05Z", "commands": 4},
                        "fire_count": 7, "dedup_suppressed_count": 2, "settle_ms": 500,
                        "reaction": "spawn", "disabled": null,
                    },
                    {
                        "name": "disc", "state": "batching", "anchor": "/srv/app\u{fffd}",
                        "last_fired_at": null, "last_run": null, "fire_count": null,
                        "dedup_suppressed_count": null, "settle_ms": 150, "reaction": "mint",
                        "disabled": null,
                    },
                    {
                        "name": "off", "state": null, "anchor": null, "last_fired_at": null,
                        "last_run": null, "fire_count": null, "dedup_suppressed_count": null,
                        "settle_ms": null, "reaction": null, "disabled": "runtime",
                    },
                ]}),
            ),
            (show(details(idle())), attached_answer(json!({"state": "idle", "left_unread": null}))),
            (
                show(details(StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) })),
                attached_answer(json!({"state": "idle", "left_unread": {"of": "whole"}})),
            ),
            (
                show(details(StateAccount::Idle {
                    left_unread: Some(ScopeAccount::Paths(paths(
                        5,
                        &[b"/w/a\xff", b"/w/b\xff", b"/w/c\xff"],
                    ))),
                })),
                attached_answer(json!({
                    "state": "idle",
                    "left_unread": {
                        "of": "paths", "count": 5,
                        "first": ["/w/a\u{fffd}", "/w/b\u{fffd}", "/w/c\u{fffd}"],
                    },
                })),
            ),
            (
                show(details(StateAccount::Parked { resumes_at: None })),
                attached_answer(json!({"state": "parked", "resumes_at": null})),
            ),
            (
                show(details(StateAccount::Parked { resumes_at: Some(path(b"/srv\xff")) })),
                attached_answer(json!({"state": "parked", "resumes_at": "/srv\u{fffd}"})),
            ),
            (
                show(details(StateAccount::Pending {
                    awaits: "incoming".into(),
                    under: path(b"/srv/data\xff"),
                    unwatchable: None,
                })),
                attached_answer(json!({
                    "state": "pending", "awaits": "incoming", "under": "/srv/data\u{fffd}",
                    "unwatchable": null,
                })),
            ),
            (
                show(details(StateAccount::Pending {
                    awaits: "incoming".into(),
                    under: path(b"/srv/data\xff"),
                    unwatchable: Some(UnwatchableKind::Symlink),
                })),
                attached_answer(json!({
                    "state": "pending", "awaits": "incoming", "under": "/srv/data\u{fffd}",
                    "unwatchable": "symlink",
                })),
            ),
            (
                show(details(StateAccount::Batching {
                    burst: burst(
                        opening(WindowTrigger::Event, Some(path(b"/srv/media/new\xff"))),
                        paths(4, &[b"/w/p\xff"]),
                    ),
                    reads_in_ms: 163,
                })),
                attached_answer(json!({
                    "state": "batching", "quiet_ms": 37, "opened_by": "event",
                    "opened_path": "/srv/media/new\u{fffd}", "window_ms": 200,
                    "deadline_in_ms": 9_000, "unread": {"count": 4, "first": ["/w/p\u{fffd}"]},
                    "reads_in_ms": 163,
                })),
            ),
            (
                show(details(StateAccount::Batching {
                    burst: burst(None, paths(0, &[])),
                    reads_in_ms: 0,
                })),
                attached_answer(json!({
                    "state": "batching", "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []}, "reads_in_ms": 0,
                })),
            ),
            (
                show(details(StateAccount::Verifying {
                    burst: burst(opening(WindowTrigger::Surprise, None), paths(0, &[])),
                    read_ms: 3_456,
                })),
                attached_answer(json!({
                    "state": "verifying", "quiet_ms": 37, "opened_by": "surprise",
                    "opened_path": null, "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []}, "read_ms": 3_456,
                })),
            ),
            (
                show(details(StateAccount::Draining {
                    burst: burst(None, paths(0, &[])),
                    held_by: Sample {
                        count: 1_000,
                        first: vec![
                            Holder::Watch(watch_name("inner")),
                            Holder::Removed(watch_name("old")),
                        ],
                    },
                })),
                attached_answer(json!({
                    "state": "draining", "window_ms": 200, "deadline_in_ms": 9_000,
                    "unread": {"count": 0, "first": []},
                    "held_by": {"count": 1_000, "first": [{"watch": "inner"}, {"removed": "old"}]},
                })),
            ),
            (
                show(details(StateAccount::Awaiting { commands, ended: 2 })),
                attached_answer(json!({"state": "awaiting", "commands": 4, "ended": 2})),
            ),
            (
                show(details(StateAccount::Rebasing { read_ms: 12 })),
                attached_answer(json!({"state": "rebasing", "read_ms": 12})),
            ),
            (
                show(WatchDetails {
                    unwatched: UnwatchedAccount {
                        unannounced: ClassSet::CONTENT,
                        entries: paths(181, &[b"/w/d219\xff", b"/w/d220\xff", b"/w/d221\xff"]),
                    },
                    ..details(idle())
                }),
                attached_answer(json!({
                    "state": "idle", "left_unread": null,
                    "unwatched": {
                        "unannounced": ["content"], "count": 181,
                        "first": ["/w/d219\u{fffd}", "/w/d220\u{fffd}", "/w/d221\u{fffd}"],
                    },
                })),
            ),
            (
                show(WatchDetails {
                    reaction: WireReaction::Spawn {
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
                        suppressed_count: 2,
                        absorb_count: 1,
                        absorb: Some(AbsorbAccount {
                            left_ms: 28_000,
                            mode: AbsorbMode::PersistUntil,
                        }),
                    },
                    ..details(idle())
                }),
                attached_answer(json!({
                    "state": "idle", "left_unread": null,
                    "last_fired_at": "1970-01-01T00:01:00Z",
                    "last_run": {
                        "at": "1970-01-01T00:01:05Z", "commands": 4,
                        "failed": 1, "last": {"kind": "exit", "code": 1},
                    },
                    "fire_count": 7, "suppressed_count": 2, "absorb_count": 1,
                    "absorb": {"left_ms": 28_000, "mode": "persist_until"},
                })),
            ),
            (
                ResponsePayload::Show(ShowResponse {
                    watch_kind: WireWatchKind::Dynamic,
                    ..watched(WatchDetails {
                        reaction: WireReaction::Mint { matches: 3, absorb: None },
                        ..details(idle())
                    })
                }),
                show_answer(json!({
                    "watch_kind": "dynamic", "status": "attached",
                    "state": "idle", "left_unread": null, "anchor": "/srv/app\u{fffd}",
                    "unwatched": {"unannounced": [], "count": 0, "first": []},
                    "matches": 3, "absorb": null,
                })),
            ),
            (
                ResponsePayload::Show(ShowResponse {
                    watch_kind: WireWatchKind::Dynamic,
                    ..watched(WatchDetails {
                        reaction: WireReaction::Mint {
                            matches: 3,
                            absorb: Some(WireMatchesAbsorb {
                                armed: 2,
                                last: AbsorbAccount {
                                    left_ms: 0,
                                    mode: AbsorbMode::ConsumeOnFirst,
                                },
                            }),
                        },
                        ..details(idle())
                    })
                }),
                show_answer(json!({
                    "watch_kind": "dynamic", "status": "attached",
                    "state": "idle", "left_unread": null, "anchor": "/srv/app\u{fffd}",
                    "unwatched": {"unannounced": [], "count": 0, "first": []},
                    "matches": 3,
                    "absorb": {"armed": 2, "left_ms": 0, "mode": "consume_on_first"},
                })),
            ),
            (
                ResponsePayload::Show(ShowResponse {
                    name: watch_name("foo@/srv/app"),
                    watch_kind: WireWatchKind::Match,
                    ..watched(details(idle()))
                }),
                attached_answer(json!({
                    "name": "foo@/srv/app", "watch_kind": "match",
                    "state": "idle", "left_unread": null,
                })),
            ),
            (
                ResponsePayload::Show(ShowResponse {
                    status: WatchStatus::Disabled { disabled: DisabledSource::Runtime },
                    ..watched(details(idle()))
                }),
                show_answer(json!({"status": "disabled", "disabled": "runtime"})),
            ),
            (
                ResponsePayload::Show(ShowResponse {
                    block: WireBlock {
                        path: "/srv/*/logs".to_owned(),
                        scope: EffectScope::PerStableFile,
                        events: ClassSet::DEFAULT_PER_FILE,
                        scan: SubtreeScan {
                            include: globs(["*.log", "*.gz"]),
                            exclude: globs(["cache/**"]),
                            hidden: true,
                            max_depth: NonZeroU32::new(4),
                        },
                        settle_ms: 700,
                        max_settle_ms: 600_000,
                        actions: [
                            Action::Exec(due(&["gzip", "${specter.path}"])),
                            Action::Conditional {
                                when: due(&["test", "-d", "out"]),
                                then: [Action::Pipe(pipe)].into(),
                                otherwise: [Action::Exec(due(&["mkdir", "out"]))].into(),
                            },
                        ]
                        .into(),
                    },
                    ..watched(details(idle()))
                }),
                attached_answer(json!({
                    "state": "idle", "left_unread": null,
                    "path": "/srv/*/logs", "scope": "per-stable-file",
                    "events": ["structure", "content", "metadata"],
                    "include": ["*.gz", "*.log"], "exclude": ["cache/**"], "hidden": true,
                    "max_depth": 4, "settle_ms": 700, "max_settle_ms": 600_000,
                    "actions": [
                        {"exec": ["gzip", "${specter.path}"], "timeout_ms": 90_000},
                        {
                            "when": {"exec": ["test", "-d", "out"], "timeout_ms": 90_000},
                            "then": [{"pipe": [
                                {"exec": ["tar"], "timeout_ms": 90_000},
                                {"exec": ["ssh", "it's \"x\"\n"], "timeout_ms": 90_000},
                            ]}],
                            "else": [{"exec": ["mkdir", "out"], "timeout_ms": 90_000}],
                        },
                    ],
                })),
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
        let answer = json!({
            "kind": "status", "uptime_secs": 90_061, "start_wall": "1970-01-01T00:00:00Z",
            "reload_count": 0, "last_reload": null, "attached_count": 12, "watch_disabled_toml": 1,
            "watch_disabled_runtime": 2, "watch_active": 4, "discovery_attached": 5,
            "kernel_watch_held": 1_024, "kernel_watch_share": null,
            "config_path": "/etc/specter.toml\u{fffd}", "config_watch": {"state": "watched"},
            "config_refused": null, "socket_path": "/run/specter.sock\u{fffd}",
        });
        set(answer, keys)
    }

    /// `show`'s answer of the static watch `foo`, whose block is bare, with `keys`, its status among
    /// them, set over it.
    fn show_answer(keys: Value) -> Value {
        let answer = json!({
            "kind": "show", "name": "foo", "watch_kind": "static",
            "path": "/srv/app", "scope": "subtree-root", "events": ["structure", "content"],
            "include": [], "exclude": [], "hidden": false, "max_depth": null, "settle_ms": 500,
            "max_settle_ms": 3_600_000, "actions": [],
        });
        set(answer, keys)
    }

    /// [`show_answer`]'s, of a watch that is on and never fired, with `keys`, its state's among them,
    /// set over it.
    fn attached_answer(keys: Value) -> Value {
        let answer = show_answer(json!({
            "status": "attached", "anchor": "/srv/app\u{fffd}",
            "unwatched": {"unannounced": [], "count": 0, "first": []},
            "last_fired_at": null, "last_run": null, "fire_count": 0, "suppressed_count": 0,
            "absorb_count": 0, "absorb": null,
        }));
        set(answer, keys)
    }

    /// `answer` with each of `keys` set over it.
    fn set(mut answer: Value, keys: Value) -> Value {
        let Value::Object(keys) = keys else { panic!("a row sets its keys in an object") };
        for (key, value) in keys {
            answer[key] = value;
        }
        answer
    }
}
