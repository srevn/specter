//! Fixtures the bin's tests share, behind the `testkit` Cargo feature; the oracle's stepped world
//! is [`world`].

#[cfg(test)]
mod log;
pub mod world;

#[cfg(test)]
pub(crate) use log::MockLog;

use serde_json::{Value, json};
use specter_config::Config;
use specter_core::testkit::{key, line, wanted_watch};
use specter_core::{
    AbsorbMode, ClaimKind, ClassSet, ConfigRefusal, CorrelationId, Departure, DetachReason,
    Diagnostic, EffectCompletion, EffectOutcome, Failures, FsEvent, Line, LossyPath, MatchEntry,
    PathWitness, ProbeCorrelation, ProbeFailure, ProbeOutcome, ProbeResponse, ReloadTrigger,
    ResourceKind, StateLabel, Termination, UnwatchableKind, WatchFailure, WatchId, WatchRefusal,
    WindowOrigin, WindowTrigger,
};
use specter_engine::Input;
use specter_engine::testkit::{Harness, pattern_request};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

/// A fresh daemon's loader of `config`, read from no file: its path `/etc/specter.toml`, and no watch
/// on the file, as under `--no-config-watch`. Only the crate's own tests build one: its type is
/// crate-private, so the fixture cannot join the public ones below.
#[cfg(test)]
pub(crate) fn fresh_loader(config: Config) -> crate::loader::Loader {
    crate::loader::Loader::new("/etc/specter.toml".into(), config, crate::loader::ConfigWatch::Off)
}

/// One `[[watch]]` per `(name, path, enabled)`, each running `true`. A path holding a glob lowers
/// to a dynamic watch, as in any config.
#[must_use]
pub fn config_from_watches(watches: &[(&str, &str, bool)]) -> Config {
    let mut text = String::new();
    for (name, path, enabled) in watches {
        let _ = write!(
            text,
            r#"
    [[watch]]
    name      = "{name}"
    path      = "{path}"
    actions   = [{{ exec = ["true"] }}]
    enabled   = {enabled}
    "#,
        );
    }
    Config::from_str(&text).expect("test config parses")
}

/// The engine over a disk that holds `/` alone, handed the watches `config` enables, each path taken
/// to lead to itself: each waits under `/` for its path's first name.
#[must_use]
pub fn attached(config: &Config) -> Harness {
    let mut harness = Harness::new([]);
    harness.step(Input::Watches(config.enabled().cloned().map(wanted_watch).collect()));
    harness
}

/// The engine over a disk holding `paths`, handed the watches `config` enables, each path taken to
/// lead to itself.
///
/// Each read is answered from the disk until no watch of `config` has one in flight. A watch whose
/// anchor the disk holds is idle on its tree; a dynamic watch holds what its walk matched, each
/// match's first read in flight.
#[must_use]
pub fn idle<const N: usize>(config: &Config, paths: [&str; N]) -> Harness {
    let mut harness = Harness::new(paths);
    harness.step(Input::Watches(config.enabled().cloned().map(wanted_watch).collect()));
    while let Some(request) =
        config.enabled().find(|request| harness.watch(&request.name).is_probing())
    {
        harness.read(&request.name);
    }
    harness
}

/// The watch `w` on `/w`, which an entry made and gone woke once, its tree settled as its first read
/// found it: nothing ran, and it counts the burst suppressed.
#[must_use]
pub fn woken_over_its_baseline() -> (Harness, Config) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut harness = idle(&config, ["/w/"]);
    harness.edit(|disk| {
        disk.create("/w/passing");
        disk.remove("/w/passing");
    });
    harness.conclude("w");
    (harness, config)
}

/// The watch `w` on `/w`, which a file made under it woke and ran: it fired at the time returned,
/// the wall clock's, and its one command ended as `outcome` a second later, at the harness's clock.
#[must_use]
pub fn ran(outcome: EffectOutcome) -> (Harness, Config, SystemTime) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut harness = idle(&config, ["/w/"]);
    harness.edit(|disk| disk.create("/w/a"));
    harness.conclude("w");
    let fired_at = harness.moment().wall;
    harness.advance(Duration::from_secs(1));
    harness.end_run("w", outcome);
    (harness, config, fired_at)
}

/// The dynamic watch `disc` on `/srv/*`, whose first walk matched each of `matches`, a directory
/// made under `/srv`: `disc@/srv/<match>` is attached for each, its first read in flight.
#[must_use]
pub fn matched<const N: usize>(matches: [&str; N]) -> Harness {
    let mut harness = Harness::new(["/srv/"]);
    for name in matches {
        harness.disk_mut().create(&format!("/srv/{name}/"));
    }
    harness.attach(pattern_request("disc", "/srv/*"));
    harness.read("disc");
    harness
}

/// A walk's answer and a command's end that no watch waits for: the engine takes nothing of either,
/// and says so of each.
#[must_use]
pub fn unawaited() -> (ProbeResponse, EffectCompletion) {
    let answer = ProbeResponse {
        owner: WatchId::default(),
        correlation: ProbeCorrelation::default(),
        outcome: ProbeOutcome::Vanished,
    };
    let completion = EffectCompletion {
        watch: WatchId::default(),
        correlation: CorrelationId::default(),
        outcome: EffectOutcome::Ok,
    };
    (answer, completion)
}

/// `styled` with every ANSI SGR sequence (`ESC [ … m`) taken out: what a styled render reads as once
/// its paint is gone, to be compared with the plain render.
#[must_use]
pub fn strip_ansi(styled: &str) -> String {
    let mut out = String::with_capacity(styled.len());
    let mut chars = styled.chars();
    while let Some(character) = chars.next() {
        if character == '\x1b' {
            for skipped in chars.by_ref() {
                if skipped == 'm' {
                    break;
                }
            }
        } else {
            out.push(character);
        }
    }
    out
}

/// A line of each shape one takes, beside the JSON the wire carries for it and its fields as `tail`
/// prints them after its tag.
///
/// A diagnostic's rows sit together, in the order the type declares its variants in, each line said
/// at the epoch. Its first row holds a value in every field, each field of one type a distinct one,
/// and names a watch where the line may, so a projection or a renderer that drops a field or swaps
/// two makes another line; each row after it is the first but for one shape: a field absent, or the
/// watch, another variant of a field's type, another fork of the line's level. Every path ends in a
/// byte that is not UTF-8, which the line says as U+FFFD.
#[must_use]
pub fn diagnostic_lines() -> Vec<(Line, Value, &'static str)> {
    let path = |bytes: &[u8]| LossyPath::from(Path::new(OsStr::from_bytes(bytes)));
    [
        (
            line(
                "watch@/srv/b",
                Diagnostic::StaleProbeResponse { correlation: ProbeCorrelation::from(7) },
            ),
            json!({
                "diag": "stale_probe_response", "level": "debug", "watch": "watch@/srv/b",
                "correlation": 7,
            }),
            "watch=watch@/srv/b  correlation=7",
        ),
        (
            // Its watch was detached.
            Line {
                watch: None,
                diagnostic: Diagnostic::StaleProbeResponse {
                    correlation: ProbeCorrelation::from(7),
                },
            },
            json!({"diag": "stale_probe_response", "level": "debug", "correlation": 7}),
            "correlation=7",
        ),
        (
            line(
                "watch@/srv/b",
                Diagnostic::EffectCompleteUnawaited {
                    correlation: CorrelationId::from(41),
                    outcome: EffectOutcome::Failed(Termination::Exit { code: 3 }),
                },
            ),
            json!({
                "diag": "effect_complete_unawaited", "level": "warn", "watch": "watch@/srv/b",
                "correlation": 41, "outcome": {"kind": "exit", "code": 3},
            }),
            "watch=watch@/srv/b  correlation=41  outcome=exit(3)",
        ),
        (
            // Nothing is left of its watch.
            Line {
                watch: None,
                diagnostic: Diagnostic::EffectCompleteUnawaited {
                    correlation: CorrelationId::from(41),
                    outcome: EffectOutcome::Failed(Termination::Exit { code: 3 }),
                },
            },
            json!({
                "diag": "effect_complete_unawaited", "level": "warn",
                "correlation": 41, "outcome": {"kind": "exit", "code": 3},
            }),
            "correlation=41  outcome=exit(3)",
        ),
        (
            line(
                "watch@/srv/b",
                Diagnostic::EffectCompleteUnawaited {
                    correlation: CorrelationId::from(41),
                    outcome: EffectOutcome::Ok,
                },
            ),
            json!({
                "diag": "effect_complete_unawaited", "level": "warn", "watch": "watch@/srv/b",
                "correlation": 41, "outcome": {"kind": "ok"},
            }),
            "watch=watch@/srv/b  correlation=41  outcome=ok",
        ),
        (
            line(
                "watch@/srv/b",
                Diagnostic::EffectCompleteUnawaited {
                    correlation: CorrelationId::from(41),
                    outcome: EffectOutcome::Failed(Termination::Signal { signal: 9 }),
                },
            ),
            json!({
                "diag": "effect_complete_unawaited", "level": "warn", "watch": "watch@/srv/b",
                "correlation": 41, "outcome": {"kind": "signal", "signal": 9},
            }),
            "watch=watch@/srv/b  correlation=41  outcome=signal(9)",
        ),
        (
            line("watch@/srv/a", Diagnostic::ProbeVanished),
            json!({"diag": "probe_vanished", "level": "warn", "watch": "watch@/srv/a"}),
            "watch=watch@/srv/a",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::ProbeFailed { failure: ProbeFailure::Denied { errno: 13 } },
            ),
            json!({
                "diag": "probe_failed", "level": "warn", "watch": "watch@/srv/a",
                "failure": {"kind": "denied", "errno": 13},
            }),
            "watch=watch@/srv/a  failure=denied(errno=13)",
        ),
        (
            Line {
                watch: None,
                diagnostic: Diagnostic::EventOnUnwatchedResource { resource: key(42) },
            },
            json!({
                "diag": "event_on_unwatched_resource", "level": "warn",
                "resource": 4_294_967_338_u64,
            }),
            "resource=4294967338",
        ),
        (
            Line {
                watch: None,
                diagnostic: Diagnostic::KernelWatchRefused {
                    path: path(b"/srv/a/private\xe9"),
                    failure: WatchFailure::Pressure { errno: 24 },
                },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "debug",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "pressure", "errno": 24},
            }),
            "path=/srv/a/private\u{fffd}  failure=pressure(errno=24)",
        ),
        (
            Line {
                watch: None,
                diagnostic: Diagnostic::KernelWatchRefused {
                    path: path(b"/srv/a/private\xe9"),
                    failure: WatchFailure::Unwatchable { errno: 13 },
                },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "warn",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "unwatchable", "errno": 13},
            }),
            "path=/srv/a/private\u{fffd}  failure=unwatchable(errno=13)",
        ),
        (
            Line {
                watch: None,
                diagnostic: Diagnostic::KernelWatchRefused {
                    path: path(b"/srv/a/private\xe9"),
                    failure: WatchFailure::Invariant { errno: 9 },
                },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "error",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "invariant", "errno": 9},
            }),
            "path=/srv/a/private\u{fffd}  failure=invariant(errno=9)",
        ),
        (
            line("watch@/srv/a", Diagnostic::BoundNotAsRead { path: path(b"/srv/a/app.log\xe9") }),
            json!({
                "diag": "bound_not_as_read", "level": "debug", "watch": "watch@/srv/a",
                "path": "/srv/a/app.log\u{fffd}",
            }),
            "watch=watch@/srv/a  path=/srv/a/app.log\u{fffd}",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::PendingPathLookFailed {
                    under: path(b"/srv/a\xe9"),
                    failure: ProbeFailure::Denied { errno: 13 },
                },
            ),
            json!({
                "diag": "pending_path_look_failed", "level": "warn", "watch": "watch@/srv/a",
                "under": "/srv/a\u{fffd}", "failure": {"kind": "denied", "errno": 13},
            }),
            "watch=watch@/srv/a  under=/srv/a\u{fffd}  failure=denied(errno=13)",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::PendingPathAwaitingSegment {
                    under: path(b"/srv/a\xe9"),
                    awaits: "app.log".into(),
                },
            ),
            json!({
                "diag": "pending_path_awaiting_segment", "level": "debug", "watch": "watch@/srv/a",
                "under": "/srv/a\u{fffd}", "awaits": "app.log",
            }),
            "watch=watch@/srv/a  under=/srv/a\u{fffd}  awaits=app.log",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::PendingPathUnwatchable {
                    under: path(b"/srv/a\xe9"),
                    awaits: "app.fifo".into(),
                    kind: UnwatchableKind::Special,
                },
            ),
            json!({
                "diag": "pending_path_unwatchable", "level": "warn", "watch": "watch@/srv/a",
                "under": "/srv/a\u{fffd}", "awaits": "app.fifo", "kind": "special",
            }),
            "watch=watch@/srv/a  under=/srv/a\u{fffd}  awaits=app.fifo  kind=special",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::PendingPathMaterialized {
                    prior: StateLabel::Parked,
                    witness: PathWitness::Unobserved,
                },
            ),
            json!({
                "diag": "pending_path_materialized", "level": "info", "watch": "watch@/srv/a",
                "prior": "parked", "witness": "unobserved",
            }),
            "watch=watch@/srv/a  prior=parked  witness=unobserved",
        ),
        (
            line("watch@/srv/a", Diagnostic::WatchReaped),
            json!({"diag": "watch_reaped", "level": "info", "watch": "watch@/srv/a"}),
            "watch=watch@/srv/a",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::WatchParked {
                    under: Some(path(b"/srv/a\xe9")),
                    refusal: Some(WatchRefusal {
                        path: path(b"/srv/a/private\xe9"),
                        failure: WatchFailure::Unwatchable { errno: 13 },
                    }),
                },
            ),
            json!({
                "diag": "watch_parked", "level": "warn", "watch": "watch@/srv/a",
                "under": "/srv/a\u{fffd}", "path": "/srv/a/private\u{fffd}",
                "failure": {"kind": "unwatchable", "errno": 13},
            }),
            "watch=watch@/srv/a  under=/srv/a\u{fffd}  path=/srv/a/private\u{fffd}  \
             failure=unwatchable(errno=13)",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::WatchParked { under: Some(path(b"/srv/a\xe9")), refusal: None },
            ),
            json!({
                "diag": "watch_parked", "level": "warn", "watch": "watch@/srv/a",
                "under": "/srv/a\u{fffd}",
            }),
            "watch=watch@/srv/a  under=/srv/a\u{fffd}",
        ),
        (
            line("watch@/srv/a", Diagnostic::WatchParked { under: None, refusal: None }),
            json!({
                "diag": "watch_parked", "level": "warn", "watch": "watch@/srv/a",
                "under": null,
            }),
            "watch=watch@/srv/a",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::WatchClaimPurged {
                    claim: ClaimKind::Anchor,
                    path: path(b"/srv/a\xe9"),
                    failure: WatchFailure::Unwatchable { errno: 28 },
                },
            ),
            json!({
                "diag": "watch_claim_purged", "level": "warn", "watch": "watch@/srv/a",
                "claim": "anchor", "path": "/srv/a\u{fffd}",
                "failure": {"kind": "unwatchable", "errno": 28},
            }),
            "watch=watch@/srv/a  claim=anchor  path=/srv/a\u{fffd}  failure=unwatchable(errno=28)",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::AnchorKindMismatch {
                    prior_kind: ResourceKind::Dir,
                    response_kind: ResourceKind::File,
                },
            ),
            json!({
                "diag": "anchor_kind_mismatch", "level": "error", "watch": "watch@/srv/a",
                "prior_kind": "dir", "response_kind": "file",
            }),
            "watch=watch@/srv/a  prior_kind=dir  response_kind=file",
        ),
        (
            // A change in every class, so the order its words are joined in is pinned whole.
            line(
                "watch@/srv/a",
                Diagnostic::EventAbsorbedByRun {
                    path: path(b"/srv/a/out\xe9"),
                    event: FsEvent::Changed(
                        ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
                    ),
                },
            ),
            json!({
                "diag": "event_absorbed_by_run", "level": "trace", "watch": "watch@/srv/a",
                "path": "/srv/a/out\u{fffd}",
                "event": "structure_changed+content_changed+metadata_changed",
            }),
            "watch=watch@/srv/a  path=/srv/a/out\u{fffd}  \
             event=structure_changed+content_changed+metadata_changed",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::EventAbsorbedByRun {
                    path: path(b"/srv/a/out\xe9"),
                    event: FsEvent::Gone(Departure::Revoked),
                },
            ),
            json!({
                "diag": "event_absorbed_by_run", "level": "trace", "watch": "watch@/srv/a",
                "path": "/srv/a/out\u{fffd}", "event": "revoked",
            }),
            "watch=watch@/srv/a  path=/srv/a/out\u{fffd}  event=revoked",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::QuiescenceCeilingUnreadable { first_unread: path(b"/tmp/x/y\xe9") },
            ),
            json!({
                "diag": "quiescence_ceiling_unreadable", "level": "warn", "watch": "watch@/srv/a",
                "first_unread": "/tmp/x/y\u{fffd}",
            }),
            "watch=watch@/srv/a  first_unread=/tmp/x/y\u{fffd}",
        ),
        (
            line(
                "watch@/srv/a",
                Diagnostic::QuiescenceUnreadable { unread: path(b"/tmp/x/z\xe9") },
            ),
            json!({
                "diag": "quiescence_unreadable", "level": "warn", "watch": "watch@/srv/a",
                "unread": "/tmp/x/z\u{fffd}",
            }),
            "watch=watch@/srv/a  unread=/tmp/x/z\u{fffd}",
        ),
        (
            Line { watch: None, diagnostic: Diagnostic::SensorOverflow },
            json!({"diag": "sensor_overflow", "level": "warn"}),
            "",
        ),
        (
            line("watch@/srv/a", Diagnostic::WatchAttached { entry: Some(MatchEntry::Appeared) }),
            json!({
                "diag": "watch_attached", "level": "debug", "watch": "watch@/srv/a",
                "entry": "appeared",
            }),
            "watch=watch@/srv/a  entry=appeared",
        ),
        (
            // A declared watch, which enters no set.
            line("watch", Diagnostic::WatchAttached { entry: None }),
            json!({"diag": "watch_attached", "level": "info", "watch": "watch", "entry": null}),
            "watch=watch",
        ),
        (
            line(
                "watch@/srv/c",
                Diagnostic::WatchFired {
                    count: NonZeroU32::new(3).expect("three"),
                    forced: Some(WindowOrigin {
                        by: WindowTrigger::Surprise,
                        path: Some(path(b"/srv/c/name.part\xe9")),
                    }),
                },
            ),
            json!({
                "diag": "watch_fired", "level": "info", "watch": "watch@/srv/c",
                "count": 3, "forced": {"by": "surprise", "path": "/srv/c/name.part\u{fffd}"},
            }),
            "watch=watch@/srv/c  count=3  forced=surprise(/srv/c/name.part\u{fffd})",
        ),
        (
            line(
                "watch@/srv/c",
                Diagnostic::WatchFired { count: NonZeroU32::new(3).expect("three"), forced: None },
            ),
            json!({
                "diag": "watch_fired", "level": "info", "watch": "watch@/srv/c",
                "count": 3, "forced": null,
            }),
            "watch=watch@/srv/c  count=3",
        ),
        (
            line(
                "watch@/srv/c",
                Diagnostic::WatchFired {
                    count: NonZeroU32::new(3).expect("three"),
                    forced: Some(WindowOrigin { by: WindowTrigger::Surprise, path: None }),
                },
            ),
            json!({
                "diag": "watch_fired", "level": "info", "watch": "watch@/srv/c",
                "count": 3, "forced": {"by": "surprise", "path": null},
            }),
            "watch=watch@/srv/c  count=3  forced=surprise",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::RunFailed {
                    commands: NonZeroU32::new(4).expect("four"),
                    failures: Failures {
                        count: NonZeroU32::new(2).expect("two"),
                        last: Termination::Exit { code: 1 },
                    },
                },
            ),
            json!({
                "diag": "run_failed", "level": "warn", "watch": "watch@/srv/d",
                "commands": 4, "failed": 2, "last": {"kind": "exit", "code": 1},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=exit(1)",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::RunFailed {
                    commands: NonZeroU32::new(4).expect("four"),
                    failures: Failures {
                        count: NonZeroU32::new(2).expect("two"),
                        last: Termination::Unstarted { errno: Some(2) },
                    },
                },
            ),
            json!({
                "diag": "run_failed", "level": "warn", "watch": "watch@/srv/d",
                "commands": 4, "failed": 2, "last": {"kind": "unstarted", "errno": 2},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=unstarted(errno=2)",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::RunFailed {
                    commands: NonZeroU32::new(4).expect("four"),
                    failures: Failures {
                        count: NonZeroU32::new(2).expect("two"),
                        last: Termination::Unstarted { errno: None },
                    },
                },
            ),
            json!({
                "diag": "run_failed", "level": "warn", "watch": "watch@/srv/d",
                "commands": 4, "failed": 2, "last": {"kind": "unstarted", "errno": null},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=unstarted",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::RunFailed {
                    commands: NonZeroU32::new(4).expect("four"),
                    failures: Failures {
                        count: NonZeroU32::new(2).expect("two"),
                        last: Termination::Internal,
                    },
                },
            ),
            json!({
                "diag": "run_failed", "level": "warn", "watch": "watch@/srv/d",
                "commands": 4, "failed": 2, "last": {"kind": "internal"},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=internal",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::RunFailed {
                    commands: NonZeroU32::new(4).expect("four"),
                    failures: Failures {
                        count: NonZeroU32::new(2).expect("two"),
                        last: Termination::Stopped,
                    },
                },
            ),
            json!({
                "diag": "run_failed", "level": "warn", "watch": "watch@/srv/d",
                "commands": 4, "failed": 2, "last": {"kind": "stopped"},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=stopped",
        ),
        (
            line("watch@/srv/a", Diagnostic::QuiescenceAbsorbed),
            json!({"diag": "quiescence_absorbed", "level": "info", "watch": "watch@/srv/a"}),
            "watch=watch@/srv/a",
        ),
        (
            line("watch@/srv/a", Diagnostic::AbsorbArmed { mode: AbsorbMode::ConsumeOnFirst }),
            json!({
                "diag": "absorb_armed", "level": "info", "watch": "watch@/srv/a",
                "mode": "consume_on_first",
            }),
            "watch=watch@/srv/a  mode=consume_on_first",
        ),
        (
            line(
                "watch@/srv/d",
                Diagnostic::WatchDetached { reason: DetachReason::Replaced, running: None },
            ),
            json!({
                "diag": "watch_detached", "level": "info", "watch": "watch@/srv/d",
                "reason": "replaced", "running": null,
            }),
            "watch=watch@/srv/d  reason=replaced",
        ),
        (
            // A watch removed while its commands run, which run on to their end.
            line(
                "watch",
                Diagnostic::WatchDetached {
                    reason: DetachReason::Removed,
                    running: NonZeroU32::new(2),
                },
            ),
            json!({
                "diag": "watch_detached", "level": "info", "watch": "watch",
                "reason": "removed", "running": 2,
            }),
            "watch=watch  reason=removed  running=2",
        ),
        (
            // A watch a request made: a match is rebound with its dynamic watch, under its line.
            line("watch", Diagnostic::WatchRebound),
            json!({"diag": "watch_rebound", "level": "info", "watch": "watch"}),
            "watch=watch",
        ),
        (
            line(
                "watch",
                Diagnostic::MatchUnwatchable {
                    path: path(b"/srv/app1/current\xe9"),
                    kind: UnwatchableKind::Special,
                },
            ),
            json!({
                "diag": "match_unwatchable", "level": "warn", "watch": "watch",
                "path": "/srv/app1/current\u{fffd}", "kind": "special",
            }),
            "watch=watch  path=/srv/app1/current\u{fffd}  kind=special",
        ),
        (
            line("watch", Diagnostic::ManyMatches { count: 1024 }),
            json!({"diag": "many_matches", "level": "warn", "watch": "watch", "count": 1024}),
            "watch=watch  count=1024",
        ),
        (
            line("watch", Diagnostic::MatchesUnknown { path: path(b"/srv/lost+found\xe9") }),
            json!({
                "diag": "matches_unknown", "level": "warn", "watch": "watch",
                "path": "/srv/lost+found\u{fffd}",
            }),
            "watch=watch  path=/srv/lost+found\u{fffd}",
        ),
        (
            Line {
                watch: None,
                diagnostic: Diagnostic::ConfigRefused(ConfigRefusal {
                    line: Some(3),
                    why: "path `x` must be absolute".to_owned(),
                }),
            },
            json!({
                "diag": "config_refused", "level": "warn",
                "line": 3, "why": "path `x` must be absolute",
            }),
            "line=3  why=path `x` must be absolute",
        ),
        (
            // A file that could not be read has no line.
            Line {
                watch: None,
                diagnostic: Diagnostic::ConfigRefused(ConfigRefusal {
                    line: None,
                    why: "path `x` must be absolute".to_owned(),
                }),
            },
            json!({
                "diag": "config_refused", "level": "warn",
                "line": null, "why": "path `x` must be absolute",
            }),
            "why=path `x` must be absolute",
        ),
        (
            Line { watch: None, diagnostic: Diagnostic::ConfigTaken { via: ReloadTrigger::Auto } },
            json!({"diag": "config_taken", "level": "info", "via": "auto"}),
            "via=auto",
        ),
    ]
    .into_iter()
    .map(|(line, json, fields)| (line, at_the_epoch(json), fields))
    .collect()
}

/// The fan-out's `_missed`, which no diagnostic makes: the count of the lines a slow reader lost,
/// beside the line the wire carries for it and that line's fields as `tail` prints them after its
/// tag.
#[must_use]
pub fn missed_line() -> (u32, Value, &'static str) {
    (5, at_the_epoch(json!({"diag": "_missed", "level": "warn", "count": 5})), "count=5")
}

/// Every shape of line the stream carries, beside its fields as `tail` prints them: each
/// diagnostic's, then the fan-out's [`missed_line`].
#[must_use]
pub fn stream_lines() -> Vec<(Value, &'static str)> {
    let (_, missed, missed_fields) = missed_line();
    diagnostic_lines()
        .into_iter()
        .map(|(_, line, fields)| (line, fields))
        .chain([(missed, missed_fields)])
        .collect()
}

/// `line`, said at the epoch: a line's time is none of its diagnostic's fields, so no row of
/// [`diagnostic_lines`] spells one.
fn at_the_epoch(mut line: Value) -> Value {
    line["at"] = json!("1970-01-01T00:00:00Z");
    line
}

/// A pin where the platform's watcher decides it: kqueue's, or inotify's.
#[must_use]
pub fn per_watcher<T>(kqueue: T, inotify: T) -> T {
    if cfg!(target_os = "linux") { inotify } else { kqueue }
}
