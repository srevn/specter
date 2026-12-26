//! Fixtures the bin's tests share, behind the `testkit` Cargo feature; the oracle's stepped world
//! is [`world`].

#[cfg(test)]
mod log;
pub mod world;

#[cfg(test)]
pub(crate) use log::MockLog;

use serde_json::{Value, json};
use specter_config::Config;
use specter_core::testkit::key;
use specter_core::{
    AbsorbMode, ClaimKind, ClassSet, CorrelationId, Departure, DescentWitness, DetachReason,
    Diagnostic, EffectOutcome, Failures, FsEvent, LossyPath, MintEntry, ProbeCorrelation,
    ProbeFailure, ResourceKind, StateLabel, Termination, UnwatchableKind, WatchFailure, WatchId,
    WatchRef, WatchRefusal, WindowOrigin, WindowTrigger,
};
use specter_engine::Input;
use specter_engine::testkit::{Harness, discovery_request};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// A fresh daemon's driver state; nothing binds its socket path. Only the crate's own tests build
/// one: its type is crate-private, so the fixture cannot join the public ones below.
#[cfg(test)]
pub(crate) fn fresh_state() -> crate::driver::DriverState {
    crate::driver::DriverState::new("/tmp/specter-test.sock".into())
}

/// A fresh daemon's loader of `config`, read from no file: its path `/etc/specter.toml`, and no watch
/// on the file, as under `--no-config-watch`.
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
    harness.step(Input::Watches(config.watches().clone()));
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
    harness.step(Input::Watches(config.watches().clone()));
    while let Some(request) =
        config.watches().iter().find(|request| harness.watch(&request.name).is_probing())
    {
        harness.read(&request.name);
    }
    harness
}

/// The watch `w` on `/w`, which a change woke once and whose tree settled as its first read found
/// it: nothing ran, and it counts the burst suppressed.
#[must_use]
pub fn woken_over_its_baseline() -> (Harness, Config) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut harness = idle(&config, ["/w/"]);
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.conclude("w");
    (harness, config)
}

/// The watch `w` on `/w`, which a file made under it woke and ran: it fired at the instant returned,
/// and its one command ended as `outcome` a second later, at the harness's clock.
#[must_use]
pub fn ran(outcome: EffectOutcome) -> (Harness, Config, Instant) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut harness = idle(&config, ["/w/"]);
    harness.disk_mut().create("/w/a");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.conclude("w");
    let fired_at = harness.now();
    harness.advance(Duration::from_secs(1));
    harness.end_run("w", outcome);
    (harness, config, fired_at)
}

/// The dynamic watch `disc` on `/srv/*`, whose first walk minted `disc@/srv/<match>` for each of
/// `matches`, a directory made under `/srv`: each match's first read is in flight.
#[must_use]
pub fn minted<const N: usize>(matches: [&str; N]) -> Harness {
    let mut harness = Harness::new(["/srv/"]);
    for name in matches {
        harness.disk_mut().create(&format!("/srv/{name}/"));
    }
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");
    harness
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

/// A diagnostic of each shape a line takes, beside the line the wire carries for it and that line's
/// fields as `tail` prints them after its tag.
///
/// A variant's rows sit together, in the order the type declares its variants in, each line said at
/// the epoch. Its first row holds a value in every field, each field of one type a distinct one, so
/// a projection or a renderer that drops a field or swaps two makes another line; each row after it
/// is the first but for one shape: a field absent, another variant of a field's type, another fork
/// of the line's level. Every path ends in a byte that is not UTF-8, which the line says as U+FFFD.
#[must_use]
pub fn diagnostic_lines() -> Vec<(Diagnostic, Value, &'static str)> {
    let path = |bytes: &[u8]| LossyPath::from(Path::new(OsStr::from_bytes(bytes)));
    let reference = |name: &str, number: u64, minted_by: Option<u64>| WatchRef {
        name: name.into(),
        id: key(number),
        minted_by: minted_by.map(key),
    };
    [
        (
            Diagnostic::StaleProbeResponse {
                owner: key(1),
                correlation: ProbeCorrelation::from(7),
            },
            json!({"diag": "stale_probe_response", "level": "debug", "owner": id(1), "correlation": 7}),
            "owner=4294967297  correlation=7",
        ),
        (
            Diagnostic::EffectCompleteUnawaited {
                watch: reference("watch@/srv/b", 11, Some(12)),
                correlation: CorrelationId::from(41),
                outcome: EffectOutcome::Failed(Termination::Exit { code: 3 }),
            },
            json!({
                "diag": "effect_complete_unawaited", "level": "warn",
                "watch": "watch@/srv/b", "id": id(11), "minted_by": id(12),
                "correlation": 41, "outcome": {"kind": "exit", "code": 3},
            }),
            "watch=watch@/srv/b  correlation=41  outcome=exit(3)",
        ),
        (
            Diagnostic::EffectCompleteForUnknownWatch {
                id: key(13),
                correlation: CorrelationId::from(42),
                outcome: EffectOutcome::Ok,
            },
            json!({
                "diag": "effect_complete_for_unknown_watch", "level": "warn",
                "id": id(13), "correlation": 42, "outcome": {"kind": "ok"},
            }),
            "id=4294967309  correlation=42  outcome=ok",
        ),
        (
            Diagnostic::EffectCompleteForUnknownWatch {
                id: key(13),
                correlation: CorrelationId::from(42),
                outcome: EffectOutcome::Failed(Termination::Signal { signal: 9 }),
            },
            json!({
                "diag": "effect_complete_for_unknown_watch", "level": "warn",
                "id": id(13), "correlation": 42, "outcome": {"kind": "signal", "signal": 9},
            }),
            "id=4294967309  correlation=42  outcome=signal(9)",
        ),
        (
            Diagnostic::ProbeVanished { watch: reference("watch@/srv/a", 31, Some(131)) },
            json!({
                "diag": "probe_vanished", "level": "warn",
                "watch": "watch@/srv/a", "id": id(31), "minted_by": id(131),
            }),
            "watch=watch@/srv/a",
        ),
        (
            Diagnostic::ProbeFailed {
                watch: reference("watch@/srv/a", 32, Some(132)),
                failure: ProbeFailure::Denied { errno: 13 },
            },
            json!({
                "diag": "probe_failed", "level": "warn",
                "watch": "watch@/srv/a", "id": id(32), "minted_by": id(132),
                "failure": {"kind": "denied", "errno": 13},
            }),
            "watch=watch@/srv/a  failure=denied(errno=13)",
        ),
        (
            Diagnostic::EventClassDropped {
                watch: reference("watch@/srv/a", 41, Some(141)),
                path: path(b"/srv/a/app.log\xe9"),
                event: FsEvent::Changed(ClassSet::CONTENT),
            },
            json!({
                "diag": "event_class_dropped", "level": "trace",
                "watch": "watch@/srv/a", "id": id(41), "minted_by": id(141),
                "path": "/srv/a/app.log\u{fffd}", "event": "content_changed",
            }),
            "watch=watch@/srv/a  path=/srv/a/app.log\u{fffd}  event=content_changed",
        ),
        (
            Diagnostic::EventClassDropped {
                watch: reference("watch@/srv/a", 41, Some(141)),
                path: path(b"/srv/a/app.log\xe9"),
                event: FsEvent::Gone(Departure::Revoked),
            },
            json!({
                "diag": "event_class_dropped", "level": "trace",
                "watch": "watch@/srv/a", "id": id(41), "minted_by": id(141),
                "path": "/srv/a/app.log\u{fffd}", "event": "revoked",
            }),
            "watch=watch@/srv/a  path=/srv/a/app.log\u{fffd}  event=revoked",
        ),
        (
            Diagnostic::EventOutsideProofObject {
                watch: reference("watch@/srv/a", 46, Some(146)),
                path: path(b"/srv/a/vendor\xe9"),
                event: FsEvent::Changed(ClassSet::STRUCTURE),
            },
            json!({
                "diag": "event_outside_proof_object", "level": "trace",
                "watch": "watch@/srv/a", "id": id(46), "minted_by": id(146),
                "path": "/srv/a/vendor\u{fffd}", "event": "structure_changed",
            }),
            "watch=watch@/srv/a  path=/srv/a/vendor\u{fffd}  event=structure_changed",
        ),
        (
            Diagnostic::EventOnUnwatchedResource { resource: key(42) },
            json!({"diag": "event_on_unwatched_resource", "level": "warn", "resource": id(42)}),
            "resource=4294967338",
        ),
        (
            Diagnostic::EventNoConsumer { path: path(b"/srv/b\xe9") },
            json!({"diag": "event_no_consumer", "level": "trace", "path": "/srv/b\u{fffd}"}),
            "path=/srv/b\u{fffd}",
        ),
        (
            Diagnostic::KernelWatchRefused {
                path: path(b"/srv/a/private\xe9"),
                failure: WatchFailure::Pressure { errno: 24 },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "debug",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "pressure", "errno": 24},
            }),
            "path=/srv/a/private\u{fffd}  failure=pressure(errno=24)",
        ),
        (
            Diagnostic::KernelWatchRefused {
                path: path(b"/srv/a/private\xe9"),
                failure: WatchFailure::Unwatchable { errno: 13 },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "warn",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "unwatchable", "errno": 13},
            }),
            "path=/srv/a/private\u{fffd}  failure=unwatchable(errno=13)",
        ),
        (
            Diagnostic::KernelWatchRefused {
                path: path(b"/srv/a/private\xe9"),
                failure: WatchFailure::Invariant { errno: 9 },
            },
            json!({
                "diag": "kernel_watch_refused", "level": "error",
                "path": "/srv/a/private\u{fffd}", "failure": {"kind": "invariant", "errno": 9},
            }),
            "path=/srv/a/private\u{fffd}  failure=invariant(errno=9)",
        ),
        (
            Diagnostic::BoundNotAsRead {
                watch: reference("watch@/srv/a", 45, Some(145)),
                path: path(b"/srv/a/app.log\xe9"),
            },
            json!({
                "diag": "bound_not_as_read", "level": "debug",
                "watch": "watch@/srv/a", "id": id(45), "minted_by": id(145),
                "path": "/srv/a/app.log\u{fffd}",
            }),
            "watch=watch@/srv/a  path=/srv/a/app.log\u{fffd}",
        ),
        (
            Diagnostic::PendingPathLookFailed {
                watch: reference("watch@/srv/a", 52, Some(152)),
                prefix: path(b"/srv/a\xe9"),
                failure: ProbeFailure::Denied { errno: 13 },
            },
            json!({
                "diag": "pending_path_look_failed", "level": "warn",
                "watch": "watch@/srv/a", "id": id(52), "minted_by": id(152),
                "prefix": "/srv/a\u{fffd}", "failure": {"kind": "denied", "errno": 13},
            }),
            "watch=watch@/srv/a  prefix=/srv/a\u{fffd}  failure=denied(errno=13)",
        ),
        (
            Diagnostic::PendingPathAwaitingSegment {
                watch: reference("watch@/srv/a", 54, Some(154)),
                prefix: path(b"/srv/a\xe9"),
                segment: "app.log".into(),
            },
            json!({
                "diag": "pending_path_awaiting_segment", "level": "debug",
                "watch": "watch@/srv/a", "id": id(54), "minted_by": id(154),
                "prefix": "/srv/a\u{fffd}", "segment": "app.log",
            }),
            "watch=watch@/srv/a  prefix=/srv/a\u{fffd}  segment=app.log",
        ),
        (
            Diagnostic::PendingPathUnwatchable {
                watch: reference("watch@/srv/a", 54, Some(154)),
                prefix: path(b"/srv/a\xe9"),
                segment: "app.fifo".into(),
                kind: UnwatchableKind::Special,
            },
            json!({
                "diag": "pending_path_unwatchable", "level": "warn",
                "watch": "watch@/srv/a", "id": id(54), "minted_by": id(154),
                "prefix": "/srv/a\u{fffd}", "segment": "app.fifo", "kind": "special",
            }),
            "watch=watch@/srv/a  prefix=/srv/a\u{fffd}  segment=app.fifo  kind=special",
        ),
        (
            Diagnostic::PendingPathMaterialized {
                watch: reference("watch@/srv/a", 58, Some(158)),
                prior: StateLabel::Parked,
                witness: DescentWitness::Unobserved,
            },
            json!({
                "diag": "pending_path_materialized", "level": "info",
                "watch": "watch@/srv/a", "id": id(58), "minted_by": id(158),
                "prior": "parked", "witness": "unobserved",
            }),
            "watch=watch@/srv/a  prior=parked  witness=unobserved",
        ),
        (
            Diagnostic::WatchReaped { watch: reference("watch@/srv/a", 61, Some(161)) },
            json!({
                "diag": "watch_reaped", "level": "info",
                "watch": "watch@/srv/a", "id": id(61), "minted_by": id(161),
            }),
            "watch=watch@/srv/a",
        ),
        (
            Diagnostic::WatchParked {
                watch: reference("watch@/srv/a", 62, Some(162)),
                prefix: Some(path(b"/srv/a\xe9")),
                refusal: Some(WatchRefusal {
                    path: path(b"/srv/a/private\xe9"),
                    failure: WatchFailure::Unwatchable { errno: 13 },
                }),
            },
            json!({
                "diag": "watch_parked", "level": "warn",
                "watch": "watch@/srv/a", "id": id(62), "minted_by": id(162),
                "prefix": "/srv/a\u{fffd}", "path": "/srv/a/private\u{fffd}",
                "failure": {"kind": "unwatchable", "errno": 13},
            }),
            "watch=watch@/srv/a  prefix=/srv/a\u{fffd}  path=/srv/a/private\u{fffd}  \
             failure=unwatchable(errno=13)",
        ),
        (
            Diagnostic::WatchParked {
                watch: reference("watch@/srv/a", 62, Some(162)),
                prefix: Some(path(b"/srv/a\xe9")),
                refusal: None,
            },
            json!({
                "diag": "watch_parked", "level": "warn",
                "watch": "watch@/srv/a", "id": id(62), "minted_by": id(162),
                "prefix": "/srv/a\u{fffd}",
            }),
            "watch=watch@/srv/a  prefix=/srv/a\u{fffd}",
        ),
        (
            Diagnostic::WatchParked {
                watch: reference("watch@/srv/a", 62, Some(162)),
                prefix: None,
                refusal: None,
            },
            json!({
                "diag": "watch_parked", "level": "warn",
                "watch": "watch@/srv/a", "id": id(62), "minted_by": id(162), "prefix": null,
            }),
            "watch=watch@/srv/a",
        ),
        (
            Diagnostic::WatchClaimPurged {
                watch: reference("watch@/srv/a", 70, Some(170)),
                claim: ClaimKind::Anchor,
                path: path(b"/srv/a\xe9"),
                failure: WatchFailure::Unwatchable { errno: 28 },
            },
            json!({
                "diag": "watch_claim_purged", "level": "warn",
                "watch": "watch@/srv/a", "id": id(70), "minted_by": id(170),
                "claim": "anchor", "path": "/srv/a\u{fffd}",
                "failure": {"kind": "unwatchable", "errno": 28},
            }),
            "watch=watch@/srv/a  claim=anchor  path=/srv/a\u{fffd}  failure=unwatchable(errno=28)",
        ),
        (
            Diagnostic::AnchorKindMismatch {
                watch: reference("watch@/srv/a", 91, Some(191)),
                prior_kind: ResourceKind::Dir,
                response_kind: ResourceKind::File,
            },
            json!({
                "diag": "anchor_kind_mismatch", "level": "error",
                "watch": "watch@/srv/a", "id": id(91), "minted_by": id(191),
                "prior_kind": "dir", "response_kind": "file",
            }),
            "watch=watch@/srv/a  prior_kind=dir  response_kind=file",
        ),
        (
            // A change in every class, so the order its words are joined in is pinned whole.
            Diagnostic::EventAbsorbedByRun {
                watch: reference("watch@/srv/a", 100, Some(200)),
                path: path(b"/srv/a/out\xe9"),
                event: FsEvent::Changed(
                    ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
                ),
            },
            json!({
                "diag": "event_absorbed_by_run", "level": "trace",
                "watch": "watch@/srv/a", "id": id(100), "minted_by": id(200),
                "path": "/srv/a/out\u{fffd}",
                "event": "structure_changed+content_changed+metadata_changed",
            }),
            "watch=watch@/srv/a  path=/srv/a/out\u{fffd}  \
             event=structure_changed+content_changed+metadata_changed",
        ),
        (
            Diagnostic::QuiescenceCeilingUnreadable {
                watch: reference("watch@/srv/a", 120, Some(220)),
                first_unread: path(b"/tmp/x/y\xe9"),
            },
            json!({
                "diag": "quiescence_ceiling_unreadable", "level": "warn",
                "watch": "watch@/srv/a", "id": id(120), "minted_by": id(220),
                "first_unread": "/tmp/x/y\u{fffd}",
            }),
            "watch=watch@/srv/a  first_unread=/tmp/x/y\u{fffd}",
        ),
        (
            Diagnostic::QuiescenceUnreadable {
                watch: reference("watch@/srv/a", 121, Some(221)),
                unread: path(b"/tmp/x/z\xe9"),
            },
            json!({
                "diag": "quiescence_unreadable", "level": "warn",
                "watch": "watch@/srv/a", "id": id(121), "minted_by": id(221),
                "unread": "/tmp/x/z\u{fffd}",
            }),
            "watch=watch@/srv/a  unread=/tmp/x/z\u{fffd}",
        ),
        (
            Diagnostic::SensorOverflow,
            json!({"diag": "sensor_overflow", "level": "warn"}),
            "",
        ),
        (
            Diagnostic::WatchAttached { watch: reference("watch@/srv/a", 150, Some(161)) },
            json!({
                "diag": "watch_attached", "level": "debug",
                "watch": "watch@/srv/a", "id": id(150), "minted_by": id(161),
            }),
            "watch=watch@/srv/a  id=4294967446  minted_by=4294967457",
        ),
        (
            // A declared watch, by a name past what a `CompactString` holds inline.
            Diagnostic::WatchAttached { watch: reference("release-artifacts-rebuild", 150, None) },
            json!({
                "diag": "watch_attached", "level": "info",
                "watch": "release-artifacts-rebuild", "id": id(150), "minted_by": null,
            }),
            "watch=release-artifacts-rebuild  id=4294967446",
        ),
        (
            Diagnostic::WatchFired {
                watch: reference("watch@/srv/c", 151, Some(159)),
                count: NonZeroU32::new(3).expect("three"),
                forced: Some(WindowOrigin {
                    by: WindowTrigger::Surprise,
                    path: Some(path(b"/srv/c/name.part\xe9")),
                }),
            },
            json!({
                "diag": "watch_fired", "level": "info",
                "watch": "watch@/srv/c", "id": id(151), "minted_by": id(159),
                "count": 3, "forced": {"by": "surprise", "path": "/srv/c/name.part\u{fffd}"},
            }),
            "watch=watch@/srv/c  count=3  forced=surprise(/srv/c/name.part\u{fffd})",
        ),
        (
            Diagnostic::WatchFired {
                watch: reference("watch@/srv/c", 151, Some(159)),
                count: NonZeroU32::new(3).expect("three"),
                forced: None,
            },
            json!({
                "diag": "watch_fired", "level": "info",
                "watch": "watch@/srv/c", "id": id(151), "minted_by": id(159),
                "count": 3, "forced": null,
            }),
            "watch=watch@/srv/c  count=3",
        ),
        (
            Diagnostic::WatchFired {
                watch: reference("watch@/srv/c", 151, Some(159)),
                count: NonZeroU32::new(3).expect("three"),
                forced: Some(WindowOrigin { by: WindowTrigger::Surprise, path: None }),
            },
            json!({
                "diag": "watch_fired", "level": "info",
                "watch": "watch@/srv/c", "id": id(151), "minted_by": id(159),
                "count": 3, "forced": {"by": "surprise", "path": null},
            }),
            "watch=watch@/srv/c  count=3  forced=surprise",
        ),
        (
            Diagnostic::RunFailed {
                watch: reference("watch@/srv/d", 164, Some(165)),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Exit { code: 1 },
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "watch": "watch@/srv/d", "id": id(164), "minted_by": id(165),
                "commands": 4, "failed": 2, "last": {"kind": "exit", "code": 1},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=exit(1)",
        ),
        (
            Diagnostic::RunFailed {
                watch: reference("watch@/srv/d", 164, Some(165)),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Unstarted { errno: Some(2) },
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "watch": "watch@/srv/d", "id": id(164), "minted_by": id(165),
                "commands": 4, "failed": 2, "last": {"kind": "unstarted", "errno": 2},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=unstarted(errno=2)",
        ),
        (
            Diagnostic::RunFailed {
                watch: reference("watch@/srv/d", 164, Some(165)),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Unstarted { errno: None },
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "watch": "watch@/srv/d", "id": id(164), "minted_by": id(165),
                "commands": 4, "failed": 2, "last": {"kind": "unstarted", "errno": null},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=unstarted",
        ),
        (
            Diagnostic::RunFailed {
                watch: reference("watch@/srv/d", 164, Some(165)),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Internal,
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "watch": "watch@/srv/d", "id": id(164), "minted_by": id(165),
                "commands": 4, "failed": 2, "last": {"kind": "internal"},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=internal",
        ),
        (
            Diagnostic::RunFailed {
                watch: reference("watch@/srv/d", 164, Some(165)),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Stopped,
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "watch": "watch@/srv/d", "id": id(164), "minted_by": id(165),
                "commands": 4, "failed": 2, "last": {"kind": "stopped"},
            }),
            "watch=watch@/srv/d  commands=4  failed=2  last=stopped",
        ),
        (
            Diagnostic::QuiescenceAbsorbed { watch: reference("watch@/srv/a", 157, Some(257)) },
            json!({
                "diag": "quiescence_absorbed", "level": "info",
                "watch": "watch@/srv/a", "id": id(157), "minted_by": id(257),
            }),
            "watch=watch@/srv/a",
        ),
        (
            Diagnostic::AbsorbArmed {
                watch: reference("watch@/srv/a", 158, Some(258)),
                mode: AbsorbMode::ConsumeOnFirst,
            },
            json!({
                "diag": "absorb_armed", "level": "info",
                "watch": "watch@/srv/a", "id": id(158), "minted_by": id(258),
                "mode": "consume_on_first",
            }),
            "watch=watch@/srv/a  mode=consume_on_first",
        ),
        (
            Diagnostic::WatchDetached {
                watch: reference("watch@/srv/d", 153, Some(160)),
                reason: DetachReason::TemplateDetached,
                running: None,
            },
            json!({
                "diag": "watch_detached", "level": "info",
                "watch": "watch@/srv/d", "id": id(153), "minted_by": id(160),
                "reason": "template_detached", "running": null,
            }),
            "watch=watch@/srv/d  reason=template_detached",
        ),
        (
            // A watch removed while its commands run, which run on to their end.
            Diagnostic::WatchDetached {
                watch: reference("watch", 153, None),
                reason: DetachReason::Removed,
                running: NonZeroU32::new(2),
            },
            json!({
                "diag": "watch_detached", "level": "info",
                "watch": "watch", "id": id(153), "minted_by": null,
                "reason": "removed", "running": 2,
            }),
            "watch=watch  reason=removed  running=2",
        ),
        (
            // A watch a request made: a match is rebound with its dynamic watch, under its line.
            Diagnostic::WatchRebound { watch: reference("watch", 155, None) },
            json!({
                "diag": "watch_rebound", "level": "info",
                "watch": "watch", "id": id(155), "minted_by": null,
            }),
            "watch=watch",
        ),
        (
            Diagnostic::DiscoveryMinted {
                watch: reference("watch", 190, Some(290)),
                path: path(b"/srv/app1/log\xe9"),
                kind: ResourceKind::Dir,
                entry: MintEntry::Appeared,
            },
            json!({
                "diag": "discovery_minted", "level": "debug",
                "watch": "watch", "id": id(190), "minted_by": id(290),
                "path": "/srv/app1/log\u{fffd}", "kind": "dir", "entry": "appeared",
            }),
            "watch=watch  path=/srv/app1/log\u{fffd}  kind=dir  entry=appeared",
        ),
        (
            Diagnostic::DiscoveryUnsupportedAnchorKind {
                watch: reference("watch", 194, Some(294)),
                path: path(b"/srv/app1/current\xe9"),
                kind: UnwatchableKind::Special,
            },
            json!({
                "diag": "discovery_unsupported_anchor_kind", "level": "warn",
                "watch": "watch", "id": id(194), "minted_by": id(294),
                "path": "/srv/app1/current\u{fffd}", "kind": "special",
            }),
            "watch=watch  path=/srv/app1/current\u{fffd}  kind=special",
        ),
        (
            Diagnostic::DiscoveryFanoutThreshold {
                watch: reference("watch", 191, Some(291)),
                count: 1024,
            },
            json!({
                "diag": "discovery_fanout_threshold", "level": "warn",
                "watch": "watch", "id": id(191), "minted_by": id(291), "count": 1024,
            }),
            "watch=watch  count=1024",
        ),
        (
            Diagnostic::DiscoveryDenied {
                watch: reference("watch", 194, Some(294)),
                path: path(b"/srv/lost+found\xe9"),
            },
            json!({
                "diag": "discovery_denied", "level": "warn",
                "watch": "watch", "id": id(194), "minted_by": id(294),
                "path": "/srv/lost+found\u{fffd}",
            }),
            "watch=watch  path=/srv/lost+found\u{fffd}",
        ),
    ]
    .into_iter()
    .map(|(diagnostic, line, fields)| (diagnostic, at_the_epoch(line), fields))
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

/// `line`, said at the epoch: a line's time is its fan-out's, not its diagnostic's, so no row of
/// [`diagnostic_lines`] spells one.
fn at_the_epoch(mut line: Value) -> Value {
    line["at"] = json!("1970-01-01T00:00:00Z");
    line
}

/// The number the wire carries for slot `number`'s first key.
#[must_use]
pub fn id(number: u64) -> u64 {
    key::<WatchId>(number).as_u64()
}

/// A pin where the platform's watcher decides it: kqueue's, or inotify's.
#[must_use]
pub fn per_watcher<T>(kqueue: T, inotify: T) -> T {
    if cfg!(target_os = "linux") { inotify } else { kqueue }
}
