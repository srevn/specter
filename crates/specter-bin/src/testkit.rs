//! Fixtures the bin's tests share, behind the `testkit` Cargo feature; the oracle's stepped world
//! is [`world`].

pub mod world;

use serde_json::{Value, json};
use specter_config::Config;
use specter_core::testkit::{dir_snapshot, key, proven};
use specter_core::{
    AbsorbMode, BurstHelper, ClaimKind, ClassSet, CorrelationId, Departure, DescentEntry,
    DescentWitness, DetachReason, Diagnostic, EffectCompletion, EffectOutcome, EntryKind, Failures,
    ForcedWindow, FsEvent, Input, LossyPath, MintEntry, OverflowScope, ProbeCorrelation,
    ProbeFailure, ProfileStateDiscriminant, ReapTrigger, ResourceKind, SpliceFailureCause, SubId,
    SubRef, Termination, TimerId, UnwatchableKind, WatchFailure, WindowTrigger,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    Verify, attach_discovery, conclude_with, pre_place_dir, seed_to_idle,
};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A fresh daemon's driver state; nothing binds its socket path. Only the crate's own tests build
/// one: its type is crate-private, so the fixture cannot join the public ones below.
#[cfg(test)]
pub(crate) fn fresh_state() -> crate::driver::DriverState {
    crate::driver::DriverState::new("/tmp/specter-test.sock".into())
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

/// An engine with every active watch in `config` attached, in source order. The attach outputs are
/// dropped: the projections read the registries.
#[must_use]
pub fn engine_with(config: &Config) -> Engine {
    let mut engine = Engine::new();
    let now = Instant::now();
    for spec in config.active_watches() {
        let _ = engine.step(Input::AttachSub(spec.to_attach_request()), now);
    }
    engine
}

/// Owns an engine and drains its in-flight probes before it drops: every attach arms one, and
/// `ProbeSlot`'s tripwire (`specter_core::probe`) panics when an armed slot is destroyed.
#[derive(Debug)]
pub struct EngineGuard(Engine);

impl EngineGuard {
    #[must_use]
    pub const fn wrap(engine: Engine) -> Self {
        Self(engine)
    }

    #[must_use]
    pub const fn engine(&self) -> &Engine {
        &self.0
    }
}

impl Drop for EngineGuard {
    fn drop(&mut self) {
        let _ = self.0.cancel_all_probes();
    }
}

/// The watch `w` on `/w`, which a change woke once and whose tree settled as its first read found
/// it: nothing ran, and its Profile counts the burst suppressed.
#[must_use]
pub fn woken_over_its_baseline() -> (Engine, Config) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut engine = Engine::new();
    let now = Instant::now();
    let anchor = pre_place_dir(&mut engine, &["w"]);
    for spec in config.active_watches() {
        let _ = engine.step(Input::AttachSub(spec.to_attach_request()), now);
    }
    let sub = engine.subs().find_by_name("w").expect("the watch attaches");
    let profile = engine.subs().get(sub).expect("a live Sub").profile();
    let tree = dir_snapshot(&[]);
    let seeded = seed_to_idle(&mut engine, profile, &tree, now);
    let input = Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) };
    let _ = engine.step(input, seeded);
    let _ = conclude_with(&mut engine, profile, || proven(Arc::clone(&tree)), seeded);
    (engine, config)
}

/// The watch `w` on `/w`, which a file made under it woke and ran: its one command ended as
/// `outcome`, at the instant returned, a while after the run began.
#[must_use]
pub fn ran(outcome: EffectOutcome) -> (Engine, Config, Instant) {
    let config = config_from_watches(&[("w", "/w", true)]);
    let mut engine = Engine::new();
    let now = Instant::now();
    let anchor = pre_place_dir(&mut engine, &["w"]);
    for spec in config.active_watches() {
        let _ = engine.step(Input::AttachSub(spec.to_attach_request()), now);
    }
    let sub = engine.subs().find_by_name("w").expect("the watch attaches");
    let profile = engine.subs().get(sub).expect("a live Sub").profile();
    let seeded = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
    let input = Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) };
    let _ = engine.step(input, seeded);
    let grown = dir_snapshot(&[("a", EntryKind::File, 1)]);
    let Verify { out, at } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&grown)), seeded);
    let effect = out.effects().first().expect("the file runs the watch");
    let ended = at + Duration::from_secs(1);
    let _ = engine.step(Input::EffectComplete(EffectCompletion::new(effect, outcome)), ended);
    (engine, config, ended)
}

/// Mint a Sub per match the way the daemon does.
///
/// A template `disc` on `/srv/*` attaches at a pre-placed `/srv`, and its Seed's walk lists
/// `matches`, each of which the pass mints as `disc@/srv/<match>`. Returns the minted Subs in
/// `matches`' order; their own Seeds are left in flight.
pub fn mint<const N: usize>(engine: &mut Engine, matches: [&str; N]) -> [SubId; N] {
    let now = Instant::now();
    pre_place_dir(engine, &["srv"]);
    let (_, discovery) = attach_discovery(engine, "disc", "/srv/*", now);
    let listing: Vec<_> =
        matches.iter().zip(1..).map(|(&name, inode)| (name, EntryKind::Dir, inode)).collect();
    let _ = seed_to_idle(engine, discovery, &dir_snapshot(&listing), now);
    matches.map(|name| {
        engine
            .subs()
            .find_by_name(&format!("disc@/srv/{name}"))
            .expect("the pass mints every match")
    })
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
            Diagnostic::StaleTimer { id: TimerId::from(9) },
            json!({"diag": "stale_timer", "level": "warn", "id": 9}),
            "id=9",
        ),
        (
            Diagnostic::EffectCompleteUnawaited {
                sub: SubRef { id: key(11), name: "watch@/srv/b".into(), minted_by: Some(key(12)) },
                profile: key(22),
                correlation: CorrelationId::from(41),
                outcome: EffectOutcome::Failed(Termination::Exit { code: 3 }),
            },
            json!({
                "diag": "effect_complete_unawaited", "level": "warn",
                "sub": id(11), "name": "watch@/srv/b", "minted_by": id(12), "profile": id(22),
                "correlation": 41, "outcome": {"kind": "exit", "code": 3},
            }),
            "watch=watch@/srv/b  profile=4294967318  correlation=41  outcome=exit(3)",
        ),
        (
            Diagnostic::EffectCompleteForUnknownSub {
                sub: key(13),
                correlation: CorrelationId::from(42),
                outcome: EffectOutcome::Ok,
            },
            json!({
                "diag": "effect_complete_for_unknown_sub", "level": "warn",
                "sub": id(13), "correlation": 42, "outcome": {"kind": "ok"},
            }),
            "sub=4294967309  correlation=42  outcome=ok",
        ),
        (
            Diagnostic::EffectCompleteForUnknownSub {
                sub: key(13),
                correlation: CorrelationId::from(42),
                outcome: EffectOutcome::Failed(Termination::Signal { signal: 9 }),
            },
            json!({
                "diag": "effect_complete_for_unknown_sub", "level": "warn",
                "sub": id(13), "correlation": 42, "outcome": {"kind": "signal", "signal": 9},
            }),
            "sub=4294967309  correlation=42  outcome=signal(9)",
        ),
        (
            Diagnostic::DetachUnknownSub { sub: key(17) },
            json!({"diag": "detach_unknown_sub", "level": "warn", "sub": id(17)}),
            "sub=4294967313",
        ),
        (
            Diagnostic::ConfigDiffUnknownSub { name: "foo".into() },
            json!({"diag": "config_diff_unknown_sub", "level": "info", "name": "foo"}),
            "name=foo",
        ),
        (
            Diagnostic::ConfigDiffRebindFallbackAttach { name: "baz".into() },
            json!({"diag": "config_diff_rebind_fallback_attach", "level": "info", "name": "baz"}),
            "name=baz",
        ),
        (
            Diagnostic::ProbeVanished { profile: key(31) },
            json!({"diag": "probe_vanished", "level": "warn", "profile": id(31)}),
            "profile=4294967327",
        ),
        (
            Diagnostic::ProbeFailed {
                profile: key(32),
                failure: ProbeFailure::Denied { errno: 13 },
            },
            json!({
                "diag": "probe_failed", "level": "warn",
                "profile": id(32), "failure": {"kind": "denied", "errno": 13},
            }),
            "profile=4294967328  failure=denied(errno=13)",
        ),
        (
            Diagnostic::EventClassDropped {
                resource: key(40),
                event: FsEvent::Changed(ClassSet::CONTENT),
                profile: key(41),
            },
            json!({
                "diag": "event_class_dropped", "level": "trace",
                "resource": id(40), "event": "content_changed", "profile": id(41),
            }),
            "resource=4294967336  event=content_changed  profile=4294967337",
        ),
        (
            Diagnostic::EventClassDropped {
                resource: key(40),
                event: FsEvent::Gone(Departure::Revoked),
                profile: key(41),
            },
            json!({
                "diag": "event_class_dropped", "level": "trace",
                "resource": id(40), "event": "revoked", "profile": id(41),
            }),
            "resource=4294967336  event=revoked  profile=4294967337",
        ),
        (
            Diagnostic::EventOutsideProofObject {
                resource: key(45),
                event: FsEvent::Changed(ClassSet::STRUCTURE),
                profile: key(46),
            },
            json!({
                "diag": "event_outside_proof_object", "level": "trace",
                "resource": id(45), "event": "structure_changed", "profile": id(46),
            }),
            "resource=4294967341  event=structure_changed  profile=4294967342",
        ),
        (
            Diagnostic::EventOnUnwatchedResource { resource: key(42) },
            json!({"diag": "event_on_unwatched_resource", "level": "warn", "resource": id(42)}),
            "resource=4294967338",
        ),
        (
            Diagnostic::EventNoConsumer { resource: key(43) },
            json!({"diag": "event_no_consumer", "level": "trace", "resource": id(43)}),
            "resource=4294967339",
        ),
        (
            Diagnostic::WatchOpRejected {
                resource: key(44),
                failure: WatchFailure::Pressure { errno: 24 },
            },
            json!({
                "diag": "watch_op_rejected", "level": "debug",
                "resource": id(44), "failure": {"kind": "pressure", "errno": 24},
            }),
            "resource=4294967340  failure=pressure(errno=24)",
        ),
        (
            Diagnostic::WatchOpRejected {
                resource: key(44),
                failure: WatchFailure::Unwatchable { errno: 13 },
            },
            json!({
                "diag": "watch_op_rejected", "level": "warn",
                "resource": id(44), "failure": {"kind": "unwatchable", "errno": 13},
            }),
            "resource=4294967340  failure=unwatchable(errno=13)",
        ),
        (
            Diagnostic::WatchOpRejected {
                resource: key(44),
                failure: WatchFailure::Invariant { errno: 9 },
            },
            json!({
                "diag": "watch_op_rejected", "level": "error",
                "resource": id(44), "failure": {"kind": "invariant", "errno": 9},
            }),
            "resource=4294967340  failure=invariant(errno=9)",
        ),
        (
            Diagnostic::BoundNotAsRead { profile: key(45), resource: key(46) },
            json!({"diag": "bound_not_as_read", "level": "debug", "profile": id(45), "resource": id(46)}),
            "profile=4294967341  resource=4294967342",
        ),
        (
            Diagnostic::PendingPathProbeVanished { profile: key(50), prefix: key(51) },
            json!({"diag": "pending_path_probe_vanished", "level": "warn", "profile": id(50), "prefix": id(51)}),
            "profile=4294967346  prefix=4294967347",
        ),
        (
            Diagnostic::PendingPathProbeFailed {
                profile: key(52),
                prefix: key(53),
                failure: ProbeFailure::Pressure { errno: 24 },
            },
            json!({
                "diag": "pending_path_probe_failed", "level": "warn",
                "profile": id(52), "prefix": id(53), "failure": {"kind": "pressure", "errno": 24},
            }),
            "profile=4294967348  prefix=4294967349  failure=pressure(errno=24)",
        ),
        (
            Diagnostic::PendingPathAwaitingSegment {
                profile: key(54),
                prefix: key(55),
                segment: "app.log".into(),
            },
            json!({
                "diag": "pending_path_awaiting_segment", "level": "debug",
                "profile": id(54), "prefix": id(55), "segment": "app.log",
            }),
            "profile=4294967350  prefix=4294967351  segment=app.log",
        ),
        (
            Diagnostic::PendingPathUnwatchable {
                profile: key(54),
                prefix: key(55),
                segment: "app.fifo".into(),
                kind: UnwatchableKind::Special,
            },
            json!({
                "diag": "pending_path_unwatchable", "level": "warn",
                "profile": id(54), "prefix": id(55), "segment": "app.fifo", "kind": "special",
            }),
            "profile=4294967350  prefix=4294967351  segment=app.fifo  kind=special",
        ),
        (
            Diagnostic::PendingPathRetriesExhausted {
                profile: key(56),
                prefix: key(57),
                retries: 3,
                errno: 24,
            },
            json!({
                "diag": "pending_path_retries_exhausted", "level": "warn",
                "profile": id(56), "prefix": id(57), "retries": 3, "errno": 24,
            }),
            "profile=4294967352  prefix=4294967353  retries=3  errno=24",
        ),
        (
            Diagnostic::PendingPathMaterialized {
                profile: key(58),
                anchor: key(59),
                entry: DescentEntry::Park,
                witness: DescentWitness::Unobserved,
            },
            json!({
                "diag": "pending_path_materialized", "level": "info",
                "profile": id(58), "anchor": id(59), "entry": "park", "witness": "unobserved",
            }),
            "profile=4294967354  anchor=4294967355  entry=park  witness=unobserved",
        ),
        (
            Diagnostic::PendingPathMaterialized {
                profile: key(58),
                anchor: key(59),
                entry: DescentEntry::Attach,
                witness: DescentWitness::Unobserved,
            },
            json!({
                "diag": "pending_path_materialized", "level": "debug",
                "profile": id(58), "anchor": id(59), "entry": "attach", "witness": "unobserved",
            }),
            "profile=4294967354  anchor=4294967355  entry=attach  witness=unobserved",
        ),
        (
            Diagnostic::PendingPathMaterialized {
                profile: key(58),
                anchor: key(59),
                entry: DescentEntry::Attach,
                witness: DescentWitness::Appeared,
            },
            json!({
                "diag": "pending_path_materialized", "level": "info",
                "profile": id(58), "anchor": id(59), "entry": "attach", "witness": "appeared",
            }),
            "profile=4294967354  anchor=4294967355  entry=attach  witness=appeared",
        ),
        (
            Diagnostic::ReapPendingCancelled { profile: key(60) },
            json!({"diag": "reap_pending_cancelled", "level": "debug", "profile": id(60)}),
            "profile=4294967356",
        ),
        (
            Diagnostic::ProfileReaped { profile: key(61), via: ReapTrigger::Immediate },
            json!({"diag": "profile_reaped", "level": "info", "profile": id(61), "via": "immediate"}),
            "profile=4294967357  via=immediate",
        ),
        (
            Diagnostic::ProfileParked { profile: key(62), recovery: Some(key(63)) },
            json!({"diag": "profile_parked", "level": "warn", "profile": id(62), "recovery": id(63)}),
            "profile=4294967358  recovery=4294967359",
        ),
        (
            Diagnostic::ProfileParked { profile: key(62), recovery: None },
            json!({"diag": "profile_parked", "level": "warn", "profile": id(62), "recovery": null}),
            "profile=4294967358",
        ),
        (
            Diagnostic::ProfileClaimPurged {
                profile: key(70),
                claim: ClaimKind::Anchor,
                resource: key(71),
                failure: WatchFailure::Unwatchable { errno: 28 },
            },
            json!({
                "diag": "profile_claim_purged", "level": "warn",
                "profile": id(70), "claim": "anchor", "resource": id(71),
                "failure": {"kind": "unwatchable", "errno": 28},
            }),
            "profile=4294967366  claim=anchor  resource=4294967367  failure=unwatchable(errno=28)",
        ),
        (
            Diagnostic::AttachPathInvalid { path: path(b"/tmp/x\xe9"), hint: "relative".into() },
            json!({
                "diag": "attach_path_invalid", "level": "error",
                "path": "/tmp/x\u{fffd}", "hint": "relative",
            }),
            "path=/tmp/x\u{fffd}  hint=relative",
        ),
        (
            Diagnostic::AttachResourceStale { resource: key(90) },
            json!({"diag": "attach_resource_stale", "level": "warn", "resource": id(90)}),
            "resource=4294967386",
        ),
        (
            Diagnostic::AnchorKindMismatch {
                profile: key(91),
                prior_kind: ResourceKind::Dir,
                response_kind: ResourceKind::File,
            },
            json!({
                "diag": "anchor_kind_mismatch", "level": "error",
                "profile": id(91), "prior_kind": "dir", "response_kind": "file",
            }),
            "profile=4294967387  prior_kind=dir  response_kind=file",
        ),
        (
            Diagnostic::SpliceCrossedUncovered {
                profile: key(92),
                target: key(93),
                cause: SpliceFailureCause::TargetOutsideAnchorSubtree,
            },
            json!({
                "diag": "splice_crossed_uncovered", "level": "warn",
                "profile": id(92), "target": id(93), "cause": "target_outside_anchor_subtree",
            }),
            "profile=4294967388  target=4294967389  cause=target_outside_anchor_subtree",
        ),
        (
            // A change in every class, so the order its words are joined in is pinned whole.
            Diagnostic::EventAbsorbedByRun {
                profile: key(100),
                resource: key(101),
                event: FsEvent::Changed(
                    ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
                ),
            },
            json!({
                "diag": "event_absorbed_by_run", "level": "trace",
                "profile": id(100), "resource": id(101),
                "event": "structure_changed+content_changed+metadata_changed",
            }),
            "profile=4294967396  resource=4294967397  \
             event=structure_changed+content_changed+metadata_changed",
        ),
        (
            Diagnostic::QuiescenceCeilingUnreadable {
                profile: key(120),
                first_unread: path(b"/tmp/x/y\xe9"),
            },
            json!({
                "diag": "quiescence_ceiling_unreadable", "level": "warn",
                "profile": id(120), "first_unread": "/tmp/x/y\u{fffd}",
            }),
            "profile=4294967416  first_unread=/tmp/x/y\u{fffd}",
        ),
        (
            Diagnostic::QuiescenceUnreadable { profile: key(121), unread: path(b"/tmp/x/z\xe9") },
            json!({
                "diag": "quiescence_unreadable", "level": "warn",
                "profile": id(121), "unread": "/tmp/x/z\u{fffd}",
            }),
            "profile=4294967417  unread=/tmp/x/z\u{fffd}",
        ),
        (
            Diagnostic::SensorOverflow { scope: OverflowScope::Global },
            json!({"diag": "sensor_overflow", "level": "warn", "scope": {"scope": "global"}}),
            "scope=global",
        ),
        (
            Diagnostic::SensorOverflow { scope: OverflowScope::Resource(key(130)) },
            json!({
                "diag": "sensor_overflow", "level": "warn",
                "scope": {"scope": "resource", "resource": id(130)},
            }),
            "scope=resource/4294967426",
        ),
        (
            Diagnostic::SubAttached {
                sub: SubRef { id: key(150), name: "watch@/srv/a".into(), minted_by: Some(key(161)) },
                profile: key(163),
            },
            json!({
                "diag": "sub_attached", "level": "debug",
                "sub": id(150), "name": "watch@/srv/a", "minted_by": id(161), "profile": id(163),
            }),
            "watch=watch@/srv/a  sub=4294967446  profile=4294967459  minted_by=4294967457",
        ),
        (
            // A declared watch, by a name past what a `CompactString` holds inline.
            Diagnostic::SubAttached {
                sub: SubRef {
                    id: key(150),
                    name: "release-artifacts-rebuild".into(),
                    minted_by: None,
                },
                profile: key(163),
            },
            json!({
                "diag": "sub_attached", "level": "info",
                "sub": id(150), "name": "release-artifacts-rebuild", "minted_by": null,
                "profile": id(163),
            }),
            "watch=release-artifacts-rebuild  sub=4294967446  profile=4294967459",
        ),
        (
            Diagnostic::SubFired {
                sub: SubRef { id: key(151), name: "watch@/srv/c".into(), minted_by: Some(key(159)) },
                profile: key(152),
                count: NonZeroU32::new(3).expect("three"),
                forced: Some(ForcedWindow {
                    by: WindowTrigger::Surprise,
                    path: Some(path(b"/srv/c/name.part\xe9")),
                }),
            },
            json!({
                "diag": "sub_fired", "level": "info",
                "sub": id(151), "name": "watch@/srv/c", "minted_by": id(159), "profile": id(152),
                "count": 3, "forced": {"by": "surprise", "path": "/srv/c/name.part\u{fffd}"},
            }),
            "watch=watch@/srv/c  profile=4294967448  count=3  \
             forced=surprise(/srv/c/name.part\u{fffd})",
        ),
        (
            Diagnostic::SubFired {
                sub: SubRef {
                    id: key(151),
                    name: "watch@/srv/c".into(),
                    minted_by: Some(key(159)),
                },
                profile: key(152),
                count: NonZeroU32::new(3).expect("three"),
                forced: None,
            },
            json!({
                "diag": "sub_fired", "level": "info",
                "sub": id(151), "name": "watch@/srv/c", "minted_by": id(159), "profile": id(152),
                "count": 3, "forced": null,
            }),
            "watch=watch@/srv/c  profile=4294967448  count=3",
        ),
        (
            Diagnostic::SubFired {
                sub: SubRef {
                    id: key(151),
                    name: "watch@/srv/c".into(),
                    minted_by: Some(key(159)),
                },
                profile: key(152),
                count: NonZeroU32::new(3).expect("three"),
                forced: Some(ForcedWindow { by: WindowTrigger::Surprise, path: None }),
            },
            json!({
                "diag": "sub_fired", "level": "info",
                "sub": id(151), "name": "watch@/srv/c", "minted_by": id(159), "profile": id(152),
                "count": 3, "forced": {"by": "surprise", "path": null},
            }),
            "watch=watch@/srv/c  profile=4294967448  count=3  forced=surprise",
        ),
        (
            Diagnostic::RunFailed {
                sub: SubRef { id: key(164), name: "watch@/srv/d".into(), minted_by: Some(key(165)) },
                profile: key(166),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Exit { code: 1 },
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "sub": id(164), "name": "watch@/srv/d", "minted_by": id(165), "profile": id(166),
                "commands": 4, "failed": 2, "last": {"kind": "exit", "code": 1},
            }),
            "watch=watch@/srv/d  profile=4294967462  commands=4  failed=2  last=exit(1)",
        ),
        (
            Diagnostic::RunFailed {
                sub: SubRef {
                    id: key(164),
                    name: "watch@/srv/d".into(),
                    minted_by: Some(key(165)),
                },
                profile: key(166),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Internal,
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "sub": id(164), "name": "watch@/srv/d", "minted_by": id(165), "profile": id(166),
                "commands": 4, "failed": 2, "last": {"kind": "internal"},
            }),
            "watch=watch@/srv/d  profile=4294967462  commands=4  failed=2  last=internal",
        ),
        (
            Diagnostic::RunFailed {
                sub: SubRef {
                    id: key(164),
                    name: "watch@/srv/d".into(),
                    minted_by: Some(key(165)),
                },
                profile: key(166),
                commands: NonZeroU32::new(4).expect("four"),
                failures: Failures {
                    count: NonZeroU32::new(2).expect("two"),
                    last: Termination::Stopped,
                },
            },
            json!({
                "diag": "run_failed", "level": "warn",
                "sub": id(164), "name": "watch@/srv/d", "minted_by": id(165), "profile": id(166),
                "commands": 4, "failed": 2, "last": {"kind": "stopped"},
            }),
            "watch=watch@/srv/d  profile=4294967462  commands=4  failed=2  last=stopped",
        ),
        (
            Diagnostic::QuiescenceAbsorbed { profile: key(157) },
            json!({"diag": "quiescence_absorbed", "level": "info", "profile": id(157)}),
            "profile=4294967453",
        ),
        (
            Diagnostic::AbsorbArmed { profile: key(158), mode: AbsorbMode::ConsumeOnFirst },
            json!({"diag": "absorb_armed", "level": "info", "profile": id(158), "mode": "consume_on_first"}),
            "profile=4294967454  mode=consume_on_first",
        ),
        (
            Diagnostic::SubDetached {
                sub: SubRef { id: key(153), name: "watch@/srv/d".into(), minted_by: Some(key(160)) },
                profile: key(154),
                reason: DetachReason::TemplateDetached,
            },
            json!({
                "diag": "sub_detached", "level": "info",
                "sub": id(153), "name": "watch@/srv/d", "minted_by": id(160), "profile": id(154),
                "reason": "template_detached",
            }),
            "watch=watch@/srv/d  profile=4294967450  reason=template_detached",
        ),
        (
            Diagnostic::SubRebound {
                sub: SubRef { id: key(155), name: "watch@/srv/e".into(), minted_by: Some(key(162)) },
            },
            json!({
                "diag": "sub_rebound", "level": "info",
                "sub": id(155), "name": "watch@/srv/e", "minted_by": id(162),
            }),
            "watch=watch@/srv/e",
        ),
        (
            Diagnostic::RebindUnknownSub { sub: key(156) },
            json!({"diag": "rebind_unknown_sub", "level": "warn", "sub": id(156)}),
            "sub=4294967452",
        ),
        (
            Diagnostic::DiscoveryMinted {
                template: key(190),
                path: path(b"/srv/app1/log\xe9"),
                kind: ResourceKind::Dir,
                entry: MintEntry::Appeared,
            },
            json!({
                "diag": "discovery_minted", "level": "debug",
                "template": id(190), "path": "/srv/app1/log\u{fffd}", "kind": "dir",
                "entry": "appeared",
            }),
            "template=4294967486  path=/srv/app1/log\u{fffd}  kind=dir  entry=appeared",
        ),
        (
            Diagnostic::DiscoveryUnsupportedAnchorKind {
                template: key(194),
                path: path(b"/srv/app1/current\xe9"),
                kind: UnwatchableKind::Special,
            },
            json!({
                "diag": "discovery_unsupported_anchor_kind", "level": "warn",
                "template": id(194), "path": "/srv/app1/current\u{fffd}", "kind": "special",
            }),
            "template=4294967490  path=/srv/app1/current\u{fffd}  kind=special",
        ),
        (
            Diagnostic::DiscoveryFanoutThreshold { template: key(191), count: 1024 },
            json!({"diag": "discovery_fanout_threshold", "level": "warn", "template": id(191), "count": 1024}),
            "template=4294967487  count=1024",
        ),
        (
            Diagnostic::DiscoverySubReaped {
                template: key(192),
                sub: key(193),
                path: path(b"/srv/app1/log\xe9"),
            },
            json!({
                "diag": "discovery_sub_reaped", "level": "debug",
                "template": id(192), "sub": id(193), "path": "/srv/app1/log\u{fffd}",
            }),
            "template=4294967488  sub=4294967489  path=/srv/app1/log\u{fffd}",
        ),
        (
            Diagnostic::DiscoveryDenied { template: key(194), path: path(b"/srv/lost+found\xe9") },
            json!({
                "diag": "discovery_denied", "level": "warn",
                "template": id(194), "path": "/srv/lost+found\u{fffd}",
            }),
            "template=4294967490  path=/srv/lost+found\u{fffd}",
        ),
        (
            Diagnostic::InvalidBurstTransition {
                profile: key(180),
                helper: BurstHelper::TransitionToVerifying,
                observed: ProfileStateDiscriminant::Idle,
            },
            json!({
                "diag": "invalid_burst_transition", "level": "warn",
                "profile": id(180), "helper": "transition_to_verifying", "observed": "idle",
            }),
            "profile=4294967476  helper=transition_to_verifying  observed=idle",
        ),
        (
            Diagnostic::WalkerContractViolated { owner: key(181) },
            json!({"diag": "walker_contract_violated", "level": "error", "owner": id(181)}),
            "owner=4294967477",
        ),
    ]
    .into_iter()
    .map(|(diagnostic, line, fields)| (diagnostic, at_the_epoch(line), fields))
    .collect()
}

/// Every shape of line the stream carries, beside its fields as `tail` prints them: each
/// diagnostic's, then the fan-out's `_missed`, which no diagnostic makes.
#[must_use]
pub fn stream_lines() -> Vec<(Value, &'static str)> {
    diagnostic_lines()
        .into_iter()
        .map(|(_, line, fields)| (line, fields))
        .chain([(at_the_epoch(json!({"diag": "_missed", "level": "warn", "count": 5})), "count=5")])
        .collect()
}

/// `line`, said at the epoch: a line's time is its fan-out's, not its diagnostic's, so no row of
/// [`diagnostic_lines`] spells one.
fn at_the_epoch(mut line: Value) -> Value {
    line["at"] = json!("1970-01-01T00:00:00Z");
    line
}

/// The number the wire carries for slot `number`'s first key.
fn id(number: u64) -> u64 {
    key::<SubId>(number).as_u64()
}
