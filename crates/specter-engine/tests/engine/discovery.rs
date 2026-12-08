//! Cross-cutting discovery lifecycle — the `MatchChain` Profile role end-to-end.
//!
//! Drives one `Engine` per scenario through attach → cold-Seed reconcile (mint per terminus ×
//! template) → Standard re-reconcile → vanish/recovery/overflow/cascade with synthetic
//! [`ProbeResponse`] injections. The inline tests (`src/discovery.rs`) pin the pass's walk; this
//! file pins the composed behaviour: consequence routing, dedup convergence, lifecycle diagnostics,
//! and the Draining-gate shape filter.
//!
//! Assertions are **converged-state** (the minted registry after quiescence), never step traces —
//! probe cadence is an implementation detail; only the resulting registry is the contract.

use super::fire_standard_once;
use specter_core::testkit::{
    anchor_ok, covered, covered_at, denied, dir_snapshot, dir_snapshot_nested, empty_program,
    file_leaf, leaf, proven, segment_observed, uncovered,
};
use specter_core::{
    ActiveBurst, ChildEntry, ClassSet, ContribKey, Departure, DetachReason, Diagnostic, DirChild,
    DirSnapshot, EffectCompletion, EffectOutcome, EffectScope, EntryKind, FS_ROOT_SEGMENT, FsEvent,
    FsIdentity, Input, LeafEntry, MintEntry, OverflowScope, ProbeOutcome, ProbeResponse, Profile,
    ProfileId, ProfileState, ProofAuthority, ResourceId, ResourceKind, ResourceRole, SpawnSpec,
    StepOutput, Sub, SubAttachAnchor, SubAttachRequest, SubId, SubRef, SubtreeScan, TimerKind,
    UnwatchableKind, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, SETTLE, Verify, answer_probe, attach, attach_discovery,
    attach_discovery_returning, attach_request, complete_effect_to_rebasing, conclude_with,
    deadline_timer, discovery_request, drain_due, last_probe_path, minted_subs_of, pre_place_dir,
    probes, profile_of, seed_to_idle, seed_to_idle_with,
};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Open a Standard burst with a `structure` change at `resource` and answer each read of the pass
/// with `snapshot` until it concludes: a read that shows a match or a chain directory for the first
/// time reopens the pass, and the read a `DISCOVERY_SETTLE` on, finding nothing new, reconciles.
/// Returns the concluding read's output and its instant.
fn burst_and_respond(
    engine: &mut Engine, profile: ProfileId, resource: ResourceId, snapshot: &Arc<DirSnapshot>,
    now: Instant,
) -> (StepOutput, Instant) {
    let _ =
        engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) }, now);
    let Verify { out, at } = conclude_with(engine, profile, || proven(Arc::clone(snapshot)), now);
    (out, at)
}

/// Drive one minted Profile to Idle from whatever entry state it holds. A parked recovery descent
/// advances first (answer the in-flight descent probe with the awaited segment's `kind` — required
/// for that entry alone); the convergence loop then answers whatever probe the burst surfaces (cold
/// walk, verify, re-sample, rebase) with a byte-identical kind-appropriate sample (File anchors
/// `AnchorOk`, Dir anchors an empty subtree), completes any fired effect, and advances the clock a
/// settle window when the burst waits on a timer. Under the EMPTY mask `discovery_request` mints
/// under, a read is sorted against what no event announced, so a burst concludes on two equal reads.
/// Every mint's Seed reads at its birth: an enumeration's, cold, pins on its single sample without
/// a clock advance; an appearance's opens its window, so the loop drains the window's close, then
/// fires and rebases. Returns the instant the Profile rests at Idle.
fn settle_minted(
    engine: &mut Engine, minted: SubId, kind: Option<EntryKind>, mut at: Instant,
) -> Instant {
    let profile = profile_of(engine, minted);
    // A descent whose prefix departed has rewound: every segment above the terminus is a directory.
    while let ProfileState::Pending(descent) =
        engine.profiles().get(profile).expect("minted Profile live").state()
    {
        let kind = if descent.remaining_segments().is_terminal() {
            kind.expect("a parked descent advances on the awaited segment's kind")
        } else {
            EntryKind::Dir
        };
        let _ = answer_probe(engine, profile, segment_observed(Some(kind)), at);
    }
    for _ in 0..10 {
        if matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle) {
            return at;
        }
        if let Some(correlation) = engine.pending_probe_for(profile) {
            let outcome = match engine.profiles().get(profile).expect("minted Profile live").kind()
            {
                Some(ResourceKind::File) => anchor_ok(file_leaf(EntryKind::File, 1)),
                _ => proven(dir_snapshot(&[])),
            };
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse { owner: profile, correlation, outcome }),
                at,
            );
            for effect in out.effects().iter() {
                let _ = engine.step(
                    Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)),
                    at,
                );
            }
        } else {
            at += SETTLE * 2;
            drain_due(engine, at);
        }
    }
    panic!("minted Profile did not converge to Idle");
}

/// Drive every freshly-minted Profile's first-enumeration cold Seed to Idle so later timeline drains
/// never collide with minted-burst timers. The pass never advances the clock — an enumeration mint's
/// cold Seed pins on its single in-flight sample. Appearance mints, whose Seed opened its window,
/// are deliberately *not* converged here: a test that needs one settled drives it through
/// `settle_minted` at its own timeline position.
fn settle_minted_seeds(engine: &mut Engine, template: SubId, at: Instant) {
    let minted: Vec<SubId> = minted_subs_of(engine, template).into_values().collect();
    for sub in minted {
        if engine
            .profiles()
            .get(profile_of(engine, sub))
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|burst| burst.opened.is_none())
        {
            let _ = settle_minted(engine, sub, None, at);
        }
    }
}

/// The `DiscoveryMinted` narration in emission order, projected to `(template, path)`.
fn minted_paths(out: &StepOutput) -> Vec<(SubId, String)> {
    out.diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { template, path, .. } => {
                Some((*template, path.display().to_string()))
            }
            _ => None,
        })
        .collect()
}

/// The `DiscoveryUnsupportedAnchorKind` narration in emission order, projected to `(template, path,
/// kind)`.
fn unsupported_warns(out: &StepOutput) -> Vec<(SubId, String, UnwatchableKind)> {
    out.diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
                Some((*template, path.display().to_string(), *kind))
            }
            _ => None,
        })
        .collect()
}

/// Cold-Seed first reconcile mints one Sub per chain terminus (both terminus kinds), with
/// deterministic synthesised names, each naming its template, and the minted Profiles' own cold-Seed
/// probes in the same `StepOutput`; a Standard re-reconcile over the same tree is a dedup no-op.
#[test]
fn cold_seed_reconcile_mints_per_terminus_then_re_reconcile_dedups() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);

    // Pruned chain shape: `a/log` a Dir terminus (Uncovered), `b/log` a File terminus (Leaf).
    let chain = dir_snapshot_nested(&[
        ("a", covered(dir_snapshot_nested(&[("log", uncovered(10))]))),
        ("b", covered(dir_snapshot_nested(&[("log", leaf(EntryKind::File, 11))]))),
    ]);
    let out = answer_probe(&mut engine, profile, proven(Arc::clone(&chain)), now);

    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "reconcile seals the discovery burst to Idle",
    );
    assert!(out.effects().is_empty(), "discovery never fires Effects");

    let minted = minted_subs_of(&engine, sub);
    assert_eq!(minted.len(), 2, "one mint per terminus");
    let names: BTreeSet<String> = minted
        .values()
        .map(|&minted_sub| engine.subs().get(minted_sub).unwrap().name.to_string())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["disc@/srv/a/log".to_string(), "disc@/srv/b/log".to_string()]),
        "synthesised names are {{template}}@{{abs path}}",
    );
    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/srv/a/log".to_string()), (sub, "/srv/b/log".to_string()),],
        "DiscoveryMinted narrates each mint, lexicographic terminus order",
    );
    let kinds: Vec<ResourceKind> = out
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        kinds,
        vec![ResourceKind::Dir, ResourceKind::File],
        "minted kinds fold the snapshot's terminus kinds",
    );

    // Each minted Profile entered its own cold Seed in the same step — probe ops present.
    for &minted_sub in minted.values() {
        let minted_profile = profile_of(&engine, minted_sub);
        assert!(
            probes(&out, minted_profile),
            "minted Profile {minted_profile:?} cold-Seed probe rides the reconcile step"
        );
        let live = engine.subs().get(minted_sub).unwrap();
        assert_eq!(live.minted_by(), Some(sub), "a mint carries its template");
        assert!(!live.is_template(), "minted Subs are never templates");
    }
    let attached = out
        .diagnostics
        .iter()
        .filter(|d| matches!(d, Diagnostic::SubAttached { sub: s, .. } if s.minted_by == Some(sub)))
        .count();
    assert_eq!(attached, 2, "one SubAttached per mint, naming its template");

    settle_minted_seeds(&mut engine, sub, now);

    // Standard re-reconcile over the same tree: dedup makes it a no-op.
    let (out2, _) =
        burst_and_respond(&mut engine, profile, srv, &chain, now + Duration::from_millis(10));
    assert!(minted_paths(&out2).is_empty(), "re-reconcile mints nothing");
    assert_eq!(
        minted_subs_of(&engine, sub),
        minted,
        "minted set unchanged — same SubIds, no churn"
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "re-reconcile seals back to Idle",
    );
}

/// The safe-delivery idiom (`mv staging/app /srv/app`, then quiet): a terminus that appears
/// atomically under a live watch mints a Sub that owes — and fires — its first reaction. The
/// discovery Profile witnessed the STRUCTURE event *and* certified the set delta against an
/// enumeration this template already completed, so the mint's Seed is told the appearance, which
/// makes its baseline absence; no further event ever reaches the minted anchor — the appearance alone
/// carries the fire.
#[test]
fn witnessed_appearance_mints_sub_that_fires() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*", now);
    // First enumeration over an empty dir: a completed pass with nothing to mint — the template's
    // enumeration is established; every later dedup miss is a delta against it.
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);

    // The atomic appearance: one STRUCTURE event at the anchor, certified listing carries the new
    // terminus, then silence.
    let t1 = now + Duration::from_millis(10);
    let (out, t2) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot(&[("app", EntryKind::Dir, 7)]),
        t1,
    );
    assert_eq!(minted_paths(&out), vec![(sub, "/srv/app".to_string())], "the appearance mints");
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoveryMinted { template, entry: MintEntry::Appeared, .. } if *template == sub
        )),
        "the narration carries the appearance classification",
    );
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");

    // Converge the minted Profile with no further input: the witness alone owes the fire.
    let _ = settle_minted(&mut engine, minted_sub, None, t2);
    let live = engine.subs().get(minted_sub).expect("minted Sub live");
    assert!(
        live.fire_history().is_some_and(|h| h.fire_count > 0),
        "a witnessed appearance owes its first fire — mv-then-quiet must react"
    );
    assert_eq!(live.fire_history().map(|h| h.fire_count), Some(1), "exactly one first fire");
}

/// The `DiscoveryMinted` narration in emission order, projected to `(path, entry)`.
fn minted_entries(out: &StepOutput) -> Vec<(String, MintEntry)> {
    out.diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { path, entry, .. } => {
                Some((path.display().to_string(), *entry))
            }
            _ => None,
        })
        .collect()
}

/// The Sub `sub` minted at the slot `segments` names under `srv`.
fn minted_under(engine: &Engine, sub: SubId, srv: ResourceId, segments: &[&str]) -> SubId {
    let resource = segments.iter().fold(srv, |parent, segment| {
        engine.tree().find(Some(parent), segment).expect("minted slot live")
    });
    minted_subs_of(engine, sub)[&resource]
}

/// A branch that opens mints cold. The baseline holds `b` and `d` as directories the walk was denied;
/// the next listing reads `b` — the same directory — and `d`, now another directory, beside `c`,
/// new under a standing `/srv`. The enumeration is established, yet `b/log` was first seen when its
/// branch opened, so it mints cold: its Seed probes at once and owes no fire. `c/log` and `d/log`
/// appeared under watch, so each mints as an appearance, its Seed batching first. One classification
/// feeds the witness and the line.
#[test]
fn opened_branch_mints_cold_beside_appearances() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let a = || covered(dir_snapshot_nested(&[("log", uncovered(10))]));
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot_nested(&[("a", a()), ("b", denied(20)), ("d", denied(40))])),
        now,
    );
    assert_eq!(
        minted_entries(&out),
        [("/srv/a/log".to_string(), MintEntry::Enumerated)],
        "the first enumeration mints what it could read, cold",
    );
    settle_minted_seeds(&mut engine, sub, now);

    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot_nested(&[
            ("a", a()),
            ("b", covered_at(20, &[("log", uncovered(21))])),
            ("c", covered_at(30, &[("log", uncovered(31))])),
            ("d", covered_at(41, &[("log", uncovered(42))])),
        ]),
        now + Duration::from_millis(10),
    );
    assert_eq!(
        minted_entries(&out),
        [
            ("/srv/b/log".to_string(), MintEntry::Enumerated),
            ("/srv/c/log".to_string(), MintEntry::Appeared),
            ("/srv/d/log".to_string(), MintEntry::Appeared),
        ],
        "the opened branch is an enumeration; a new and a replaced branch are appearances",
    );
    let opened = |segments: &[&str]| {
        engine
            .profiles()
            .get(profile_of(&engine, minted_under(&engine, sub, srv, segments)))
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|burst| burst.opened.is_some())
    };
    assert!(!opened(&["b", "log"]), "an enumeration's Seed is cold");
    assert!(opened(&["c", "log"]), "an appearance opens its Seed's window");
    assert!(opened(&["d", "log"]), "an appearance opens its Seed's window");
    let _ = engine.cancel_all_probes();
}

/// Removal is certified absence. `b` is replaced by a directory the walk is denied: beneath it the
/// snapshot certifies nothing, so the Sub minted at `b/log` stays. When `b` opens and lists no `log`,
/// a listing answers for the match, and the Sub is reaped.
#[test]
fn minted_sub_beneath_a_denied_directory_is_kept_until_a_listing_answers() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot_nested(&[("b", covered_at(20, &[("log", uncovered(21))]))])),
        now,
    );
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = minted_under(&engine, sub, srv, &["b", "log"]);
    let reaped = |out: &StepOutput| {
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::DiscoverySubReaped { sub: s, .. } if *s == minted_sub))
    };

    let t1 = now + Duration::from_millis(10);
    let (out, t2) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot_nested(&[("b", denied(22))]),
        t1,
    );
    assert!(!reaped(&out), "nothing is certified beneath a denied directory");
    assert!(engine.subs().get(minted_sub).is_some(), "the Sub stays as it is");

    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot_nested(&[("b", covered_at(22, &[]))]),
        t2 + Duration::from_millis(10),
    );
    assert!(reaped(&out), "a listing that lacks the match reaps it");
    assert!(engine.subs().get(minted_sub).is_none());
}

/// Answer `profile`'s walks with `snapshot` under a certificate naming the directories `denied`, a
/// settle window apart, until the burst's ceiling ends it. Returns every diagnostic the walks and
/// the timers between them emitted, and the instant the burst ended.
fn walk_denied_to_ceiling(
    engine: &mut Engine, profile: ProfileId, snapshot: &Arc<DirSnapshot>, denied: &[&str],
    mut at: Instant,
) -> (Vec<Diagnostic>, Instant) {
    let deadline = at + MAX_SETTLE * 2;
    let mut diagnostics = Vec::new();
    while at < deadline {
        if let Some(correlation) = engine.pending_probe_for(profile) {
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: profile,
                    correlation,
                    outcome: ProbeOutcome::SubtreeProven {
                        snapshot: Arc::clone(snapshot),
                        authority: ProofAuthority::certify(
                            denied.iter().map(|p| Arc::from(Path::new(p))).collect(),
                        ),
                    },
                }),
                at,
            );
            diagnostics.extend(out.diagnostics);
            if !matches!(
                engine.profiles().get(profile).expect("discovery Profile live").state(),
                ProfileState::Active(..)
            ) {
                return (diagnostics, at);
            }
        }
        at += SETTLE;
        diagnostics.extend(drain_due(engine, at));
    }
    panic!("the discovery burst never reached its ceiling");
}

/// A look is never a pass's last, so the ceiling does not lower its answer: one denied a directory
/// as the ceiling is reached names nothing, the closing read follows at once, and it names the
/// directory, once, as it goes on without it.
#[test]
fn a_look_at_the_ceiling_is_not_lowered_and_the_closing_read_is() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (_, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
    let _ = engine
        .step(Input::FsEvent { resource: srv, event: FsEvent::Changed(ClassSet::STRUCTURE) }, now);
    drain_due(&mut engine, now);
    let deadline = deadline_timer(&engine, profile);
    let _ = engine
        .step(Input::TimerExpired { profile, kind: TimerKind::BurstDeadline, id: deadline }, now);
    let denied_x = || ProbeOutcome::SubtreeProven {
        snapshot: dir_snapshot_nested(&[("x", denied(20))]),
        authority: ProofAuthority::certify(BTreeSet::from([Arc::from(Path::new("/srv/x"))])),
    };
    let named = |out: &StepOutput| {
        out.diagnostics.iter().filter(|d| matches!(d, Diagnostic::DiscoveryDenied { .. })).count()
    };

    let look = answer_probe(&mut engine, profile, denied_x(), now);
    assert_eq!(named(&look), 0, "a look's answer is not lowered");
    let close = answer_probe(&mut engine, profile, denied_x(), now);
    assert_eq!(named(&close), 1, "the closing read's is, once");
    let _ = engine.cancel_all_probes();
}

/// A pattern goes on without the directories its walk was denied. Each walk names them; until the
/// ceiling the burst retries in silence, and at it one `DiscoveryDenied` per template and directory
/// precedes the pass, which mints what was read, cold, and commits the directories as denied.
#[test]
fn a_pattern_at_its_ceiling_names_what_it_was_denied_and_goes_on() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let attach = |e: &mut Engine, name: &str| attach_discovery(e, name, "/srv/*/log", now);
    let (first, profile) = attach(&mut engine, "first");
    let (second, joined) = attach(&mut engine, "second");
    assert_eq!(profile, joined, "one pattern, one discovery Profile");
    let snapshot = dir_snapshot_nested(&[
        ("a", covered_at(10, &[("log", uncovered(11))])),
        ("x", denied(20)),
        ("y", denied(30)),
    ]);

    let (diagnostics, _) =
        walk_denied_to_ceiling(&mut engine, profile, &snapshot, &["/srv/x", "/srv/y"], now);

    let named: Vec<(SubId, String)> = diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryDenied { template, path } => {
                Some((*template, path.display().to_string()))
            }
            _ => None,
        })
        .collect();
    let (lower, higher) = (first.min(second), first.max(second));
    assert_eq!(
        named,
        [
            (lower, "/srv/x".to_string()),
            (lower, "/srv/y".to_string()),
            (higher, "/srv/x".to_string()),
            (higher, "/srv/y".to_string()),
        ],
        "once, at the ceiling, in (template, path) order",
    );
    let last_named =
        diagnostics.iter().rposition(|d| matches!(d, Diagnostic::DiscoveryDenied { .. }));
    let first_minted =
        diagnostics.iter().position(|d| matches!(d, Diagnostic::DiscoveryMinted { .. }));
    assert!(last_named < first_minted, "the lines precede the pass");
    let minted: Vec<(String, MintEntry)> = diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { path, entry, .. } => {
                Some((path.display().to_string(), *entry))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        minted,
        [
            ("/srv/a/log".to_string(), MintEntry::Enumerated),
            ("/srv/a/log".to_string(), MintEntry::Enumerated),
        ],
        "each template mints what was read, cold",
    );
    assert!(
        !diagnostics.iter().any(|d| matches!(d, Diagnostic::QuiescenceCeilingUnreadable { .. })),
        "a pattern does not refuse at its ceiling",
    );
    let view = engine.profiles().get(profile).unwrap().view_dir().unwrap();
    for name in ["x", "y"] {
        assert!(
            matches!(view.entries().get(name), Some(ChildEntry::Dir(DirChild::Denied(_)))),
            "{name} is committed as a directory the walk was denied",
        );
    }
    let _ = engine.cancel_all_probes();
}

/// An overflow reseed keeps the baseline the ceiling committed, denied directories included. When
/// the reseed's walk reads one of them — the same directory, opened — its matches mint cold, while
/// a match new beside it is an appearance; the directory still denied, already in the baseline, is
/// not named again.
#[test]
fn a_branch_denied_at_the_ceiling_opens_cold_through_an_overflow_reseed() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let a = || ("a", covered_at(10, &[("log", uncovered(11))]));
    let denied_x_y = dir_snapshot_nested(&[a(), ("x", denied(20)), ("y", denied(30))]);
    let (_, at) =
        walk_denied_to_ceiling(&mut engine, profile, &denied_x_y, &["/srv/x", "/srv/y"], now);
    settle_minted_seeds(&mut engine, sub, at);

    let overflow_at = at + Duration::from_secs(1);
    let _ = engine.step(Input::SensorOverflow { scope: OverflowScope::Global }, overflow_at);
    // The reseed's read is sorted against the view it kept: the matches no event announced reopen
    // the window, and the pass runs on the closing read a discovery settle on.
    let reseeded = dir_snapshot_nested(&[
        a(),
        ("b", covered_at(40, &[("log", uncovered(41))])),
        ("x", covered_at(20, &[("log", uncovered(21))])),
        ("y", denied(30)),
    ]);
    let first = answer_probe(&mut engine, profile, proven(Arc::clone(&reseeded)), overflow_at);
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&reseeded)), overflow_at);
    assert_eq!(
        minted_entries(&out),
        [
            ("/srv/b/log".to_string(), MintEntry::Appeared),
            ("/srv/x/log".to_string(), MintEntry::Enumerated),
        ],
        "the opened branch is an enumeration; the new one an appearance",
    );
    assert!(
        !first
            .diagnostics
            .iter()
            .chain(&out.diagnostics)
            .any(|d| matches!(d, Diagnostic::DiscoveryDenied { .. })),
        "a pass over a committed denial is silent",
    );
    let _ = engine.cancel_all_probes();
}

/// A storm of chain events inside one settle window coalesces into one window and one reconcile that
/// mints everything — never a read per event. The window's close shows the batch for the first time,
/// which reopens the pass; the read a `DISCOVERY_SETTLE` on reconciles.
#[test]
fn storm_coalesces_into_one_window_and_one_reconcile() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);

    // Three events, 10ms apart — all inside the 100ms settle window.
    let mut at = now + Duration::from_millis(10);
    for _ in 0..3 {
        let _ = engine.step(
            Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            at,
        );
        assert!(
            engine.pending_probe_for(profile).is_none(),
            "still Batching mid-storm — no probe until the window settles",
        );
        at += Duration::from_millis(10);
    }
    let drain_at = at + SETTLE * 2;
    drain_due(&mut engine, drain_at);
    let untar = dir_snapshot(&[
        ("x", EntryKind::Dir, 1),
        ("y", EntryKind::Dir, 2),
        ("z.log", EntryKind::File, 3),
    ]);
    let out = answer_probe(&mut engine, profile, proven(Arc::clone(&untar)), drain_at);
    assert!(minted_paths(&out).is_empty(), "the batch, first seen, reopens the pass");
    let drain_at = drain_at + SETTLE * 2;
    drain_due(&mut engine, drain_at);
    let out = answer_probe(&mut engine, profile, proven(untar), drain_at);
    assert_eq!(minted_paths(&out).len(), 3, "one settle-debounced reconcile mints the whole batch");
    assert_eq!(minted_subs_of(&engine, sub).len(), 3);
    let _ = engine.cancel_all_probes();
}

/// Terminus-internal churn cannot move the discovery proof object — the terminus is the chain's
/// boundary, and only its membership in the parent's enumeration folds — so the event drops at
/// routing for the discovery Profile (`EventOutsideProofObject`) and never drives it: no burst, no
/// terminus-scoped probe, no splice breach. The event reaches the slot at all only through the minted
/// Profile's co-located anchor FD, and that Profile correctly drives its own burst from it.
#[test]
fn terminus_churn_drops_for_discovery_and_drives_only_the_minted_profile() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    // A template whose mask hears a listing, so a minted Profile hears one at its own anchor.
    let template =
        SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*/log") };
    let (sub, profile, _) = attach_request(&mut engine, template, now);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&chain)), now);
    settle_minted_seeds(&mut engine, sub, now);
    let a = engine.tree().find(Some(srv), "a").expect("chain dir slot");
    let log = engine.tree().find(Some(a), "log").expect("terminus slot");
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("one mint");
    let minted_profile = profile_of(&engine, minted_sub);

    // Churn inside the terminus surfaces as STRUCTURE at the terminus slot — the minted Profile's
    // anchor FD (the discovery Profile holds no contribution at its boundary).
    let t1 = now + Duration::from_millis(10);
    let out = engine
        .step(Input::FsEvent { resource: log, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::EventOutsideProofObject { resource, profile: p, .. }
                if *resource == log && *p == profile,
        )),
        "the discovery Profile's boundary view drops the event; got {:?}",
        out.diagnostics,
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "terminus churn never drives the discovery Profile",
    );
    assert!(
        matches!(
            engine.profiles().get(minted_profile).unwrap().state(),
            ProfileState::Active(_, _)
        ),
        "the minted Profile drives its own burst from the same event",
    );
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::SpliceCrossedUncovered { .. })),
        "no splice breach on a healthy system",
    );

    // The minted burst settles on its own; the registry converges with nothing re-minted.
    let _ = settle_minted(&mut engine, minted_sub, None, t1);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "discovery Profile still Idle after the minted burst settles",
    );
    assert_eq!(minted_subs_of(&engine, sub).len(), 1, "minted set stable");
}

/// A terminus **delete** is an identity event at the chain's boundary slot — exempt from the
/// proof-relevance drop (it folds to STRUCTURE at a Dir slot and *is* a membership change), so it
/// must drive the discovery reconcile. The pre-fire target clamps to the mid-chain parent (the
/// deepest directory the snapshot lists — probing the vanished terminus itself could not graft),
/// the graft at that parent is clean, and the reconcile reaps the minted Sub whose terminus left
/// the certified set.
#[test]
fn terminus_delete_drives_clamped_reconcile_and_reaps_minted() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&chain)), now);
    settle_minted_seeds(&mut engine, sub, now);
    let a = engine.tree().find(Some(srv), "a").expect("chain dir slot");
    let log = engine.tree().find(Some(a), "log").expect("terminus slot");
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("one mint");
    let minted_profile = profile_of(&engine, minted_sub);

    // `rmdir` of the Dir terminus: `Removed` on the minted Profile's anchor FD. Anchor-terminal for
    // the minted Profile (loss-step descent); identity-at-boundary for the discovery Profile (drives
    // the reconcile — removal authority stays with the reconcile, not the terminal).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: log, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the minted Profile re-enters descent in the loss step",
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Active(_, _)),
        "the identity exemption lets the terminus delete drive the discovery Profile",
    );

    // The departure's look is the first walk; its target is the mid-chain parent, not the vanished
    // terminus — the descent stops above the boundary the listing holds.
    let t2 = t1 + SETTLE * 2;
    let mut probe_path = None;
    while let Some(entry) = engine.pop_expired(t2) {
        let out = engine.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            t2,
        );
        if let Some(path) = last_probe_path(&out) {
            probe_path = Some(path);
        }
    }
    let path_a = engine.tree().path_of(a).expect("chain dir live");
    assert_eq!(
        probe_path.as_deref(),
        Some(&*path_a),
        "verify probe targets the deepest directory the snapshot lists",
    );

    // The honest payload at the parent: `log` is gone from its enumeration, its own departure
    // announcing it. The closing read a settle on finds nothing new: clean graft — membership, not
    // content, is the proof — and the reconcile reaps the minted Sub.
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), t2);
    let t3 = t2 + SETTLE * 2;
    drain_due(&mut engine, t3);
    let out = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), t3);
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::SpliceCrossedUncovered { .. })),
        "the clamped target grafts cleanly; got {:?}",
        out.diagnostics,
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, .. }
                if *template == sub && *s == minted_sub
        )),
        "reap narration rides the reconcile",
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached {
                sub: SubRef { id, minted_by: Some(template), .. },
                reason: DetachReason::MatchVanished,
                ..
            } if *id == minted_sub && *template == sub
        )),
        "the minted Sub's lifecycle signal carries MatchVanished and its template",
    );
    assert!(engine.subs().get(minted_sub).is_none(), "minted Sub removed");
    assert!(
        engine.profiles().get(minted_profile).is_none(),
        "the Pending minted Profile reaped from the removal pass",
    );
    assert!(minted_subs_of(&engine, sub).is_empty());
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "discovery Profile seals back to Idle",
    );
    let _ = engine.cancel_all_probes();
}

/// A `Symlink` / `Special` chain terminus skips the mint wholesale — no minted Sub, no mint→reap
/// churn — narrated once per template lifetime while a real-file sibling in the same pass mints
/// normally; replacing the symlink with a regular file at the same path then mints (the latch gates
/// only the diagnostic; kind is read fresh off the snapshot each pass) **and fires**: the skip arm
/// never enters the enumeration's live set, so the replacement is a latched miss — a genuine
/// witnessed change, not a re-enumeration.
#[test]
fn unsupported_terminus_skips_mint_and_warns_once() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/current", now);

    // `a/current` carries the parameterised kind, `b/current` is a fifo-shaped `Special`, `c/current`
    // a regular file — the exact shape a symlink-farm pattern matches.
    let chain = |kind_a: EntryKind| {
        dir_snapshot_nested(&[
            ("a", covered(dir_snapshot_nested(&[("current", leaf(kind_a, 10))]))),
            ("b", covered(dir_snapshot_nested(&[("current", leaf(EntryKind::Special, 11))]))),
            ("c", covered(dir_snapshot_nested(&[("current", leaf(EntryKind::File, 12))]))),
        ])
    };
    let out = answer_probe(&mut engine, profile, proven(chain(EntryKind::Symlink)), now);

    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/srv/c/current".to_string())],
        "the skip is per-terminus — the real-file sibling mints in the same pass",
    );
    assert_eq!(
        unsupported_warns(&out),
        vec![(sub, "/srv/a/current".to_string(), UnwatchableKind::Symlink)],
        "one-shot narration naming what holds the name: the first unsupported terminus \
         (lexicographic) warns; the fifo sibling skips silently under the same latch",
    );
    let a = engine
        .tree()
        .find(Some(srv), "a")
        .expect("chain dir slot (the commit's, independent of minting)");
    // The commit makes a slot for every entry it creates, watched or not — the skip's claim lives
    // at the registry: nothing anchors there.
    let skipped =
        engine.tree().find(Some(a), "current").expect("the commit's slot for the skipped entry");
    assert!(
        engine.profiles().iter().all(|(_, p)| p.resource() != skipped),
        "no Profile anchored at a skipped terminus",
    );
    assert_eq!(
        engine.profiles().iter().count(),
        2,
        "discovery Profile + the one real-file mint — nothing for the skipped termini",
    );
    settle_minted_seeds(&mut engine, sub, now);

    // Same tree again: the latch silences the narration and nothing churns — the converged minted
    // set is exactly the real-file mint.
    let (out2, t2) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &chain(EntryKind::Symlink),
        now + Duration::from_millis(10),
    );
    assert!(unsupported_warns(&out2).is_empty(), "latched: the second pass narrates nothing");
    assert!(minted_paths(&out2).is_empty(), "no re-mint, no churn");
    assert_eq!(minted_subs_of(&engine, sub).len(), 1, "minted set stable");

    // The symlink is replaced by a regular file at the same path: mints normally — and as an
    // appearance, since the skipped symlink was never part of the established enumeration.
    let (out3, t3) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &chain(EntryKind::File),
        t2 + Duration::from_millis(10),
    );
    assert_eq!(
        minted_paths(&out3),
        vec![(sub, "/srv/a/current".to_string())],
        "kind is read fresh — the latch gated only the diagnostic, never the mint",
    );
    assert_eq!(minted_subs_of(&engine, sub).len(), 2);
    let replaced = engine.subs().find_by_name("disc@/srv/a/current").expect("replacement minted");
    let _ = settle_minted(&mut engine, replaced, None, t3);
    assert!(
        engine.subs().get(replaced).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0),
        "symlink → real-file replacement fires: a latched miss is a witnessed change",
    );
    let _ = engine.cancel_all_probes();
}

/// A match degraded to a symlink has left the set: its directory's listing answers for the name,
/// and a symlink anchors no watch. The pass reaps the Sub minted there and names the match, while
/// the match beside it keeps its Sub.
#[test]
fn a_match_degraded_to_a_symlink_reaps_its_sub_and_is_named() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*", now);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("a", EntryKind::Dir, 1), ("s", EntryKind::Dir, 2)])),
        now,
    );
    settle_minted_seeds(&mut engine, sub, now);
    let kept = minted_under(&engine, sub, srv, &["a"]);
    let degraded = minted_under(&engine, sub, srv, &["s"]);

    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot(&[("a", EntryKind::Dir, 1), ("s", EntryKind::Symlink, 3)]),
        now + Duration::from_millis(10),
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { sub: s, .. } if *s == degraded
        )),
        "the Sub at the degraded match is reaped",
    );
    assert!(engine.subs().get(degraded).is_none());
    assert_eq!(
        unsupported_warns(&out),
        [(sub, "/srv/s".to_string(), UnwatchableKind::Symlink)],
        "the match the pass went on without is named",
    );
    assert_eq!(
        minted_subs_of(&engine, sub).into_values().collect::<Vec<_>>(),
        [kept],
        "the match beside it keeps its Sub",
    );
    let _ = engine.cancel_all_probes();
}

/// A vanished terminus reaps its minted Sub through the reconcile's removal pass
/// (`DiscoverySubReaped` + `SubDetached(MatchVanished)`), not through its own anchor terminal — the
/// loss step parks the minted Profile in a recovery descent (`Pending`), and the certified empty
/// listing then reaps it from there in one step: the graft deletes the leaf entry and its try-reap
/// is refused on the minted back-ref, the removal pass detaches the Sub, and the Profile's reap
/// cascades the slot. The path's reappearance re-mints under a fresh `SubId` — and **fires**: a new
/// drop at the old path is a latched miss (appeared), and continuity across a true vanish is
/// deliberately not preserved, so the fresh Sub owes its own first reaction.
#[test]
fn terminus_vanish_reaps_minted_and_reappearance_remints_fresh() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 5)])),
        now,
    );
    settle_minted_seeds(&mut engine, sub, now);
    let minted = minted_subs_of(&engine, sub);
    let (&terminus, &old_sub) = minted.iter().next().expect("one mint");
    let minted_profile = profile_of(&engine, old_sub);

    // Kernel-faithful vanish pair: `Removed` on the terminus FD (anchor-terminal for the minted
    // Profile; class CONTENT for a File, so the discovery mask drops it as a descendant event) + a
    // `structure` change on the parent (drives the discovery reconcile).
    let t1 = now + Duration::from_millis(10);
    let rm = engine
        .step(Input::FsEvent { resource: terminus, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the loss step re-enters descent — removal authority is the reconcile, not the terminal",
    );
    assert!(engine.subs().get(old_sub).is_some(), "the minted Sub survives its anchor terminal");
    assert!(
        !rm.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap narration in the loss step; got {:?}",
        rm.diagnostics,
    );

    let (gone, t2) = burst_and_respond(&mut engine, profile, data, &dir_snapshot(&[]), t1);
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, .. }
                if *template == sub && *s == old_sub
        )),
        "the template's reap narration rides the reconcile; got {:?}",
        gone.diagnostics,
    );
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == old_sub
        )),
        "the minted Sub's lifecycle signal carries MatchVanished",
    );
    assert!(minted_paths(&gone).is_empty(), "vanished match mints nothing");
    assert!(engine.subs().get(old_sub).is_none(), "minted Sub removed");
    assert!(
        engine.profiles().get(minted_profile).is_none(),
        "the Pending minted Profile reaped from the removal pass",
    );
    assert!(
        engine.tree().find(Some(data), "x.log").is_none(),
        "the graft's refused try-reap resolves in the same step once the removal pass \
         drops the minted back-ref — no orphan slot",
    );
    assert!(minted_subs_of(&engine, sub).is_empty());

    let (back, t3) = burst_and_respond(
        &mut engine,
        profile,
        data,
        &dir_snapshot(&[("x.log", EntryKind::File, 6)]),
        t2 + Duration::from_millis(10),
    );
    assert_eq!(minted_paths(&back).len(), 1, "reappearance re-mints");
    let new_sub = *minted_subs_of(&engine, sub).values().next().expect("re-minted");
    assert_ne!(new_sub, old_sub, "a re-mint is a fresh Sub, not a revival");
    assert_eq!(
        engine.subs().get(new_sub).unwrap().name,
        "disc@/data/x.log",
        "same path ⇒ same synthesised name (the old entry freed it)",
    );

    // The re-mint is an appearance — the template's enumeration predates the vanish — so the fresh
    // Sub converges through a triggered Seed and fires its own first reaction.
    let _ = settle_minted(&mut engine, new_sub, None, t3);
    assert!(
        engine.subs().get(new_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0),
        "vanish → reap → reappear fires: a new drop owes a reaction",
    );
    let _ = engine.cancel_all_probes();
}

/// An ancestor directory rename produces **no terminal at the minted anchor** (the terminus inode
/// is untouched; watch FDs are inode-bound), so only the reconcile can observe the move.
/// Still-matching direction (`a/log → b/log`): one pass reaps the old minted Sub from Idle
/// (`MatchVanished`, narrated with the *old* path — path identity changed, so fresh history is
/// correct) and mints the new path. Non-matching direction (the renamed dir leaves the pattern):
/// reap only. Without the removal pass this shape leaked the old Sub as a permanent anchorless zombie
/// alongside the double mint.
#[test]
fn ancestor_rename_reaps_old_minted_and_mints_new() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let chain_a =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, profile, proven(chain_a), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");

    // mv /srv/a /srv/b — kernel-faithful for the minted FD: nothing at all (the minted Profile stays
    // Idle throughout; this is the no-terminal leak shape). Only the discovery anchor's STRUCTURE
    // notification fires, and the certified listing then shows the move.
    let chain_b =
        dir_snapshot_nested(&[("b", covered(dir_snapshot_nested(&[("log", uncovered(11))])))]);
    let t1 = now + Duration::from_millis(10);
    let (moved, t2) = burst_and_respond(&mut engine, profile, srv, &chain_b, t1);
    assert!(
        moved.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, path }
                if *template == sub && *s == old_sub
                    && path.display().to_string() == "/srv/a/log"
        )),
        "the old path reaps, narrated with the OLD path; got {:?}",
        moved.diagnostics,
    );
    assert!(
        moved.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == old_sub
        )),
        "the reap carries MatchVanished",
    );
    assert_eq!(
        minted_paths(&moved),
        vec![(sub, "/srv/b/log".to_string())],
        "the new path mints in the same pass",
    );
    assert!(engine.subs().get(old_sub).is_none(), "no zombie Sub at the old path");
    let new_sub = *minted_subs_of(&engine, sub).values().next().expect("re-minted");
    assert_ne!(new_sub, old_sub, "path identity changed — fresh history is correct");
    // The rename's re-mint is an appearance (fresh path against an established enumeration) —
    // converge its triggered Seed so the second-half reconcile reaps from Idle.
    let _ = settle_minted(&mut engine, new_sub, None, t2);

    // mv /srv/b out of the pattern: reap only, nothing mints.
    let (gone, _) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot(&[]),
        t2 + Duration::from_millis(10),
    );
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == new_sub
        )),
        "non-matching rename reaps without minting",
    );
    assert_eq!(minted_paths(&gone), [] as [(SubId, String); 0]);
    assert!(minted_subs_of(&engine, sub).is_empty());
    let _ = engine.cancel_all_probes();
}

/// An atomic replace of a matched terminus is identical to static: the terminal re-enters descent
/// in the loss step (Sub and Profile survive with identity intact), the descent finds the
/// replacement, the triggered Seed runs again (the replacement differs from the baseline the loss
/// kept), and the same-step reconcile neither reaps nor double-mints the still-live terminus
/// (anchor-slot membership keeps it in `M ∩ T` while the minted Profile is mid-recovery). The
/// template carries a content mask (the user's file-watch shape) — single-sample verdicts, unlike
/// the EMPTY-mask fixture template.
#[test]
fn terminus_replace_keeps_minted_sub_and_re_fires() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();

    let mut template = discovery_request("disc", "/data/*");
    template.events = DEFAULT_EVENTS;
    let (sub, profile, _) = attach_request(&mut engine, template, now);
    // Discovery cold Seed: enumerate one terminus -> mint.
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 5)])),
        now,
    );
    assert!(out.effects().is_empty(), "discovery never fires");
    let minted = minted_subs_of(&engine, sub);
    assert_eq!(minted.len(), 1);
    let (&terminus, &minted_sub) = minted.iter().next().unwrap();
    let minted_profile = profile_of(&engine, minted_sub);
    assert!(
        engine.profiles().get(minted_profile).unwrap().watch_root_parent().is_some(),
        "minted Profile holds the watch_root_parent recovery channel from attach",
    );
    // Minted cold Seed pins silently.
    let t0 = seed_to_idle_with(
        &mut engine,
        minted_profile,
        anchor_ok(file_leaf(EntryKind::File, 5)),
        now,
    );

    // The minted Sub fires once (in-place content change).
    let t1 = fire_standard_once(&mut engine, minted_sub, terminus, 6, t0 + SETTLE);
    assert!(
        engine.subs().get(minted_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0)
    );

    // Atomic replace: the terminal re-enters descent in the loss step — Sub and Profile survive.
    let t2 = t1 + Duration::from_millis(10);
    let out = engine
        .step(Input::FsEvent { resource: terminus, event: FsEvent::Gone(Departure::Removed) }, t2);
    assert!(out.effects().is_empty());
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap on the terminal — reconcile is the removal authority",
    );
    assert!(engine.subs().get(minted_sub).is_some(), "minted Sub survives");
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the loss step re-enters descent",
    );

    // The rename's parent STRUCTURE event drives the discovery burst; the minted Profile's live
    // descent absorbs the same event (its probe is already in flight).
    let t3 = t2 + Duration::from_millis(1);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t3);
    // The minted descent finds the replacement (a fire-worthy change) and materializes into a Seed
    // told the appearance, its read in flight from its birth.
    let out =
        answer_probe(&mut engine, minted_profile, segment_observed(Some(EntryKind::File)), t3);
    assert!(out.effects().is_empty(), "descent itself never fires");

    // The discovery burst's window closes, and it reads.
    let t4 = t3 + SETTLE * 2;
    drain_due(&mut engine, t4);
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 7)])),
        t4,
    );
    assert!(out.effects().is_empty(), "reconcile never fires");
    assert!(
        !out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                Diagnostic::DiscoverySubReaped { .. } | Diagnostic::DiscoveryMinted { .. }
            )
        }),
        "the replaced terminus kept its slot — no reap, no double-mint; got {:?}",
        out.diagnostics,
    );
    assert_eq!(
        minted_subs_of(&engine, sub).into_values().collect::<Vec<_>>(),
        vec![minted_sub],
        "same SubId across the replace",
    );

    // The minted Seed's first read is over no view, which reopens its window; the read a `settle`
    // on runs: the replacement differs from the baseline the loss kept. Full parity with the static
    // replace.
    let out =
        answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert!(out.effects().is_empty(), "a read over no view reopens the window");
    let t4 = t4 + SETTLE * 2;
    drain_due(&mut engine, t4);
    let out =
        answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert_eq!(out.effects().len(), 1, "the replace re-fires through the surviving Sub");
    assert!(
        engine.subs().get(minted_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0),
        "the surviving Sub ran"
    );
    // Drain the fire cycle: effect Ok -> rebase -> Idle.
    let effect = &out.effects()[0];
    let _ = complete_effect_to_rebasing(&mut engine, effect, t4);
    let _ = answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert!(matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Idle));
    let _ = engine.cancel_all_probes();
}

/// A minted Sub's per-file fire, and a completion of its Effect the engine no longer awaits, each
/// name the template that minted it.
#[test]
fn a_minted_subs_per_file_fire_and_unawaited_completion_name_its_template() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let mut per_file = discovery_request("disc", "/data/*");
    per_file.events = DEFAULT_EVENTS;
    per_file.parameters.spawn = SpawnSpec::new(empty_program(), EffectScope::PerStableFile);
    let (sub, profile, _) = attach_request(&mut engine, per_file, now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let minted_profile = profile_of(&engine, minted_sub);
    let x = engine.tree().find(Some(data), "x").expect("the match's slot");

    let t1 = now + Duration::from_millis(10);
    let grown = dir_snapshot(&[("f", EntryKind::File, 7)]);
    let (fired, t2) = burst_and_respond(&mut engine, minted_profile, x, &grown, t1);
    assert!(
        fired.diagnostics.contains(&Diagnostic::SubFired {
            sub: SubRef { id: minted_sub, name: "disc@/data/x".into(), minted_by: Some(sub) },
            profile: minted_profile,
            count: NonZeroU32::MIN,
            forced: None,
        }),
        "the per-file fire names its template; got {:?}",
        fired.diagnostics,
    );
    let effect = &fired.effects()[0];
    let completion = || Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok));
    let _ = engine.step(completion(), t2);
    let late = engine.step(completion(), t2);
    assert!(
        late.diagnostics.contains(&Diagnostic::EffectCompleteUnawaited {
            sub: SubRef { id: minted_sub, name: "disc@/data/x".into(), minted_by: Some(sub) },
            profile: minted_profile,
            correlation: effect.correlation,
            outcome: EffectOutcome::Ok,
        }),
        "an unawaited completion names its template; got {:?}",
        late.diagnostics,
    );
}

/// Detaching the discovery template cascades: the template detaches under the caller's reason, every
/// minted Sub under `TemplateDetached`, and every Profile reaps.
#[test]
fn detach_discovery_template_cascades_to_minted_subs() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1), ("y", EntryKind::Dir, 2)])),
        now,
    );
    settle_minted_seeds(&mut engine, sub, now);
    let minted = minted_subs_of(&engine, sub);
    let minted_profiles: Vec<ProfileId> =
        minted.values().map(|&minted_sub| profile_of(&engine, minted_sub)).collect();

    let out = engine.step(Input::DetachSub(sub), now + Duration::from_millis(10));
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::IpcDisabled, .. } if s.id == sub
        )),
        "template detaches under the caller's reason",
    );
    for &minted_sub in minted.values() {
        assert!(
            out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::SubDetached {
                    sub: SubRef { id, minted_by: Some(template), .. },
                    reason: DetachReason::TemplateDetached,
                    ..
                } if *id == minted_sub && *template == sub
            )),
            "minted Sub {minted_sub:?} cascades under TemplateDetached, naming its template",
        );
        assert!(engine.subs().get(minted_sub).is_none());
    }
    assert!(engine.profiles().get(profile).is_none(), "discovery Profile reaped");
    for minted_profile in minted_profiles {
        assert!(engine.profiles().get(minted_profile).is_none(), "minted Profile reaped");
    }
    assert_eq!(engine.subs().iter().count(), 0, "registry fully unwound");
}

/// Two templates on the same pattern share one discovery Profile and one walk; the reconcile mints
/// per (terminus × template), and identical minted identities share minted Profiles.
#[test]
fn second_template_shares_profile_and_walk_mints_per_template() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub1, profile) = attach_discovery(&mut engine, "disc1", "/data/*", now);
    let (sub2, profile2) = attach_discovery(&mut engine, "disc2", "/data/*", now);
    assert_eq!(profile, profile2, "same pattern ⇒ one discovery Profile");

    let out =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    assert_eq!(
        minted_paths(&out),
        vec![(sub1, "/data/x".to_string()), (sub2, "/data/x".to_string())],
        "one terminus × two templates, template order sorted by SubId",
    );
    let minted1 = minted_subs_of(&engine, sub1);
    let minted2 = minted_subs_of(&engine, sub2);
    assert_eq!((minted1.len(), minted2.len()), (1, 1));
    let minted_profile1 = profile_of(&engine, *minted1.values().next().unwrap());
    let minted_profile2 = profile_of(&engine, *minted2.values().next().unwrap());
    assert_eq!(
        minted_profile1, minted_profile2,
        "identical minted identity ⇒ the two minted Subs share one minted Profile"
    );
    let _ = engine.cancel_all_probes();
}

/// A mint founds its Profile kinded as the snapshot lists the match, even on a slot the Tree holds
/// unkinded: a Profile takes its anchor's kind from the slot when it is founded. A second template
/// joins; the first detaches, and the reap of its minted Profile takes the slot `a`; the joiner's
/// pass then mints at the slot it makes anew, unkinded.
#[test]
fn a_mint_at_a_slot_a_reap_took_founds_its_profile_kinded() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (alpha, profile) = attach_discovery(&mut engine, "alpha", "/data/*", now);
    let snapshot = dir_snapshot(&[("a", EntryKind::Dir, 1)]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&snapshot)), now);
    settle_minted_seeds(&mut engine, alpha, now);

    let t1 = now + Duration::from_millis(10);
    let mut flat = discovery_request("beta", "/data/*");
    flat.scan = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let (beta, _, _) = attach_request(&mut engine, flat, t1);
    let _ = engine.step(Input::DetachSub(alpha), t1);
    assert_eq!(engine.tree().find(Some(data), "a"), None, "premise: the reap took the slot");

    let out = answer_probe(&mut engine, profile, proven(snapshot), t1);
    let narrated: Vec<ResourceKind> = out
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { template, kind, .. } if *template == beta => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(narrated, [ResourceKind::Dir], "the mint narrates the listed kind");
    let minted = profile_of(&engine, minted_under(&engine, beta, data, &["a"]));
    assert_eq!(
        engine.profiles().get(minted).and_then(Profile::kind),
        Some(ResourceKind::Dir),
        "the Profile it founds is kinded",
    );
    let _ = engine.cancel_all_probes();
}

/// A template with the same pattern joining the **Idle** discovery Profile must not starve until
/// external churn: the join itself reseeds — one whole read at the Seed's birth, operator-paced —
/// and the reseed's reconcile mints for the joiner alone. The mints are cold (a mid-life join over
/// an existing tree is attach-over-existing — restart parity), so nothing fires.
#[test]
fn template_join_on_idle_discovery_profile_reseeds_and_mints_cold() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub1, profile) = attach_discovery(&mut engine, "disc1", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub1, now);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "premise: the discovery Profile is sealed Idle before the join",
    );

    // disc2 joins post-seal — identical discovery identity, no tree event in sight.
    let t1 = now + Duration::from_millis(10);
    let (sub2, profile2, join) = attach_discovery_returning(&mut engine, "disc2", "/data/*", t1);
    assert_eq!(profile2, profile, "same pattern ⇒ one discovery Profile");
    assert!(
        probes(&join, profile),
        "the join itself reseeds — the Seed's read rides the attach step"
    );

    let out =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), t1);
    assert_eq!(
        minted_paths(&out),
        vec![(sub2, "/data/x".to_string())],
        "the reseed's reconcile mints for the joiner only — the sibling's set dedups",
    );
    assert!(out.effects().is_empty(), "a cold join-mint fires nothing");
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoveryMinted { template, entry: MintEntry::Enumerated, .. } if *template == sub2
        )),
        "a first-enumeration mint narrates cold",
    );
    assert_eq!(
        engine.subs().get(sub2).unwrap().mint_state().unwrap().miss(),
        MintEntry::Appeared,
        "the completed reseed pass closes the joiner's enumeration",
    );
    let mid2 = *minted_subs_of(&engine, sub2).values().next().expect("minted");
    let t2 = settle_minted(&mut engine, mid2, None, t1);
    assert!(
        engine.subs().get(mid2).and_then(Sub::fire_history).is_some_and(|h| h.fire_count == 0),
        "attach-over-existing pins silently — restart parity",
    );
    let _ = t2;
    let _ = engine.cancel_all_probes();
}

/// Prefix `rm -rf` recovery: every Profile re-enters its own recovery descent (anchor loss is uniform
/// — the minted Sub *survives*, parked `Pending`), the discovery Profile recovers through
/// `watch_root_parent` descent, and the recovery Seed's reconcile finds the reappeared terminus live
/// (slot identity) — no reap, no re-mint.
#[test]
fn prefix_rm_rf_recovery_preserves_minted_sub() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let root = engine.tree().parent(data).expect("FS root");
    let now = Instant::now();
    let mut per_file = discovery_request("disc", "/data/*");
    per_file.parameters.spawn = SpawnSpec::new(empty_program(), EffectScope::PerStableFile);
    let (sub, profile, _) = attach_request(&mut engine, per_file, now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(data), "x").expect("terminus slot");

    // rm -rf bottom-up: terminus first (the minted Profile re-enters descent at its
    // watch_root_parent), then the anchor (same uniform loss path for the discovery Profile;
    // watch_root_parent is preserved either way).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        engine.subs().get(old_sub).is_some(),
        "minted Sub survives the loss window — reconcile is the removal authority",
    );
    assert!(engine.subs().get(sub).is_some(), "template survives anchor loss");

    // Reappearance: the parent's structure change re-enters descent; one hop materialises the anchor
    // and opens the recovery Seed.
    let t2 = t1 + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t2);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t2);
    // The witnessed loss re-entry materializes into a Seed told the appearance, its read in flight
    // from its birth.
    let t3 = t2 + SETTLE * 2;
    let recovered =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 9)])), t3);
    assert!(
        minted_paths(&recovered).is_empty(),
        "the reappeared terminus kept its slot — the still-attached Sub dedups the mint",
    );
    assert!(
        !recovered.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "a live terminus is never a removal victim",
    );
    let survivor = *minted_subs_of(&engine, sub).values().next().expect("minted");
    assert_eq!(survivor, old_sub, "same Sub across the rm -rf window — identity preserved");
    let _ = engine.cancel_all_probes();
}

/// Overflow force-reseeds the discovery Profile (Idle and mid-burst arms); the reseed's reconcile
/// recovers mints missed inside the unreliable window — and those mints **fire**: the reseed burst
/// is cold, but mints enter by the template's miss, never by how the reconciling burst was born, so
/// the certified-set delta is the appearance witness. The reseed's read is sorted against the view
/// it kept, so a match no event announced reopens the window, and the pass runs on the closing read
/// a discovery settle on.
#[test]
fn overflow_reseed_recovers_missed_mints() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);

    // Idle arm: overflow reseeds; the Seed's read at its birth surfaces a match the lost events hid.
    let t1 = now + Duration::from_millis(10);
    let _ = engine.step(Input::SensorOverflow { scope: OverflowScope::Global }, t1);
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "Idle overflow arm reseeds with a fresh cold probe",
    );
    let reseeded = dir_snapshot(&[("x", EntryKind::Dir, 1), ("y", EntryKind::Dir, 2)]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&reseeded)), t1);
    let Verify { out, at: t1 } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&reseeded)), t1);
    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/data/y".to_string())],
        "the missed match mints on the reseed reconcile",
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::DiscoveryMinted { entry: MintEntry::Appeared, .. })),
        "the reseed burst is cold, but the latched miss classifies as an appearance",
    );

    // Mid-burst arm: overflow lands while Batching — disarm, finish, reseed, same recovery.
    let t2 = t1 + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t2);
    assert!(engine.pending_probe_for(profile).is_none());
    let _ = engine.step(Input::SensorOverflow { scope: OverflowScope::Global }, t2);
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "mid-burst overflow arm reseeds immediately"
    );
    let reseeded = dir_snapshot(&[
        ("x", EntryKind::Dir, 1),
        ("y", EntryKind::Dir, 2),
        ("z", EntryKind::Dir, 3),
    ]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&reseeded)), t2);
    let Verify { out: out2, at: t2 } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&reseeded)), t2);
    assert_eq!(minted_paths(&out2), vec![(sub, "/data/z".to_string())]);
    assert_eq!(minted_subs_of(&engine, sub).len(), 3);

    // The blind-window appearance owes — and fires — its first reaction through the ordinary
    // triggered-Seed convergence. `z` (no later overflow disrupts its Seed) is the witness; `y`'s
    // identical classification is pinned above, but its in-flight triggered Seed was reseeded by
    // the second Global overflow.
    let minted_sub_z = engine.subs().find_by_name("disc@/data/z").expect("minted for z");
    let _ = settle_minted(&mut engine, minted_sub_z, None, t2);
    assert!(
        engine
            .subs()
            .get(minted_sub_z)
            .and_then(Sub::fire_history)
            .is_some_and(|h| h.fire_count > 0),
        "a terminus that appeared inside the blind window fires on the reseed",
    );
    let _ = engine.cancel_all_probes();
}

/// Overflow membership is **anchors-only**, gap-case direction: a Profile holding descendant-FD
/// contributions *inside* an `OverflowScope::Resource(r)` scope, anchor above `r`, is NOT reseeded
/// — no probe, no burst — even though events under `r` are exactly what the overflow window may have
/// dropped for it. Asserted as chosen: `profiles_in_subtree` walks anchor ancestry only. The
/// alternative a per-stream backend will force is contribution-based membership — "does this Profile
/// hold any contribution at-or-below `r`", enumerable off the Tree's per-Resource contribution map
/// (`ContribKey` is fully Profile-keyed, no `covers` calls). The case stays latent today because
/// the Profile anchored *below* `r` reseeds through the same rule, usually re-observing the shared
/// subtree — the second half of the test pins that reach.
#[test]
fn overflow_resource_scope_skips_profile_holding_descendant_fds_inside_scope() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, disc_profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, disc_profile, proven(Arc::clone(&chain)), now);
    settle_minted_seeds(&mut engine, sub, now);
    let a = engine.tree().find(Some(srv), "a").expect("chain dir slot");

    // Premise — without this the pin pins nothing: the discovery Profile holds a descendant-FD
    // contribution at `a` (the chain dir the reconciler watched on its behalf) while its anchor
    // (`/srv`) sits above `a`.
    assert!(
        engine
            .tree()
            .get(a)
            .unwrap()
            .contributions()
            .contains_key(&ContribKey::Descendant(disc_profile)),
        "premise: discovery Profile holds a chain-dir contribution inside the overflow scope",
    );

    let out = engine.step(
        Input::SensorOverflow { scope: OverflowScope::Resource(a) },
        now + Duration::from_millis(10),
    );

    assert!(
        matches!(engine.profiles().get(disc_profile).unwrap().state(), ProfileState::Idle),
        "anchors-only membership: the contribution-holding Profile is not reseeded",
    );
    assert!(!probes(&out, disc_profile), "no probe for the skipped Profile");
    // The minted Profile (anchor at `a/log`, inside the scope) reseeds through the same rule — the
    // scope itself was honoured, just anchor-scoped.
    let minted_profile =
        profile_of(&engine, *minted_subs_of(&engine, sub).values().next().expect("minted"));
    assert!(
        engine.pending_probe_for(minted_profile).is_some(),
        "the Profile anchored below the scope root reseeds",
    );
    let _ = engine.cancel_all_probes();
}

/// An absorb addressed to a template arms a window on each Profile it minted onto, one per match in
/// the minted Subs' order, and none on its own Profile, whose verdict reconciles; a match's next
/// burst then folds where it would have fired.
#[test]
fn absorbing_a_template_arms_its_matches_and_never_its_own_profile() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let mut reliable = discovery_request("disc", "/data/*");
    reliable.events = DEFAULT_EVENTS;
    let (sub, profile, _) = attach_request(&mut engine, reliable, now);
    let three = dir_snapshot(&[
        ("a", EntryKind::Dir, 1),
        ("b", EntryKind::Dir, 2),
        ("c", EntryKind::Dir, 3),
    ]);
    let _ = answer_probe(&mut engine, profile, proven(three), now);
    settle_minted_seeds(&mut engine, sub, now);
    let matches: Vec<ProfileId> =
        engine.subs().minted(sub).map(|minted_sub| profile_of(&engine, minted_sub)).collect();
    assert_eq!(matches.len(), 3, "premise: one Sub per match");

    let t1 = now + Duration::from_millis(10);
    let armed = engine.step(Input::ArmAbsorb { sub, duration: Some(Duration::from_mins(1)) }, t1);
    let windows: Vec<ProfileId> = armed
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::AbsorbArmed { profile: p, .. } => Some(*p),
            _ => None,
        })
        .collect();
    assert_eq!(windows, matches, "one window per match's Profile");
    assert!(
        engine.profiles().get(profile).unwrap().absorb_window().is_none(),
        "the template's own Profile is never armed",
    );

    let a = engine.tree().find(Some(data), "a").expect("the match's slot");
    let minted_profile_a = profile_of(&engine, minted_subs_of(&engine, sub)[&a]);
    let (folded, _) = burst_and_respond(
        &mut engine,
        minted_profile_a,
        a,
        &dir_snapshot(&[("f", EntryKind::File, 7)]),
        t1,
    );
    assert!(folded.effects().is_empty(), "the match's burst folds, not fires");
    assert!(
        folded.diagnostics.contains(&Diagnostic::QuiescenceAbsorbed { profile: minted_profile_a }),
        "the fold is the match's own; got {:?}",
        folded.diagnostics,
    );
    let _ = engine.cancel_all_probes();
}

/// At a reached `max_settle` deadline the walk in flight is the burst's last, and its answer still
/// reconciles and seals — mint latency stays bounded.
#[test]
fn forced_ceiling_reconciles_and_seals() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);

    let t1 = now + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    // Drain at the burst-deadline horizon: the listing's look goes first (Verifying), then the
    // deadline is reached (`reach_deadline`); the look's answer is followed at once by the closing
    // read, the burst's last.
    let horizon = t1 + MAX_SETTLE;
    drain_due(&mut engine, horizon);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        horizon,
    );
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        horizon,
    );
    assert_eq!(minted_paths(&out).len(), 1, "the deadline's answer reconciles from its commit");
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the deadline's reconcile seals to Idle",
    );
    assert_eq!(minted_subs_of(&engine, sub).len(), 1);
    let _ = engine.cancel_all_probes();
}

/// Draining-gate filter, exclusion direction: a mid-burst **discovery** descendant does not hold a
/// covering user Profile in Draining — the gate protects against descendant *command* activity and
/// discovery fires none.
#[test]
fn mid_burst_discovery_descendant_does_not_drain_covering_profile() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let apps = pre_place_dir(&mut engine, &["srv", "apps"]);
    let now = Instant::now();
    let (_, outer_profile) = attach(
        &mut engine,
        "outer",
        SubAttachAnchor::Resource(srv),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let outer_base = dir_snapshot_nested(&[("apps", covered_at(1, &[]))]);
    let seed_done = seed_to_idle(&mut engine, outer_profile, &outer_base, now);
    let (sub, disc_profile) = attach_discovery(&mut engine, "disc", "/srv/apps/*/log", seed_done);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, disc_profile, proven(Arc::clone(&chain)), seed_done);
    settle_minted_seeds(&mut engine, sub, seed_done);

    // One event at the discovery anchor opens both bursts (outer covers it recursively), each with
    // a look at once; the minted Profile (deeper) stays Idle. Answer the outer's look, then its
    // closing read, while discovery's look is still in flight.
    let t1 = seed_done + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: apps, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    drain_due(&mut engine, t1);
    let _ = answer_probe(&mut engine, outer_profile, proven(dir_snapshot(&[])), t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    assert!(
        engine.pending_probe_for(disc_profile).is_some(),
        "discovery mid-burst at the outer verdict"
    );
    // The outer's read roots at `apps`, the deepest directory its view lists on the way to what it
    // was told: its answer is `apps`' listing as the view holds it.
    let out = answer_probe(&mut engine, outer_profile, proven(dir_snapshot(&[])), t2);
    assert!(
        !engine.profiles().get(outer_profile).unwrap().state().is_draining(),
        "a chain-shaped descendant burst never holds the gate",
    );
    assert!(!out.effects().is_empty(), "outer fires through — the filter, not the gate, decided");
    let _ = engine.cancel_all_probes();
}

/// Draining-gate filter, transitivity direction: a mid-burst **minted** descendant still drains the
/// covering user Profile, its chain resolving *through* the discovery Profile — `chain_reaches` stays
/// shape-agnostic.
#[test]
fn mid_burst_minted_descendant_still_drains_through_discovery() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let apps = pre_place_dir(&mut engine, &["srv", "apps"]);
    let now = Instant::now();
    let (_, outer_profile) = attach(
        &mut engine,
        "outer",
        SubAttachAnchor::Resource(srv),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let outer_base = dir_snapshot_nested(&[("apps", covered_at(1, &[]))]);
    let seed_done = seed_to_idle(&mut engine, outer_profile, &outer_base, now);
    // A template whose mask hears a listing, so a minted Profile hears one at its own anchor.
    let template =
        SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/apps/*/log") };
    let (sub, disc_profile, _) = attach_request(&mut engine, template, seed_done);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, disc_profile, proven(Arc::clone(&chain)), seed_done);
    settle_minted_seeds(&mut engine, sub, seed_done);
    let a = engine.tree().find(Some(apps), "a").expect("chain dir");
    let log = engine.tree().find(Some(a), "log").expect("minted anchor");

    // One event at the minted anchor opens all three bursts, each with a look at once. Answer the
    // outer's look, then its closing read, while the minted look is still in flight.
    let t1 = seed_done + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: log, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    drain_due(&mut engine, t1);
    let _ = answer_probe(&mut engine, outer_profile, proven(dir_snapshot(&[])), t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let minted_profile =
        profile_of(&engine, *minted_subs_of(&engine, sub).values().next().unwrap());
    assert!(
        engine.pending_probe_for(minted_profile).is_some(),
        "minted Profile mid-burst at the outer verdict",
    );
    // The outer's read roots at `apps`, the deepest directory its view lists on the way to what it
    // was told: its answer is `apps`' listing as the view holds it.
    let out = answer_probe(&mut engine, outer_profile, proven(dir_snapshot(&[])), t2);
    assert!(
        engine.profiles().get(outer_profile).unwrap().state().is_draining(),
        "a minted descendant holds the outer Profile through the discovery hop",
    );
    assert!(out.effects().is_empty(), "deferred, not fired");
    let _ = engine.cancel_all_probes();
}

/// A static Sub joining the minted identity makes the minted Profile mixed; anchor loss is the same
/// uniform recovery descent regardless, and the pin is the registry seam: the projection keys minted
/// Subs only (the static co-resident never confuses it), the recovering terminus is back in the
/// certified set so the Sub is no removal victim, and the dedup finds it still attached — no
/// double-mint after recovery.
#[test]
fn mixed_profile_at_minted_anchor_survives_anchor_loss_without_remint() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(data), "x").expect("terminus slot");

    // Join the minted Profile with a static Sub of the identical identity (what `discovery_request`
    // mints under: recursive Subtree, EMPTY mask, MAX_SETTLE).
    let (_, static_profile) = attach(
        &mut engine,
        "co-resident",
        SubAttachAnchor::Resource(x),
        SubtreeScan::builder().build(),
        ClassSet::EMPTY,
        MAX_SETTLE,
        now,
    );
    assert_eq!(
        static_profile,
        profile_of(&engine, minted_sub),
        "static Sub joins the minted Profile"
    );

    let t1 = now + Duration::from_millis(10);
    let rm =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        engine.subs().get(minted_sub).is_some(),
        "anchor loss re-enters descent — the minted Sub survives the terminal",
    );
    assert!(
        !rm.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap narration in the loss step",
    );

    // The terminus reappears: dedup finds the still-attached minted Sub — no second mint.
    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        data,
        &dir_snapshot(&[("x", EntryKind::Dir, 2)]),
        t1 + Duration::from_millis(10),
    );
    assert!(minted_paths(&out).is_empty(), "no re-mint past a live Sub");
    assert_eq!(
        *minted_subs_of(&engine, sub).values().next().unwrap(),
        minted_sub,
        "the surviving Sub is the same Sub",
    );
    let _ = engine.cancel_all_probes();
}

/// A file that appears where a file Profile of the minted identity is running its command is noted
/// into the run's tail as the file changed, not as a listing: the line says `content`.
#[test]
fn a_file_appearing_onto_a_running_profile_is_noted_as_a_file() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let template =
        SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") };
    let (_, profile, _) = attach_request(&mut engine, template, now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);

    let o = engine.tree_mut().ensure_child(data, "o", ResourceRole::User).expect("a live parent");
    engine.tree_mut().set_kind(o, ResourceKind::File);
    let (_, static_profile) = attach(
        &mut engine,
        "operator",
        SubAttachAnchor::Resource(o),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let at = seed_to_idle_with(
        &mut engine,
        static_profile,
        anchor_ok(file_leaf(EntryKind::File, 1)),
        now,
    );

    // The file is written: the operator's command runs.
    let _ =
        engine.step(Input::FsEvent { resource: o, event: FsEvent::Changed(ClassSet::CONTENT) }, at);
    let at = at + SETTLE * 2;
    drain_due(&mut engine, at);
    let written = LeafEntry::synthetic(EntryKind::File, 5, UNIX_EPOCH, FsIdentity::synthetic(1, 0));
    let fired = answer_probe(&mut engine, static_profile, anchor_ok(written), at);
    assert_eq!(fired.effects().len(), 1, "the change runs the operator's command");

    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        data,
        &dir_snapshot(&[("o", EntryKind::File, 1)]),
        at,
    );
    assert_eq!(minted_entries(&out), [("/data/o".to_string(), MintEntry::Appeared)]);
    assert!(
        out.diagnostics.contains(&Diagnostic::EventAbsorbedByRun {
            profile: static_profile,
            resource: o,
            event: FsEvent::Changed(ClassSet::CONTENT),
        }),
        "the appearance is a file changed: {:?}",
        out.diagnostics,
    );
    let _ = engine.cancel_all_probes();
}

/// One reconcile minting past the fan-out threshold warns exactly once; the latch silences every
/// later reconcile for the template's lifetime.
#[test]
fn fanout_threshold_warns_exactly_once() {
    let mut engine = Engine::new();
    let big = pre_place_dir(&mut engine, &["big"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/big/*", now);
    let names: Vec<String> = (0..=1000).map(|i| format!("d{i:04}")).collect();
    let entries: Vec<(&str, EntryKind, u64)> =
        names.iter().enumerate().map(|(i, n)| (n.as_str(), EntryKind::Dir, i as u64 + 1)).collect();
    let huge = dir_snapshot(&entries);

    let out = answer_probe(&mut engine, profile, proven(Arc::clone(&huge)), now);
    let warns = |output: &StepOutput| {
        output
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                matches!(
                    diagnostic,
                    Diagnostic::DiscoveryFanoutThreshold { template, count }
                        if *template == sub && *count == 1001
                )
            })
            .count()
    };
    assert_eq!(minted_paths(&out).len(), 1001, "everything mints");
    assert_eq!(warns(&out), 1, "threshold crossing warns exactly once");

    let (out2, _) =
        burst_and_respond(&mut engine, profile, big, &huge, now + Duration::from_millis(10));
    assert_eq!(minted_paths(&out2), [] as [(SubId, String); 0]);
    assert_eq!(warns(&out2), 0, "the latch silences later reconciles");
    let _ = engine.cancel_all_probes();
}

/// A Sub kept beneath a denied directory is live, so it counts toward the fan-out: a pass that mints
/// one match beside a thousand kept ones crosses the threshold.
#[test]
fn subs_kept_beneath_a_denied_directory_count_toward_fanout() {
    let mut engine = Engine::new();
    let big = pre_place_dir(&mut engine, &["big"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/big/*/*", now);
    let names: Vec<String> = (0..1000).map(|i| format!("m{i:04}")).collect();
    let held: Vec<(&str, ChildEntry)> =
        names.iter().zip(1..).map(|(n, inode)| (n.as_str(), uncovered(inode))).collect();
    let warned = |output: &StepOutput| {
        output.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                Diagnostic::DiscoveryFanoutThreshold { template, count }
                    if *template == sub && *count == 1001
            )
        })
    };

    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot_nested(&[("held", covered_at(5000, &held))])),
        now,
    );
    assert_eq!(minted_paths(&out).len(), 1000);
    assert!(!warned(&out), "a thousand is the threshold, not past it");

    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        big,
        &dir_snapshot_nested(&[
            ("fresh", covered_at(6000, &[("m", uncovered(6001))])),
            ("held", denied(5001)),
        ]),
        now + Duration::from_millis(10),
    );
    assert_eq!(minted_paths(&out).len(), 1, "one new match mints");
    assert!(warned(&out), "the kept thousand and the new one cross the threshold");
    let _ = engine.cancel_all_probes();
}

/// Two identically-driven engines produce identical mint narration and identical minted-Sub / anchor
/// id sequences — reconcile order is deterministic (lexicographic termini × SubId-sorted templates).
#[test]
fn identically_driven_engines_mint_identically() {
    let drive = || {
        let mut engine = Engine::new();
        pre_place_dir(&mut engine, &["data"]);
        let now = Instant::now();
        let (sub1, profile) = attach_discovery(&mut engine, "alpha", "/data/*", now);
        let (sub2, _) = attach_discovery(&mut engine, "beta", "/data/*", now);
        let out = answer_probe(
            &mut engine,
            profile,
            proven(dir_snapshot(&[("x", EntryKind::Dir, 1), ("y", EntryKind::Dir, 2)])),
            now,
        );
        let mints = minted_paths(&out);
        let minted1 = minted_subs_of(&engine, sub1);
        let minted2 = minted_subs_of(&engine, sub2);
        let _ = engine.cancel_all_probes();
        (mints, minted1, minted2)
    };
    let (mints_a, minted1_a, minted2_a) = drive();
    let (mints_b, minted1_b, minted2_b) = drive();
    assert_eq!(mints_a, mints_b, "identical mint narration order");
    assert_eq!((minted1_a, minted2_a), (minted1_b, minted2_b), "identical minted ids and anchors");
}

/// A dynamic pattern whose literal prefix doesn't exist yet attaches `Pending`, walks the ordinary
/// descent, and the materialisation Seed's consequence is the first reconcile.
#[test]
fn pending_prefix_descends_then_first_reconcile_mints() {
    let mut engine = Engine::new();
    let now = Instant::now();
    let (sub, profile, attach_out) =
        attach_discovery_returning(&mut engine, "disc", "/data/x/*", now);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)),
        "absent literal prefix ⇒ Pending descent",
    );
    assert!(probes(&attach_out, profile), "descent probe emitted at attach");
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), now);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), now);
    let out =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("m", EntryKind::Dir, 3)])), now);
    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/data/x/m".to_string())],
        "materialisation Seed reconciles and mints",
    );
    assert_eq!(
        engine.subs().get(*minted_subs_of(&engine, sub).values().next().unwrap()).unwrap().name,
        "disc@/data/x/m",
    );
    let _ = engine.cancel_all_probes();
}

/// A prefix the descent finds at once enumerates cold, whatever its parent reported: an event there
/// only owes the descent a re-probe, and a presence no absence preceded witnesses no appearance. So
/// the terminus Seed is cold, the template's enumeration stays open, and the first pass mints each
/// match as an enumeration that pins silently.
#[test]
fn a_prefix_found_at_once_enumerates_cold() {
    let mut engine = Engine::new();
    let now = Instant::now();
    let (sub, profile, _) = attach_discovery_returning(&mut engine, "disc", "/data/*", now);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)),
        "absent anchor ⇒ Pending descent",
    );
    let root = engine
        .tree()
        .find(None, FS_ROOT_SEGMENT)
        .expect("FS root bootstrapped by the pending attach");

    // A change at the prefix's parent while the attach-time probe is in flight; the probe then finds
    // the prefix present, never having seen it absent.
    let t1 = now + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let out =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), t2);
    assert!(
        out.effects().is_empty(),
        "a chain Profile reconciles — never fires, a Seed though its burst is",
    );
    assert_eq!(minted_paths(&out), vec![(sub, "/data/x".to_string())]);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::DiscoveryMinted { entry: MintEntry::Enumerated, .. })),
        "a prefix never seen absent leaves the enumeration open: the mint is cold",
    );
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let _ = settle_minted(&mut engine, minted_sub, None, t2);
    assert!(
        engine
            .subs()
            .get(minted_sub)
            .and_then(Sub::fire_history)
            .is_some_and(|h| h.fire_count == 0),
        "a first enumeration pins silently"
    );
    let _ = engine.cancel_all_probes();
}

/// A prefix the descent saw absent arrives with a match already in it (`mv staging/in /data/in`):
/// what is delivered with it appeared under watch. Every template on the Profile holds the empty
/// set — one that joined after the absence was seen as well — so each mints the match as an
/// appearance, and the minted Subs fire once it settles.
#[test]
fn a_prefix_seen_absent_delivers_appearances_to_every_template_on_it() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let attach =
        |e: &mut Engine, name: &str| attach_discovery_returning(e, name, "/data/in/*", now);
    let (alpha, profile, _) = attach(&mut engine, "alpha");
    let _ = answer_probe(&mut engine, profile, segment_observed(None), now);
    let (beta, joined, _) = attach(&mut engine, "beta");
    assert_eq!(profile, joined, "beta joins the descent after it saw the absence");

    let t1 = now + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    // The Seed's first read is over no view, which reopens its pass; the read a `DISCOVERY_SETTLE`
    // on reconciles.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let delivered = dir_snapshot(&[("a", EntryKind::Dir, 1)]);
    let out = answer_probe(&mut engine, profile, proven(Arc::clone(&delivered)), t2);
    assert!(minted_paths(&out).is_empty(), "a read over no view reopens the pass");
    let t2 = t2 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let out = answer_probe(&mut engine, profile, proven(Arc::clone(&delivered)), t2);
    let entries: Vec<(SubId, MintEntry)> = out
        .diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { template, entry, .. } => Some((*template, *entry)),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries,
        [(alpha, MintEntry::Appeared), (beta, MintEntry::Appeared)],
        "the first pass after a prefix seen absent mints appearances, for every template",
    );
    let anchor = engine.profiles().get(profile).expect("live").resource();
    for template in [alpha, beta] {
        let minted_sub = minted_under(&engine, template, anchor, &["a"]);
        let _ = settle_minted(&mut engine, minted_sub, None, t2);
        assert!(
            engine
                .subs()
                .get(minted_sub)
                .and_then(Sub::fire_history)
                .is_some_and(|h| h.fire_count > 0),
            "the delivered match runs"
        );
    }
    let _ = engine.cancel_all_probes();
}

/// A `/*` root pattern anchors the discovery Profile at the FS root itself: no `watch_root_parent`
/// edge exists (there is no parent to watch), the attach opens the cold Seed directly (the root is
/// always materialised), and a minted terminus joins paths cleanly at `/` — `disc@/x`, never
/// `disc@//x`.
#[test]
fn root_pattern_installs_no_parent_edge() {
    let mut engine = Engine::new();
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/*", now);
    let live = engine.profiles().get(profile).expect("discovery Profile live");
    assert!(live.watch_root_parent().is_none(), "root anchor has no parent edge");
    assert!(
        matches!(live.state(), ProfileState::Active(ActiveBurst::PreFire(_), _)),
        "root always exists — cold Seed, never Pending",
    );

    let out =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/x".to_string())],
        "terminus path joins at the root without a doubled separator",
    );
    assert_eq!(
        engine.subs().get(*minted_subs_of(&engine, sub).values().next().unwrap()).unwrap().name,
        "disc@/x",
    );
    let _ = engine.cancel_all_probes();
}

/// Detaching one of two same-pattern templates cascades only its own minted set: the sibling
/// template, its minted Sub, the shared discovery Profile, and the shared minted Profile all survive,
/// and the next reconcile is still a dedup no-op for the survivor.
#[test]
fn second_template_detach_leaves_siblings_minted_set_intact() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub1, profile) = attach_discovery(&mut engine, "disc1", "/data/*", now);
    let (sub2, _) = attach_discovery(&mut engine, "disc2", "/data/*", now);
    let snapshot = dir_snapshot(&[("x", EntryKind::Dir, 1)]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&snapshot)), now);
    settle_minted_seeds(&mut engine, sub1, now);
    settle_minted_seeds(&mut engine, sub2, now);
    let mid1 = *minted_subs_of(&engine, sub1).values().next().expect("minted");
    let mid2 = *minted_subs_of(&engine, sub2).values().next().expect("minted");
    let minted_profile = profile_of(&engine, mid1);
    assert_eq!(
        minted_profile,
        profile_of(&engine, mid2),
        "identical minted identity shares one minted Profile"
    );

    let out = engine.step(Input::DetachSub(sub1), now + Duration::from_millis(10));
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub, reason: DetachReason::TemplateDetached, .. }
                if sub.id == mid1
        )),
        "detached template's mint cascades; got {:?}",
        out.diagnostics,
    );
    assert!(engine.subs().get(mid1).is_none());
    assert!(engine.subs().get(sub2).is_some(), "sibling template survives");
    assert!(engine.subs().get(mid2).is_some(), "sibling's minted Sub survives");
    assert!(
        engine.profiles().get(profile).is_some(),
        "shared discovery Profile survives on the sibling template",
    );
    assert!(
        engine.profiles().get(minted_profile).is_some(),
        "shared minted Profile survives on the sibling's mint",
    );

    let (out2, _) =
        burst_and_respond(&mut engine, profile, data, &snapshot, now + Duration::from_millis(20));
    assert!(
        minted_paths(&out2).is_empty(),
        "survivor reconcile is a dedup no-op — no re-mint for the detached template either",
    );
    assert_eq!(minted_subs_of(&engine, sub2).len(), 1);
    let _ = engine.cancel_all_probes();
}

/// The minted Sub's cold-Seed burst deadline derives from reconcile-time `now` — the instant the
/// mint happened — not from the discovery template's attach instant. The timer-heap boundary is the
/// witness: nothing referenced is due one tick before `reconcile_now + max_settle`, and the minted
/// Profile's `BurstDeadline` is due exactly at it.
#[test]
fn minted_seed_burst_deadline_derives_from_reconcile_now() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);

    // Answer the cold probe a full second after attach: a deadline threaded from any earlier instant
    // (the attach, the event) would fall due before the boundary probed below.
    let t_mint = now + Duration::from_secs(1);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        t_mint,
    );
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let minted_profile = profile_of(&engine, minted_sub);

    // The attach-derived instant: a deadline threaded from the template's attach `now` would fall
    // due exactly here, a full second early.
    assert!(
        engine.pop_expired(now + MAX_SETTLE).is_none(),
        "nothing due at attach-now + max_settle — the deadline is not attach-derived",
    );
    let entry = engine
        .pop_expired(t_mint + MAX_SETTLE)
        .expect("minted Seed deadline due exactly at reconcile-now + max_settle");
    assert_eq!(entry.profile, minted_profile);
    assert_eq!(entry.kind, TimerKind::BurstDeadline);
    let _ = engine.cancel_all_probes();
}

/// A `Vanished` descent response releases only the descender's prefix claim: a discovery Profile
/// anchored at the shared prefix keeps its watch (no `Unwatch`, demand drops by exactly the descent's
/// contribution) and its own lifecycle is untouched, while the descender rewinds to the FS root and
/// re-probes.
#[test]
fn descent_vanish_preserves_co_resident_discovery_contribution() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (_, disc_profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(&mut engine, disc_profile, proven(dir_snapshot(&[])), now);
    let demand_resident = engine.tree().get(data).unwrap().watch_demand();

    // A static Sub pends below the discovery anchor; its descent contributes to the shared prefix.
    let (_, static_profile) = attach(
        &mut engine,
        "deep",
        SubAttachAnchor::Path("/data/missing/deep".into()),
        SubtreeScan::builder().build(),
        ClassSet::EMPTY,
        MAX_SETTLE,
        now,
    );
    assert!(matches!(
        engine.profiles().get(static_profile).unwrap().state(),
        ProfileState::Pending(_)
    ));
    assert_eq!(
        engine.tree().get(data).unwrap().watch_demand(),
        demand_resident + 1,
        "descent claim joins the discovery anchor's",
    );

    let out = answer_probe(
        &mut engine,
        static_profile,
        ProbeOutcome::Vanished,
        now + Duration::from_millis(10),
    );

    assert!(
        !out.watch_ops
            .iter()
            .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == data)),
        "the co-resident's watch holds the shared prefix — no Unwatch",
    );
    assert_eq!(
        engine.tree().get(data).unwrap().watch_demand(),
        demand_resident,
        "only the descent's own contribution released",
    );
    assert!(
        matches!(engine.profiles().get(disc_profile).unwrap().state(), ProfileState::Idle),
        "discovery Profile untouched by the sibling's rewind",
    );
    assert_eq!(
        last_probe_path(&out),
        Some("/".into()),
        "descender rewound to the FS root and re-probed",
    );
    assert!(matches!(
        engine.profiles().get(static_profile).unwrap().state(),
        ProfileState::Pending(_)
    ));
    let _ = engine.cancel_all_probes();
}

/// `rm -rf` above the anchor: recovery descent rewinds one level per `Vanished` response, the chain
/// terminating at the FS root (where a probe is always answerable), then re-advances component by
/// component and the recovery Seed's reconcile finds the reappeared terminus live — the minted Sub
/// survives the whole cascade. The probe-target ladder `/a/b → /a → / → /a → /a/b → /a/b/c` is the
/// witness.
#[test]
fn recovery_cascade_rewinds_through_parent_to_fs_root() {
    let mut engine = Engine::new();
    let c = pre_place_dir(&mut engine, &["a", "b", "c"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/a/b/c/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(c), "x").expect("terminus slot");

    // rm -rf /a, bottom-up: both anchors go terminal and both Profiles re-enter their own recovery
    // descents (the minted Sub stays attached throughout — reconcile is its removal authority, and
    // the terminus reappears below).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    let loss =
        engine.step(Input::FsEvent { resource: c, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(engine.subs().get(old_sub).is_some(), "minted Sub survives the cascade's terminals");

    // The loss step itself re-enters descent at the watch_root_parent — no entry event needed. /a/b
    // and /a are gone too, so each probe answers Vanished and the descent rewinds one level,
    // re-arming at the parent.
    assert_eq!(last_probe_path(&loss), Some("/a/b".into()));
    let vanish = |e: &mut Engine, at| answer_probe(e, profile, ProbeOutcome::Vanished, at);
    let rewind1 = vanish(&mut engine, t1);
    assert_eq!(last_probe_path(&rewind1), Some("/a".into()), "first rewind");
    let rewind2 = vanish(&mut engine, t1);
    assert_eq!(
        last_probe_path(&rewind2),
        Some("/".into()),
        "second rewind terminates at the FS root"
    );

    // Forward again: the tree reappears one component per response, the anchor materialises, and
    // the recovery Seed reconciles into a fresh mint.
    let advance1 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(last_probe_path(&advance1), Some("/a".into()));
    let advance2 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(last_probe_path(&advance2), Some("/a/b".into()));
    let advance3 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(
        last_probe_path(&advance3),
        Some("/a/b/c".into()),
        "anchor materialised — the recovery Seed probes the subtree at its birth",
    );
    let t2 = t1 + SETTLE * 2;
    let recovered =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 5)])), t2);
    assert!(
        minted_paths(&recovered).is_empty(),
        "the reappeared terminus kept its slot — no re-mint past the surviving Sub",
    );
    let survivor = *minted_subs_of(&engine, sub).values().next().expect("minted");
    assert_eq!(survivor, old_sub, "same Sub across the rm -rf cascade");
    let _ = engine.cancel_all_probes();
}

/// Three loss → recovery cycles leave every shared refcount where one cycle leaves it: the parent
/// edge's demand, the anchor's demand, and the minted set are invariant across cycles — the minted
/// Sub survives each cycle through its own recovery descent, and repeated recovery neither leaks
/// nor double-releases parent-edge contributions.
#[test]
fn repeated_loss_recovery_cycles_keep_prefix_parent_refcount_invariant() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let root = engine.tree().parent(data).expect("FS root");
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let root_demand = engine.tree().get(root).unwrap().watch_demand();
    let anchor_demand = engine.tree().get(data).unwrap().watch_demand();

    let mut at = now;
    for cycle in 0..3u64 {
        at += Duration::from_millis(10);
        let anchor = engine.tree().find(Some(root), "data").expect("anchor slot live this cycle");
        let x = engine.tree().find(Some(anchor), "x").expect("terminus slot");
        let _ = engine
            .step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, at);
        let _ = engine.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) },
            at,
        );
        let _ = engine.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            at,
        );
        let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), at);
        // Witnessed loss re-entry ⇒ a Seed told the appearance, its read in flight from its birth.
        at += SETTLE * 2;
        let recovered = answer_probe(
            &mut engine,
            profile,
            proven(dir_snapshot(&[("x", EntryKind::Dir, 20 + cycle)])),
            at,
        );
        assert!(
            minted_paths(&recovered).is_empty(),
            "cycle {cycle}: the surviving Sub dedups the mint",
        );
        assert!(
            !recovered
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
            "cycle {cycle}: a live terminus is never a removal victim",
        );
        // The minted Profile recovers through its own descent — same awaited terminus kind.
        at = settle_minted(&mut engine, minted_sub, Some(EntryKind::Dir), at);

        assert_eq!(
            engine.tree().get(root).unwrap().watch_demand(),
            root_demand,
            "cycle {cycle}: parent-edge demand invariant",
        );
        let anchor = engine.tree().find(Some(root), "data").expect("anchor live");
        assert_eq!(
            engine.tree().get(anchor).unwrap().watch_demand(),
            anchor_demand,
            "cycle {cycle}: anchor demand invariant",
        );
        assert_eq!(
            minted_subs_of(&engine, sub).into_values().collect::<Vec<_>>(),
            vec![minted_sub],
            "cycle {cycle}: same minted Sub across cycles",
        );
        assert_eq!(
            engine.profiles().get(profile).unwrap().watch_root_parent(),
            Some(root),
            "cycle {cycle}: parent edge points at the FS root",
        );
    }
    let _ = engine.cancel_all_probes();
}
