//! One Profile's lifecycle, and the `covers` predicate, end to end.
//!
//! Two suites:
//! - **Coverage**: the `covers` predicate against a real `Tree` + `ProfileMap`. Its transitive
//!   derivation (`nearest_covering_ancestor`) and the reconfirm query built on it
//!   (`has_holding_descendant`) are engine-internal, so their units live inline in `coverage::tests`;
//!   a `Draining` burst's release is exercised end-to-end through the burst lifecycle in `profiles`.
//! - **The lifecycle**: full `Idle ↔ Active(Burst)` flows driven through `Engine::step`, each read
//!   off the `StepOutput` it returns.

use super::assert_seed_verifying;
use specter_core::testkit::{covered_at, dir_snapshot, dir_snapshot_nested, leaf, proven};
use specter_core::{
    ChildEntry, ClassSet, Diagnostic, DirSnapshot, EntryKind, FsEvent, Input, ProbeCorrelation,
    ProbeOp, ProbeOutcome, ProbeResponse, Profile, ProfileId, ProfileIdentity, ProfileMap,
    ProfileState, ResourceId, ResourceKind, ResourceRole, ScanPath, StepOutput, SubAttachAnchor,
    SubtreeScan, Tree, WatchOp,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, SETTLE, anchor_dir, answer_probe, attach_returning,
    complete_effect_to_rebasing, first_probe_correlation, probe_requests, seed_to_idle,
};
use specter_engine::{Engine, covers};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn scan_recursive() -> SubtreeScan {
    SubtreeScan::builder().build()
}

fn mark_dir(tree: &mut Tree, resource: ResourceId) {
    tree.set_kind(resource, ResourceKind::Dir);
}

#[test]
fn engine_default_constructible() {
    let mut engine = Engine::new();
    assert!(engine.next_deadline().is_none());
}

#[test]
fn covers_handles_pattern_with_dir_bypass_in_engine_context() {
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();
    let root = tree.ensure_root("root", ResourceRole::User);
    let src = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
    let lib_rs = tree.ensure_child(src, "lib.rs", ResourceRole::User).expect("test live parent");
    let lib_c = tree.ensure_child(src, "lib.c", ResourceRole::User).expect("test live parent");
    mark_dir(&mut tree, root);
    mark_dir(&mut tree, src);
    tree.set_kind(lib_rs, ResourceKind::File);
    tree.set_kind(lib_c, ResourceKind::File);

    let id = profiles.attach(
        &mut tree,
        Profile::new(
            root,
            ProfileIdentity::new(
                SubtreeScan::builder()
                    .pattern(specter_core::GlobPattern::compile("*.rs").unwrap())
                    .build(),
                MAX_SETTLE,
                NO_EVENTS,
            ),
            None,
        ),
    );
    let profile = profiles.get(id).unwrap();
    let mut scratch = ScanPath::default();

    assert!(covers(profile, src, &tree, &mut scratch), "Dir bypasses pattern");
    assert!(covers(profile, lib_rs, &tree, &mut scratch), "matching File covered");
    assert!(!covers(profile, lib_c, &tree, &mut scratch), "non-matching File uncovered");
}

// ---------- single-Profile lifecycle scenarios ----------

/// Walk through a Standard burst — drains settle timers, injects probe responses with `snapshot`
/// until the burst stabilizes and emits an Effect. Returns the `StepOutput` containing the Effect.
///
/// `t0` is the moment the `FsEvent` fired. The walker advances time by large strides each iteration
/// so backoff catches up.
fn drive_standard_burst_to_stable(
    engine: &mut Engine, profile: specter_core::ProfileId, snapshot: &std::sync::Arc<DirSnapshot>,
    t0: Instant,
) -> StepOutput {
    let mut t = t0;
    for _ in 0..8 {
        t += SETTLE * 4;
        let correlation = drain_to_probe_correlation(engine, t);
        if let Some(in_flight) = correlation {
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: profile,
                    correlation: in_flight,
                    outcome: proven(std::sync::Arc::clone(snapshot)),
                }),
                t,
            );
            if !out.effects().is_empty() {
                return out;
            }
        }
    }
    panic!("Standard burst failed to stabilize within drive iterations");
}

/// Drain timers and return the most recent probe's correlation, if any fired in the process.
fn drain_to_probe_correlation(engine: &mut Engine, at: Instant) -> Option<ProbeCorrelation> {
    let mut last_correlation = None;
    while let Some(entry) = engine.pop_expired(at) {
        let out = engine.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            at,
        );
        if let Some(correlation) = first_probe_correlation(&out) {
            last_correlation = Some(correlation);
        }
    }
    last_correlation
}

#[test]
fn golden_path_full_lifecycle() {
    // The whole spine: attach_sub → Seed → Idle → FsEvent → Standard → Effect → EffectComplete →
    // Seed → Idle. Each transition observable in the StepOutputs.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let t0 = now;
    let (_sub, profile, attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(resource),
        scan_recursive(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // attach_sub emits Watch (anchor) and the Seed's read at its birth.
    assert!(attach_out.watch_ops.iter().any(|op| matches!(op, WatchOp::Watch { .. })));
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    assert!(attach_out.effects().is_empty());

    // Seed quiescence proof → baseline = view = empty snapshot; → Idle. Never emits Effects (a first
    // read is the baseline).
    let seed_snapshot = dir_snapshot(&[]);
    let _ = seed_to_idle(&mut engine, profile, &seed_snapshot, t0);

    // FsEvent on anchor → Standard Batching. The Seed consumed its settle window; keep instants
    // monotonic by opening the Standard burst strictly after.
    let t1 = t0 + SETTLE * 2 + Duration::from_millis(10);
    let fs_out =
        engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    assert!(fs_out.effects().is_empty());

    // Drive the Standard burst to a stable verdict (its reads show `a.rs`, which the empty baseline
    // lacks; the burst stabilizes when the view matches the response). The walker advances time and
    // injects probe responses.
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let stable_out = drive_standard_burst_to_stable(&mut engine, profile, &changed, t1);
    assert_eq!(stable_out.effects().len(), 1);
    assert!(!stable_out.effects()[0].forced);

    // EffectComplete::Ok drives the burst out of Awaiting and directly into Rebasing (probe-first)
    // — the rebase probe is emitted in this very step to read what the run left of the tree.
    let _ = complete_effect_to_rebasing(&mut engine, &stable_out.effects()[0], t1 + SETTLE * 16);

    // Post-fire rebase (idempotent — same snapshot) → Idle; baseline := view (the post-command tree).
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(changed),
        t1 + SETTLE * 16 + Duration::from_millis(1),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's rebase ends at Idle",
    );
}

#[test]
fn trailing_latched_anchor_event_does_not_double_fire() {
    // After a fire cycle completes (Profile → Idle, baseline := the post-command tree), a trailing
    // latched anchor FsEvent — the late event the watcher now delivers post-burst — opens a spurious
    // Standard burst. Its view equals the baseline the rebase just set, so it concludes without a
    // run: the burst finishes to Idle with no second Effect.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let t0 = now;
    let (_sub, profile, attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(resource),
        scan_recursive(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // Seed → Idle with an empty baseline. The cold Seed's read at its birth answers and pins the
    // empty baseline directly.
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    let snapshot = dir_snapshot(&[]);
    let _ = seed_to_idle(&mut engine, profile, &snapshot, t0);

    // First fire cycle over `a.rs`, which the empty baseline lacks: FsEvent → Standard → Effect →
    // EffectComplete → Rebase Ok → Idle. Open the Standard burst after the Seed's settle window so
    // instants stay monotonic.
    let t1 = t0 + SETTLE * 2 + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let stable_out = drive_standard_burst_to_stable(&mut engine, profile, &changed, t1);
    assert_eq!(stable_out.effects().len(), 1, "first fire emits one Effect");
    let _ = complete_effect_to_rebasing(&mut engine, &stable_out.effects()[0], t1 + SETTLE * 16);
    // Post-fire rebase (idempotent) → Idle; baseline := the post-command tree. The loop closes to
    // Idle before the trailing event below.
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(Arc::clone(&changed)),
        t1 + SETTLE * 16 + Duration::from_millis(1),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's rebase ends at Idle",
    );

    // Trailing latched anchor event opens a spurious Standard burst.
    let t2 = t1 + SETTLE * 20;
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t2);

    // Drive the spurious burst: every verify responds with the tree the rebase pinned, a view equal
    // to its baseline — no Effect ever — and the burst must finish cleanly back to Idle.
    let mut t = t2;
    let mut returned_to_idle = false;
    for _ in 0..8 {
        t += SETTLE * 4;
        if let Some(in_flight) = drain_to_probe_correlation(&mut engine, t) {
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: profile,
                    correlation: in_flight,
                    outcome: proven(changed.clone()),
                }),
                t,
            );
            assert!(
                out.effects().is_empty(),
                "trailing latched anchor event must not re-fire; got {:?}",
                out.effects(),
            );
        }
        if matches!(
            engine.profiles().get(profile).unwrap().state(),
            specter_core::ProfileState::Idle
        ) {
            returned_to_idle = true;
            break;
        }
    }
    assert!(
        returned_to_idle,
        "spurious burst from the trailing anchor event finished cleanly to Idle — no double-fire",
    );
}

#[test]
fn vanished_during_seed_diagnoses() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "log.txt");
    engine.tree_mut().set_kind(resource, ResourceKind::File);
    let t0 = Instant::now();
    let (_sub, profile, out) = attach_returning(
        &mut engine,
        "fmt",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        NO_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // The cold Seed's read at its birth answers Vanished — terminal, no further sample needed.
    assert!(probe_requests(&out).next().is_some(), "a Seed reads at its birth");
    assert_seed_verifying(&engine, profile);

    let response_out = answer_probe(
        &mut engine,
        profile,
        ProbeOutcome::Vanished,
        t0 + SETTLE + Duration::from_millis(1),
    );
    assert!(response_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProbeVanished { .. })));
}

#[test]
fn seed_burst_descendants_watched_via_first_probe() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let t0 = Instant::now();
    let (_sub, profile, attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(resource),
        scan_recursive(),
        NO_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // The cold Seed walks at attach, and its descendants are watched from that walk's answer, which
    // is committed when it arrives.
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    assert_seed_verifying(&engine, profile);

    let snapshot =
        dir_snapshot_nested(&[("foo.rs", leaf(EntryKind::File, 1)), ("bar", covered_at(2, &[]))]);
    let response_out = answer_probe(
        &mut engine,
        profile,
        proven(snapshot),
        t0 + SETTLE + Duration::from_millis(1),
    );
    let watches =
        response_out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    // Files don't get Watch ops; only the Dir descendant contributes. The File still materializes
    // as a Resource, with no FD.
    assert_eq!(watches, 1, "one Watch for Dir descendant only");
}

#[test]
fn force_fire_emits_effect_with_forced_true() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let t0 = now;
    let (_sub, profile, attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(resource),
        scan_recursive(),
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        t0,
    );

    // Complete the Seed burst with an empty baseline. The cold Seed's read at its birth answers and
    // pins directly.
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    let snapshot = dir_snapshot(&[]);
    let _ = seed_to_idle(&mut engine, profile, &snapshot, t0);

    // FsEvent → Standard Batching. Open it after the Seed's settle window so instants stay monotonic.
    let t1 = t0 + SETTLE * 2 + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    // Advance past max_settle so burst_deadline fires.
    let deadline_t = t1 + MAX_SETTLE + Duration::from_millis(1);
    let probe_correlation = drain_to_probe_correlation(&mut engine, deadline_t);

    if let Some(in_flight) = probe_correlation {
        // Inject a not-stable response — different snapshot.
        let changed = dir_snapshot(&[("x", EntryKind::File, 99)]);
        let out = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: profile,
                correlation: in_flight,
                outcome: proven(changed),
            }),
            deadline_t,
        );
        assert_eq!(out.effects().len(), 1);
        assert!(out.effects()[0].forced, "force-fired Effect carries forced=true");
    } else {
        panic!("burst_deadline did not produce a probe");
    }
}

#[test]
fn step_output_is_sorted() {
    // Build a multi-Watch scenario (descendants reconciled on first probe) and confirm
    // StepOutput.watch_ops is sorted by ResourceId.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "root");
    let t0 = Instant::now();
    let (_sub, profile, attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(resource),
        scan_recursive(),
        NO_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // The attach output carries the Seed's read and no reconciled descendants. The multi-Watch
    // StepOutput is the *first* Seed probe response, where descendants reconcile — assert sortedness
    // there.
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    assert_seed_verifying(&engine, profile);
    let dirs: Vec<(String, ChildEntry)> =
        (0..5).map(|i| (format!("dir-{i}"), covered_at(100 + i, &[]))).collect();
    let snapshot =
        dir_snapshot_nested(&dirs.iter().map(|(s, d)| (s.as_str(), d.clone())).collect::<Vec<_>>());
    let out = answer_probe(
        &mut engine,
        profile,
        proven(snapshot),
        t0 + SETTLE + Duration::from_millis(1),
    );
    let resources: Vec<ResourceId> = out
        .watch_ops
        .iter()
        .map(|op| match op {
            WatchOp::Watch { resource: r, .. } => *r,
            WatchOp::Unwatch { resource: r } => *r,
        })
        .collect();
    assert_eq!(resources.len(), 5, "a watch for each listed directory: {resources:?}");
    let mut sorted = resources.clone();
    sorted.sort();
    assert_eq!(resources, sorted, "watch_ops sorted by ResourceId");
}

#[test]
fn cancel_all_probes_returns_sealed_output() {
    // Graceful-shutdown probe drain. Two Profiles in Verifying — one probe in flight each — exercise
    // the multi-owner cancel path; the returned `StepOutput` must carry only `ProbeOp::Cancel` ops,
    // in owner order, with `watch_ops` and `effects` empty (the live falsifier of `bin/driver.rs`'s
    // shutdown debug_assert).
    let mut engine = Engine::new();
    let resource1 = anchor_dir(&mut engine, "src");
    let resource2 = anchor_dir(&mut engine, "dist");
    let t0 = Instant::now();
    let (_, profile1, _) = attach_returning(
        &mut engine,
        "build_src",
        SubAttachAnchor::Resource(resource1),
        scan_recursive(),
        NO_EVENTS,
        MAX_SETTLE,
        t0,
    );
    let (_, profile2, _) = attach_returning(
        &mut engine,
        "build_dist",
        SubAttachAnchor::Resource(resource2),
        scan_recursive(),
        NO_EVENTS,
        MAX_SETTLE,
        t0,
    );

    // Expire each Profile's own Batching settle so both reach Verifying with a Seed probe in flight.
    assert_seed_verifying(&engine, profile1);
    assert_seed_verifying(&engine, profile2);

    let out = engine.cancel_all_probes();

    assert!(out.watch_ops.is_empty(), "cancel_all emits no watch ops");
    assert!(out.effects().is_empty(), "cancel_all emits no effects");
    let owners: Vec<ProfileId> = out
        .probe_ops()
        .iter()
        .map(|op| match op {
            ProbeOp::Cancel { owner } => *owner,
            ProbeOp::Probe { .. } => panic!("cancel_all must emit only Cancel ops"),
        })
        .collect();
    assert_eq!(owners, vec![profile1, profile2], "Cancels emitted in ProfileId order");
}
