//! Fire-cycle integration tests. The fire-cycle unifies observe → fire → rebase into a single Burst
//! whose phase walks Batching → Verifying → Awaiting → Rebasing → Idle. Tests in this file pin the
//! structural invariants:
//!
//! - The cycle terminates in one run for an idempotent command.
//! - Concurrent `FsEvent`s during Awaiting / Rebasing are absorbed and folded into the post-fire
//!   baseline.
//! - The Awaiting counter decrements correctly across multi-Effect bursts and mixed Ok/Failed
//!   outcomes.
//! - A completion no run awaits — an earlier run's, its burst parked mid-run — counts for nothing.
//! - `reap_pending` mid-Awaiting reaps without re-probing.
//! - An anchor gone while the command runs is the run's, lost at its rebase; gone during Rebasing,
//!   it finishes the burst at once.
//! - A burst that concludes on its baseline runs nothing and skips Awaiting: a fresh Seed's first
//!   read, and a Standard burst over the tree its last run left.

use compact_str::CompactString;
use specter_core::testkit::{
    PRESSURE, covered_at, dir_snapshot, dir_snapshot_nested, empty_program, leaf, proven, refused,
    segment_observed,
};
use specter_core::{
    ActiveBurst, Baseline, BurstFinish, ChildEntry, ClassSet, Deadline, Departure, Diagnostic,
    DirMetadata, DirSnapshot, EffectCompletion, EffectKey, EffectOutcome, EffectScope, EntryKind,
    Failures, FsEvent, FsIdentity, Input, LeafEntry, PathScope, PostFirePhase, PreFirePhase,
    ProbeCorrelation, ProbeOp, ProbeOutcome, ProbeResponse, ProfileId, ProfileState,
    ProofAuthority, ResourceId, ResourceKind, ResourceRole, RunEnd, SpawnSpec, StepOutput, Sub,
    SubAttachAnchor, SubAttachRequest, SubId, SubParameters, SubRef, SubtreeScan, Termination,
    TreeSnapshot, WindowOpening, WindowTrigger,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, SETTLE, Verify, anchor_dir, anchor_request, answer_probe, attach,
    attach_request, attach_returning, attach_structure_only, complete_effect_to_rebasing,
    conclude_with, drain_due, first_probe_correlation, probe_requests, seed_to_idle,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Single-file directory snapshot with an explicit `size`, so a post-rebase read can carry a
/// different leaf hash for the same `inode` (an in-place formatter rewrite). The canonical
/// `dir_snapshot` bakes `size = 0` and offers no override, so this distinct sized fixture stays
/// file-local — two consumers is not a shared pattern.
fn sized_file_snapshot(
    name: &str, kind: EntryKind, inode: u64, size: u64,
) -> std::sync::Arc<DirSnapshot> {
    let mut map: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
    map.insert(
        CompactString::new(name),
        ChildEntry::Leaf(LeafEntry::synthetic(
            kind,
            size,
            UNIX_EPOCH,
            FsIdentity::synthetic(inode, 0),
        )),
    );
    Arc::new(DirSnapshot::new(
        DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
        0,
        map,
    ))
}

/// Drive a fresh attach (with the supplied request) through the cold Seed proof → Idle. Asserts the
/// attach `StepOutput` emits the Seed's read at its birth. Returns the `SubId`, `ProfileId`, and
/// the instant the Seed completed.
fn attach_and_complete_seed_with(
    engine: &mut Engine, request: SubAttachRequest, snapshot: &std::sync::Arc<DirSnapshot>,
    now: Instant,
) -> (SubId, ProfileId, Instant) {
    let (sub, profile, out) = attach_request(engine, request, now);
    assert!(
        probe_requests(&out).next().is_some(),
        "a Seed reads at its birth: the attach emits its probe",
    );
    let done = seed_to_idle(engine, profile, snapshot, now);
    (sub, profile, done)
}

/// Drive a fresh subtree-root attach through the cold Seed proof → Idle. Returns the `SubId`,
/// `ProfileId`, and the instant the Seed completed.
fn attach_and_complete_seed(
    engine: &mut Engine, resource: ResourceId, snapshot: &std::sync::Arc<DirSnapshot>, now: Instant,
) -> (SubId, ProfileId, Instant) {
    let request = SubAttachRequest {
        events: DEFAULT_EVENTS,
        ..anchor_request("test", SubAttachAnchor::Resource(resource))
    };
    attach_and_complete_seed_with(engine, request, snapshot, now)
}

/// Drain timers and inject probe responses until the Standard burst reaches a stable verdict and
/// emits Effects (transitioning to Awaiting) — or exits the cycle (hash-dedup-suppressed, no Subs
/// match) and finishes to Idle. Returns the `StepOutput` from the verdict step.
///
/// A Standard burst's first probe diffs against the seed baseline; if the response carries a
/// different snapshot, the verdict is unstable and the burst re-arms `Batching`. The second probe
/// (with the same response) should match the just-grafted view and stabilise. This helper drives
/// the loop until either an Effect fires or the burst self-terminates.
fn drive_to_awaiting(
    engine: &mut Engine, profile: ProfileId, resource: ResourceId,
    snapshot: &std::sync::Arc<DirSnapshot>, t: Instant,
) -> StepOutput {
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t);
    let mut t_drain = t;
    let mut last_out = StepOutput::default();
    for _ in 0..8 {
        t_drain += SETTLE * 4;
        // Drain settle / burst-deadline timers to advance to Verifying.
        let mut probe_correlation: Option<ProbeCorrelation> = None;
        while let Some(entry) = engine.pop_expired(t_drain) {
            let timer_out = engine.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                t_drain,
            );
            if let Some(correlation) = first_probe_correlation(&timer_out) {
                probe_correlation = Some(correlation);
            }
        }
        if let Some(correlation) = probe_correlation {
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse {
                    owner: profile,
                    correlation,
                    outcome: proven(std::sync::Arc::clone(snapshot)),
                }),
                t_drain,
            );
            // Done when an Effect fires OR the burst returned to Idle.
            let is_idle =
                matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle);
            if !out.effects().is_empty() || is_idle {
                return out;
            }
            last_out = out;
        }
    }
    panic!(
        "drive_to_awaiting: burst did not stabilise within drain iterations; last_out={last_out:?}"
    );
}

#[test]
fn fire_cycle_terminates_in_one_run_for_idempotent_command() {
    // Subtree-root Sub on /src; baseline = empty. FsEvent → Standard burst → stable verdict over
    // `a.rs`, which the baseline lacks → Awaiting (one Effect). The command writes nothing the watch
    // hears, so its completion ends the burst with no read → Idle, baseline == view. A fresh FsEvent
    // over the same tree must NOT re-fire: its view equals the baseline the run's end moved.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (_sub, profile, seed_done) =
        attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);

    // Standard burst → Awaiting.
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    assert_eq!(stable_out.effects().len(), 1, "one Effect emitted at stable verdict");
    let effect = &stable_out.effects()[0];
    let phase = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), _) => &burst.phase,
        _ => panic!("expected Active(Awaiting)"),
    };
    assert!(matches!(phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1));

    // The run left nothing to read: its last completion ends the burst, and no rebase is sent.
    let done = engine.step(
        Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)),
        seed_done + Duration::from_millis(20),
    );
    assert!(done.probe_ops().is_empty(), "the idempotent command's run takes no read");
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's run ends at Idle (empty residual ⇒ no restart)",
    );
    assert!(matches!(engine.profiles().get(profile).unwrap().baseline(), Baseline::Snapshot(_)));

    // Fresh FsEvent over the same tree → a Standard burst starts and concludes on its baseline: no
    // Effect.
    let later_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(40),
    );
    assert!(
        later_out.effects().is_empty(),
        "a view equal to its baseline does not re-fire — fire-cycle terminated cleanly",
    );
    // Burst returned to Idle directly (no Awaiting because count==0).
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
}

#[test]
fn fire_cycle_absorbs_descendant_event_during_awaiting() {
    // Drive to Awaiting; inject an FsEvent at a covered descendant; assert EventAbsorbedByRun; assert
    // phase still Awaiting and outstanding unchanged.
    //
    // The Sub uses a `CONTENT` events mask so the descendant content change passes the class filter
    // (which sits BEFORE drive_burst's absorb path). With the EMPTY default mask the event would
    // drop as `EventClassDropped` and never reach the run.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let child = engine
        .tree_mut()
        .ensure_child(resource, "child", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(child, ResourceKind::Dir);
    let now = Instant::now();
    let snapshot_with_child = dir_snapshot_nested(&[("child", covered_at(7, &[]))]);
    let (_sub, profile, seed_done) = attach_and_complete_seed_with(
        &mut engine,
        SubAttachRequest {
            events: ClassSet::CONTENT,
            ..anchor_request("test", SubAttachAnchor::Resource(resource))
        },
        &snapshot_with_child,
        now,
    );

    // Confirm the child has watch_demand > 0 (Seed reconciler bumped it).
    assert!(
        engine.tree().get(child).unwrap().watch_demand() > 0,
        "Seed reconciler watched the descendant Dir",
    );

    // Drive to Awaiting over `a.rs`, which the baseline lacks → stable.
    let changed =
        dir_snapshot_nested(&[("child", covered_at(7, &[])), ("a.rs", leaf(EntryKind::File, 1))]);
    let _ = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let phase_before = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), _) => format!("{:?}", burst.phase),
        _ => panic!("expected Active(Awaiting)"),
    };
    assert!(phase_before.contains("Awaiting"));

    // Inject FsEvent at the covered descendant. The descendant has a watch_demand bumped via the
    // Seed's reconcile, so the event isn't dropped as "unwatched".
    let descendant_event_out = engine.step(
        Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) },
        seed_done + Duration::from_millis(50),
    );
    assert!(
        descendant_event_out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::EventAbsorbedByRun { profile: p, resource: r, .. }
                if *p == profile && *r == child,
        )),
        "descendant FsEvent absorbed during Awaiting; got diagnostics: {:?}",
        descendant_event_out.diagnostics,
    );
    assert!(descendant_event_out.probe_ops().is_empty(), "no probe emitted for absorbed event");

    // Phase is unchanged, and the run holds what it absorbed: the descendant's own path.
    let burst =
        engine.profiles().get(profile).unwrap().post_fire_burst().expect("still past its fire");
    assert_eq!(format!("{:?}", burst.phase), phase_before, "phase unchanged after absorb");
    let child_path = engine.tree().path_of(child).expect("the descendant resolves");
    assert!(
        matches!(&burst.absorbed, PathScope::Paths(absorbed) if absorbed.iter().eq([&child_path])),
        "the run absorbed the descendant's chain; got {:?}",
        burst.absorbed,
    );
}

#[test]
fn fire_cycle_post_rebase_residual_restarts_debounced_burst() {
    // Drive a Standard burst through its run. An FsEvent said while the rebase reads (after the
    // command's exit) is nothing the command wrote: the burst the rebase restarts is told it, its
    // window opening at the event. The restart is a typed PostFire→PreFire move that preserves the
    // watched anchor — no refcount edge changes (no Unwatch/re-Watch flicker).
    //
    // CONTENT events mask: descendants must pass the class filter to reach drive_burst.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let child = engine
        .tree_mut()
        .ensure_child(resource, "child", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(child, ResourceKind::Dir);
    let now = Instant::now();
    let snapshot = dir_snapshot_nested(&[("child", covered_at(7, &[]))]);
    let (_sub, profile, seed_done) = attach_and_complete_seed_with(
        &mut engine,
        SubAttachRequest {
            events: ClassSet::CONTENT,
            ..anchor_request("test", SubAttachAnchor::Resource(resource))
        },
        &snapshot,
        now,
    );
    let changed =
        dir_snapshot_nested(&[("child", covered_at(7, &[])), ("a.rs", leaf(EntryKind::File, 1))]);

    // Drive to Awaiting (a Standard burst — the FsEvent path) over `a.rs`, which the baseline lacks.
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let effect = &stable_out.effects()[0];

    // EffectComplete::Ok goes probe-first: Awaiting → Rebasing directly, the WholeSubtree probe
    // already in flight in this step's output, sent at the completion.
    let rebasing_at = seed_done + Duration::from_millis(20);
    let rearm_out = engine
        .step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)), rebasing_at);
    match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), BurstFinish::ReturnToIdle) => assert!(
            matches!(burst.phase, PostFirePhase::Rebasing { sent, .. } if sent == rebasing_at),
            "EffectComplete::Ok must go probe-first to Rebasing, sent at the completion; got {:?}",
            burst.phase,
        ),
        other => panic!("EffectComplete::Ok must go probe-first to Rebasing; got {other:?}"),
    }
    let rebase_correlation = first_probe_correlation(&rearm_out)
        .expect("EffectComplete drives Awaiting → Rebasing with the rebase probe in flight");

    // FsEvent during the Rebasing round-trip: the burst the rebase restarts is told it, and nothing
    // says it was absorbed — the run is over.
    let said_at = rebasing_at + Duration::from_millis(2);
    let said_out = engine.step(
        Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) },
        said_at,
    );
    assert!(
        !said_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::EventAbsorbedByRun { .. })),
        "an event after the exit is not the run's",
    );

    // The anchor's kernel watch taken at start_standard_burst is held through the loop (the surviving
    // refcount).
    let watch_before = engine.tree().get(resource).unwrap().watch_demand();
    assert_eq!(watch_before, 1, "anchor watched for the in-flight burst");

    // Authoritative response; a residual that holds something ⇒ restart, NOT Idle.
    let t_restart = rebasing_at + Duration::from_millis(5);
    let restart_out = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation: rebase_correlation,
            outcome: proven(changed),
        }),
        t_restart,
    );

    // A fresh debounced Standard burst is armed, told the residual — what its closing read reads
    // and roots at. ReturnToIdle is preserved across the typed move.
    let child_path = Arc::clone(engine.tree().get(child).unwrap().path());
    match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
            if matches!(burst.phase, PreFirePhase::Batching { .. })
                && matches!(burst.deadline, Deadline::Armed(_)) =>
        {
            assert_eq!(
                burst.named.chains().iter().collect::<Vec<_>>(),
                [&child_path],
                "the restarted burst is told the residual alone: its closing read's one chain",
            );
            assert_eq!(
                burst.opened,
                Some(WindowOpening {
                    at: said_at,
                    by: WindowTrigger::Event,
                    path: Some(child_path)
                }),
                "its window opens where and when the event said it, not at the rebase's answer",
            );
        }
        other => panic!("expected a restarted Batching burst, got {other:?}"),
    }

    // No immediate re-probe — the restart re-enters the settle debounce, so it cannot livelock.
    assert!(
        probe_requests(&restart_out).next().is_none(),
        "restart re-enters Batching, emits no probe",
    );

    // The kernel watch did NOT flicker: the typed PostFire→PreFire move never finished the burst,
    // so the watch is still held (not released-then-reacquired) — no refcount edge changes.
    assert_eq!(
        engine.tree().get(resource).unwrap().watch_demand(),
        watch_before,
        "anchor watch held across the restart, no finish-then-start flicker",
    );
}

#[test]
fn fire_cycle_anchor_gone_while_its_command_runs_is_lost_at_its_rebase() {
    // Drive to Awaiting; the anchor's terminal event is the run's: the burst awaits its run, whose
    // completion sends the rebase, and the rebase that finds nothing at the anchor loses it — the
    // root anchor parks (no recovery parent), the baseline the run's end left kept across the loss.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (_sub, profile, seed_done) =
        attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let effect = &stable_out.effects()[0];

    let departed = engine.step(
        Input::FsEvent { resource, event: FsEvent::Gone(Departure::Removed) },
        seed_done + Duration::from_millis(15),
    );
    assert!(
        departed.diagnostics.contains(&Diagnostic::EventAbsorbedByRun {
            profile,
            resource,
            event: FsEvent::Gone(Departure::Removed),
        }),
        "the departure is the run's",
    );
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(ActiveBurst::PostFire(burst), BurstFinish::ReturnToIdle)
            if matches!(burst.phase, PostFirePhase::Awaiting(_)),
    ));

    let _ = engine.step(
        Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)),
        seed_done + Duration::from_millis(20),
    );
    let _ = answer_probe(
        &mut engine,
        profile,
        ProbeOutcome::Vanished,
        seed_done + Duration::from_millis(21),
    );
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Parked));
    assert_eq!(
        engine.profiles().get(profile).unwrap().baseline(),
        &Baseline::Snapshot(TreeSnapshot::Dir(changed)),
        "the baseline the run's end left is kept across the loss",
    );
}

#[test]
fn fire_cycle_anchor_loss_during_rebasing_cancels_probe() {
    // Drive to Rebasing; inject anchor terminal event; cancel_pending_probe emits ProbeOp::Cancel;
    // the burst finishes and the root anchor parks (no recovery parent).
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (_sub, profile, seed_done) =
        attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let effect = &stable_out.effects()[0];

    // The command wrote its tree, so its completion sends the rebase: its probe is in flight.
    let rebasing_at = seed_done + Duration::from_millis(20);
    let _ = complete_effect_to_rebasing(&mut engine, effect, rebasing_at);
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(ActiveBurst::PostFire(burst), BurstFinish::ReturnToIdle)
            if matches!(burst.phase, PostFirePhase::Rebasing { .. }),
    ));

    // Anchor terminal event during Rebasing.
    let lost_out = engine.step(
        Input::FsEvent { resource, event: FsEvent::Gone(Departure::Removed) },
        rebasing_at + Duration::from_millis(1),
    );
    // Probe Cancel emitted (Rebasing's probe in flight).
    let cancels = lost_out
        .probe_ops()
        .iter()
        .filter(|op| matches!(op, ProbeOp::Cancel { owner } if *owner == profile))
        .count();
    assert_eq!(cancels, 1, "Rebasing probe cancelled on anchor loss");
    // Root anchor — no recovery parent, so the loss wrapper's fallback parks.
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Parked));
}

#[test]
fn fire_cycle_earlier_runs_completion_across_a_park_leaves_next_run_awaiting() {
    // Run 1's anchor watch is refused while its command runs: the Profile parks, which ends the
    // burst, and the pool still owes run 1's completion. A change at the parent recovers the anchor,
    // and its Seed fires run 2 on the same key. Run 1's completion then names an Effect run 2 did
    // not emit: it counts for nothing, and run 2 waits for its own.
    let mut engine = Engine::new();
    let parent = anchor_dir(&mut engine, "var");
    let resource =
        engine.tree_mut().ensure_child(parent, "w", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let now = Instant::now();
    let tree = |size| sized_file_snapshot("big.bin", EntryKind::File, 1, size);
    let (sub, profile, seed_done) = attach_and_complete_seed(&mut engine, resource, &tree(1), now);

    let run_1 = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &tree(2),
        seed_done + Duration::from_millis(10),
    );
    assert_eq!(run_1.effects().len(), 1, "run 1 is one Effect");
    // Past the instant `drive_to_awaiting` fired at, whose reads take at most eight rounds.
    let parked_at = seed_done + SETTLE * 40;
    let _ = engine.step(refused(resource, PRESSURE), parked_at);
    let parked = engine.profiles().get(profile).unwrap();
    assert!(matches!(parked.state(), ProfileState::Parked), "the refused anchor parks mid-run");
    assert_eq!(
        parked.baseline(),
        &Baseline::Snapshot(TreeSnapshot::Dir(tree(1))),
        "the park leaves the baseline where the run found it",
    );

    let recovered_at = parked_at + Duration::from_millis(1);
    let _ = engine.step(
        Input::FsEvent { resource: parent, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        recovered_at,
    );
    let _ =
        answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), recovered_at);
    let Verify { out: run_2, at: fired_at } =
        conclude_with(&mut engine, profile, || proven(tree(3)), recovered_at);
    assert_eq!(run_2.effects().len(), 1, "the recovered anchor fires run 2");
    let (earlier, own) = (&run_1.effects()[0], &run_2.effects()[0]);
    assert_eq!(earlier.key(), own.key(), "both runs fire on one key");

    let late = engine.step(
        Input::EffectComplete(EffectCompletion::new(earlier, EffectOutcome::Ok)),
        fired_at + Duration::from_millis(1),
    );
    assert!(
        matches!(
            engine.profiles().get(profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PostFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PostFirePhase::Awaiting(_))
        ),
        "run 2 still awaits its own Effect",
    );
    assert!(
        late.diagnostics.contains(&Diagnostic::EffectCompleteUnawaited {
            sub: SubRef { id: sub, name: "test".into(), minted_by: None },
            profile,
            correlation: earlier.correlation,
            outcome: EffectOutcome::Ok,
        }),
        "the earlier run's completion is narrated, naming its Effect",
    );

    let _ = engine.step(
        Input::EffectComplete(EffectCompletion::new(own, EffectOutcome::Ok)),
        fired_at + Duration::from_millis(2),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "run 2's own completion ends it",
    );
}

#[test]
fn fire_cycle_fresh_seed_skips_awaiting() {
    // A fresh attach with NO FsEvents injected: its first read is the baseline, so the Seed pins
    // and finishes to Idle on that one read, with no Awaiting tail.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let (_, profile, out) = attach_returning(
        &mut engine,
        "test",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    assert!(
        probe_requests(&out).next().is_some(),
        "a Seed reads at its birth: the attach emits its probe",
    );

    let snapshot = dir_snapshot(&[]);
    // The cold Seed burst pins on the first Authoritative read, which is its baseline, and finishes
    // to Idle without a post-fire Awaiting tail.
    let response_out = answer_probe(&mut engine, profile, proven(Arc::clone(&snapshot)), now);
    assert!(response_out.effects().is_empty(), "a fresh Seed's first read pins: no Effect");
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
    assert!(
        engine.subs().at(profile).iter().all(|&sub| engine
            .subs()
            .get(sub)
            .and_then(Sub::fire_history)
            .is_none_or(|h| h.fire_count == 0)),
        "fresh Seed leaves all Subs unfired",
    );
}

/// A per-file run of two files is one line counting both, and counts their completions alike, a
/// failure first, then routes on at its last: and the Sub keeps how its run ended there — two
/// commands, one failed, as it ended — and not at the failure.
#[test]
fn fire_cycle_mixed_ok_failed_decrements_uniformly() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();

    // Per-stable-file requires CONTENT in the events mask.
    let request = SubAttachRequest {
        events: ClassSet::CONTENT,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(empty_program(), EffectScope::PerStableFile),
        },
        ..anchor_request("fmt", SubAttachAnchor::Resource(resource))
    };
    let (sub, profile, seed_done) =
        attach_and_complete_seed_with(&mut engine, request, &dir_snapshot(&[]), now);
    let last_run = |e: &Engine| e.subs().get(sub).and_then(Sub::fire_history)?.last_run;

    // Standard burst with two files in the response.
    let snapshot_with_files =
        dir_snapshot(&[("a.txt", EntryKind::File, 1), ("b.txt", EntryKind::File, 2)]);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &snapshot_with_files,
        seed_done + Duration::from_millis(10),
    );
    assert_eq!(stable_out.effects().len(), 2, "two PerStableFile Effects emitted");
    let counted = stable_out.diagnostics.iter().find_map(|d| match d {
        Diagnostic::SubFired { count, .. } => Some(count.get()),
        _ => None,
    });
    assert_eq!(counted, Some(2), "the fire's line counts both files");
    let phase = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), _) => &burst.phase,
        _ => panic!(),
    };
    assert!(matches!(phase, PostFirePhase::Awaiting(run) if run.outstanding() == 2));
    let effect_a = &stable_out.effects()[0];
    let effect_b = &stable_out.effects()[1];

    // First completion: Failed → outstanding=1, the run's end not yet the Sub's.
    let failed = Termination::Exit { code: 1 };
    let first_out = engine.step(
        Input::EffectComplete(EffectCompletion::new(effect_a, EffectOutcome::Failed(failed))),
        seed_done + Duration::from_millis(20),
    );
    assert!(
        !first_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::RunFailed { .. })),
        "a failure is said with its run's end, not before",
    );
    let phase = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), _) => &burst.phase,
        _ => panic!(),
    };
    assert!(matches!(phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1));
    assert_eq!(last_run(&engine), None, "a run ends at its last completion, not at a failure");

    // Second completion: Ok → outstanding=0 → LastReached. The last completion goes probe-first to
    // Rebasing directly (the Ok outcome decrements the counter uniformly, as the failure did), with
    // the rebase probe already in flight in this step's output.
    let second_complete_at = seed_done + Duration::from_millis(30);
    let rebase_out = engine.step(
        Input::EffectComplete(EffectCompletion::new(effect_b, EffectOutcome::Ok)),
        second_complete_at,
    );
    let failures = Failures { count: NonZeroU32::MIN, last: failed };
    let commands = NonZeroU32::new(2).expect("two files");
    let end = RunEnd { commands, failures: Some(failures) };
    assert_eq!(last_run(&engine), Some((second_complete_at, end)));
    let lines: Vec<&Diagnostic> = rebase_out
        .diagnostics
        .iter()
        .filter(|d| matches!(d, Diagnostic::RunFailed { .. }))
        .collect();
    let fmt = SubRef { id: sub, name: "fmt".into(), minted_by: None };
    let line = Diagnostic::RunFailed { sub: fmt, profile, commands, failures };
    assert_eq!(lines, [&line], "one line for the run, whose last command exited Ok");
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(ActiveBurst::PostFire(burst), BurstFinish::ReturnToIdle)
            if matches!(burst.phase, PostFirePhase::Rebasing { .. }),
    ));
    assert!(
        probe_requests(&rebase_out).next().is_some(),
        "rebase probe emitted probe-first on the last EffectComplete"
    );
    let _ = engine.cancel_all_probes();
}

/// Two watches of one tree each hold their share of its run: the first share to end is its Sub's to
/// keep while the other's command still runs, and the run's last completion ends the other's.
#[test]
fn fire_cycle_two_subs_each_end_their_share_of_one_run() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let (a, profile) = attach(
        &mut engine,
        "a",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let (b, profile_b) = attach(
        &mut engine,
        "b",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    assert_eq!(profile_b, profile, "both watches share one Profile");
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let fired = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let [effect_a, effect_b] = [a, b].map(|sub| {
        fired.effects().iter().find(|effect| effect.sub == sub).expect("each watch is handed one")
    });
    let last_run = |e: &Engine, sub| e.subs().get(sub).and_then(Sub::fire_history)?.last_run;

    let first_at = seed_done + Duration::from_millis(20);
    let ended = EffectOutcome::Failed(Termination::Exit { code: 3 });
    let first =
        engine.step(Input::EffectComplete(EffectCompletion::new(effect_a, ended)), first_at);
    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 3 } };
    let end_a = RunEnd { commands: NonZeroU32::MIN, failures: Some(failures) };
    let ref_a = SubRef { id: a, name: "a".into(), minted_by: None };
    let line = Diagnostic::RunFailed { sub: ref_a, profile, commands: NonZeroU32::MIN, failures };
    assert_eq!(first.diagnostics[..], [line], "a's run is said while b's command runs");
    assert_eq!(last_run(&engine, a), Some((first_at, end_a)), "a's share ended at its own command");
    assert_eq!(last_run(&engine, b), None, "b's command still runs");
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(ActiveBurst::PostFire(burst), _)
            if matches!(&burst.phase, PostFirePhase::Awaiting(run) if run.outstanding() == 1),
    ));

    let last_at = first_at + Duration::from_millis(10);
    let last = engine
        .step(Input::EffectComplete(EffectCompletion::new(effect_b, EffectOutcome::Ok)), last_at);
    assert!(
        !last.diagnostics.iter().any(|d| matches!(d, Diagnostic::RunFailed { .. })),
        "b's commands all exited Ok: its run says nothing",
    );
    let end_b = RunEnd { commands: NonZeroU32::MIN, failures: None };
    assert_eq!(last_run(&engine, b), Some((last_at, end_b)));
    assert_eq!(last_run(&engine, a), Some((first_at, end_a)), "the run's end leaves a's as it was");
    let _ = engine.cancel_all_probes();
}

#[test]
fn fire_cycle_reap_pending_during_awaiting_reaps_at_its_last_completion() {
    // Drive to Awaiting; detach the only Sub → reap_pending=true, phase still Awaiting. Inject its
    // EffectComplete, the command stopped → last completion (LastReached) + BurstFinish::Reap →
    // finish_burst_to_idle → reap_profile (deferred). Profile gone from registry; the run's line
    // names the detached watch, then ProfileReaped(DeferredFromBurst).
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (sub, profile, seed_done) = attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let effect = &stable_out.effects()[0];

    // Detach the only Sub. Profile is Active(Awaiting) → reap_pending=true.
    let _detach_out = engine.step(Input::DetachSub(sub), seed_done + Duration::from_millis(15));
    assert!(
        matches!(
            engine.profiles().get(profile).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. })
        ),
        "reap_pending set on Active profile detach",
    );
    // The command writes its tree, so the run leaves something to read: a zombie's last completion
    // finishes all the same, and sends no rebase.
    let _ = engine.step(
        Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        seed_done + Duration::from_millis(16),
    );

    // EffectComplete, stopped → LastReached + BurstFinish::Reap → finish_burst_to_idle → reap.
    let stopped = EffectOutcome::Failed(Termination::Stopped);
    let reap_out = engine.step(
        Input::EffectComplete(EffectCompletion::new(effect, stopped)),
        seed_done + Duration::from_millis(20),
    );
    let ends: Vec<&Diagnostic> = reap_out
        .diagnostics
        .iter()
        .filter(|d| matches!(d, Diagnostic::RunFailed { .. } | Diagnostic::ProfileReaped { .. }))
        .collect();
    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Stopped };
    assert_eq!(
        ends,
        [
            &Diagnostic::RunFailed {
                sub: SubRef { id: sub, name: "test".into(), minted_by: None },
                profile,
                commands: NonZeroU32::MIN,
                failures,
            },
            &Diagnostic::ProfileReaped {
                profile,
                via: specter_core::ReapTrigger::DeferredFromBurst,
            },
        ],
        "the run's line names the watch the registry no longer holds, before the reap",
    );
    assert!(reap_out.probe_ops().is_empty(), "no rebase is sent for a zombie");
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped from registry");
}

#[test]
fn fire_cycle_zombie_rebase_unread_reaps_its_profile() {
    // A burst whose last Sub detached mid-tail (`BurstFinish::Reap`) ends at its rebase's answer as
    // any burst does, and is reaped there, though something was said while it read: an unread answer
    // parks, and the park dies with the Profile. No burst restarts, no probe follows, and no timer
    // wakes it.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (sub, profile, seed_done) = attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);

    // Standard fire → Awaiting → EffectComplete::Ok → Rebasing (probe in flight).
    let t_fire = seed_done + Duration::from_millis(10);
    let stable_out = drive_to_awaiting(&mut engine, profile, resource, &changed, t_fire);
    let effect = &stable_out.effects()[0];
    let t_rebase = t_fire + SETTLE * 8;
    let _ = complete_effect_to_rebasing(&mut engine, effect, t_rebase);
    let correlation = engine.pending_probe_for(profile).expect("rebase probe in flight");

    // The last Sub detaches while the rebase reads — the burst is now a zombie.
    let t1 = t_rebase + Duration::from_millis(1);
    let _ = engine.step(Input::DetachSub(sub), t1);
    assert!(
        matches!(
            engine.profiles().get(profile).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. })
        ),
        "last-Sub detach mid-burst defers the reap to burst end",
    );
    let _ = engine.step(
        Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        t1 + Duration::from_millis(1),
    );

    let unread: Arc<std::path::Path> = Arc::from(std::path::Path::new("/src/opaque"));
    let end_out = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: Arc::clone(&changed),
                authority: ProofAuthority::certify(BTreeSet::from([unread])),
            },
        }),
        t1 + Duration::from_millis(2),
    );
    assert!(end_out.probe_ops().is_empty(), "the zombie's end emits no further probe");
    assert!(
        engine.profiles().get(profile).is_none(),
        "the zombie burst ended and the Profile reaped"
    );
    let _ = drain_due(&mut engine, t1 + Duration::from_hours(1));
    assert!(
        engine.profiles().get(profile).is_none(),
        "an hour of timer drains produces nothing further"
    );
}

#[test]
fn fire_cycle_burst_deadline_during_awaiting_dropped_silently() {
    // The pre-fire BurstDeadline timer scheduled at start_standard_burst remains in the heap when
    // the burst transitions to Awaiting. Once the burst is post-fire, is_timer_referenced filters
    // BurstDeadline out of Awaiting — pop_expired drops the stale entry without dispatching
    // on_burst_deadline_expired (which would otherwise try to re-emit a probe).
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let snapshot = dir_snapshot(&[]);
    let (_sub, profile, seed_done) =
        attach_and_complete_seed(&mut engine, resource, &snapshot, now);
    let changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let _ = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let pending_probe_before = engine.pending_probe_for(profile);

    // Advance past max_settle, the BurstDeadline's instant.
    let post_burst_deadline = seed_done + Duration::from_millis(10) + MAX_SETTLE * 2;
    let mut combined = StepOutput::default();
    while let Some(entry) = engine.pop_expired(post_burst_deadline) {
        let timer_out = engine.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            post_burst_deadline,
        );
        let (_, probe_ops, _, _) = timer_out.into_parts();
        for op in probe_ops.into_values() {
            combined.push_probe_op(op);
        }
    }
    // No probe emitted: the stale BurstDeadline is filtered out, and Awaiting holds no timer.
    assert!(
        combined.probe_ops().is_empty(),
        "stale BurstDeadline in Awaiting does not emit a probe",
    );
    // Phase still Awaiting.
    let phase = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PostFire(burst), _) => &burst.phase,
        _ => panic!(),
    };
    assert!(matches!(phase, PostFirePhase::Awaiting(_)));
    assert_eq!(engine.pending_probe_for(profile), pending_probe_before, "no probe minted");
}

#[test]
fn fire_cycle_concurrent_user_edit_during_awaiting_folds_into_baseline() {
    // Concurrent user edit during Awaiting on a covered descendant: absorbed by the run. The rebase
    // reads what the run absorbed, the post-edit state; the user's edit folds into the new baseline;
    // it does not fire its own Effect (a stated loss of fidelity).
    //
    // CONTENT events mask so the content change passes the class filter.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let child = engine
        .tree_mut()
        .ensure_child(resource, "child", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(child, ResourceKind::Dir);
    let now = Instant::now();
    let initial_snapshot = dir_snapshot_nested(&[("child", covered_at(7, &[]))]);
    let (_sub, profile, seed_done) = attach_and_complete_seed_with(
        &mut engine,
        SubAttachRequest {
            events: ClassSet::CONTENT,
            ..anchor_request("test", SubAttachAnchor::Resource(resource))
        },
        &initial_snapshot,
        now,
    );

    let changed =
        dir_snapshot_nested(&[("child", covered_at(7, &[])), ("a.rs", leaf(EntryKind::File, 1))]);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &changed,
        seed_done + Duration::from_millis(10),
    );
    let effect = &stable_out.effects()[0];

    // User edits the child (concurrent with the in-flight Effect). The event is the run's, noted
    // nowhere.
    engine.step(
        Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) },
        seed_done + Duration::from_millis(15),
    );
    // Effect completes — probe-first: Awaiting → Rebasing directly. The WholeSubtree rebase walk
    // re-observes the edit via the post-edit response below.
    let _ = complete_effect_to_rebasing(&mut engine, effect, seed_done + Duration::from_millis(20));

    // The rebase read carries the post-edit snapshot (the user's edit changed the directory; the
    // post-command tree is now quiescent at that state). The rebase settles on it and the post-rebase
    // baseline reflects the new state.
    let snapshot_after_edit = dir_snapshot_nested(&[
        ("child", covered_at(7, &[])),
        ("a.rs", leaf(EntryKind::File, 1)),
        ("user_edit.txt", leaf(EntryKind::File, 99)),
    ]);
    let finish = answer_probe(
        &mut engine,
        profile,
        proven(snapshot_after_edit),
        seed_done + Duration::from_millis(30),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's rebase ends at Idle (empty residual ⇒ no restart)",
    );
    // No second Effect — the rebase path never emits; the user's edit folded into baseline silently.
    assert!(
        finish.effects().is_empty(),
        "loss of fidelity: a user edit during the run does not fire its own Effect",
    );
    // baseline reflects the post-edit tree.
    let Baseline::Snapshot(baseline) = engine.profiles().get(profile).unwrap().baseline() else {
        panic!("expected a baseline");
    };
    match baseline {
        TreeSnapshot::Dir(listing) => {
            assert!(
                listing.entries().contains_key("user_edit.txt"),
                "baseline includes the user's edit",
            );
        }
        TreeSnapshot::File(_) => panic!("expected Dir baseline"),
    }
}

#[test]
fn fire_cycle_standard_post_rebase_phantom_does_not_refire_for_non_idempotent_command() {
    // A non-idempotent command rewrites the watched tree mid-burst. The post-fire rebase sets
    // baseline := view := the post-Effect tree. The next Standard burst probes that same post-Effect
    // tree, a view equal to its baseline, so the phantom concludes without a run — no second Effect
    // for the same intent.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();

    let seeded = dir_snapshot(&[]);
    let pre_emit = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let post_effect =
        dir_snapshot(&[("a.rs", EntryKind::File, 1), ("post.rs", EntryKind::File, 42)]);
    assert_ne!(
        pre_emit.dir_hash(),
        post_effect.dir_hash(),
        "test sanity: pre/post-Effect hashes differ",
    );

    let (_sub, profile, seed_done) = attach_and_complete_seed(&mut engine, resource, &seeded, now);
    let suppressed = |e: &Engine| e.profiles().get(profile).unwrap().suppressed_count();
    assert_eq!(suppressed(&engine), 0, "the first read's pin: nothing asked it for quiet");

    // Burst 1 — verify response = pre_emit, which the seed's baseline lacks `a.rs` of. The Standard
    // verify folds to `Stable` and fires one Effect.
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &pre_emit,
        seed_done + Duration::from_millis(10),
    );
    assert_eq!(stable_out.effects().len(), 1, "burst 1 fires one Effect");
    let effect = &stable_out.effects()[0];

    // EffectComplete::Ok goes probe-first: Awaiting → Rebasing directly, rebase probe already in
    // flight (answered below).
    let _ = complete_effect_to_rebasing(&mut engine, effect, seed_done + Duration::from_millis(20));

    // The rebase read = post_effect (non-idempotent — the command rewrote the tree, which is now
    // quiescent at the post-Effect state). The rebase reads the anchor's listing the run's change
    // named: dispatch_rebase_read rebases baseline := post_effect.
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(Arc::clone(&post_effect)),
        seed_done + Duration::from_millis(30),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's rebase ends at Idle (empty residual ⇒ no restart)",
    );

    // Post-rebase: baseline := view (= post_effect).
    let live = engine.profiles().get(profile).unwrap();
    assert!(matches!(live.state(), ProfileState::Idle));
    let Baseline::Snapshot(baseline) = live.baseline() else {
        panic!("expected a baseline");
    };
    assert_eq!(
        baseline.hash(),
        post_effect.dir_hash(),
        "rebase aligned baseline with the post-Effect tree",
    );

    // Burst 2 — phantom event. The verify probe responds with post_effect (the tree the user actually
    // has now), a view equal to its baseline, so the phantom concludes without a run.
    let phantom_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &post_effect,
        seed_done + Duration::from_millis(40),
    );
    assert!(
        phantom_out.effects().is_empty(),
        "a post-rebase phantom does not re-fire for a non-idempotent command",
    );
    // Burst returned to Idle (no Awaiting because count==0).
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
    assert_eq!(
        suppressed(&engine),
        1,
        "a burst an event woke, settled on the baseline, is counted"
    );
}

/// A per-file watch whose change holds no file — a deletion — runs nothing, and its view is the
/// baseline the next change is measured against.
#[test]
fn fire_cycle_per_file_change_holding_no_file_pins_its_view() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();
    let request = SubAttachRequest {
        events: ClassSet::CONTENT,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(empty_program(), EffectScope::PerStableFile),
        },
        ..anchor_request("fmt", SubAttachAnchor::Resource(resource))
    };
    let seeded = dir_snapshot(&[("x", EntryKind::File, 1)]);
    let (_sub, profile, seed_done) =
        attach_and_complete_seed_with(&mut engine, request, &seeded, now);

    let gone = dir_snapshot(&[]);
    let out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &gone,
        seed_done + Duration::from_millis(10),
    );
    assert!(out.effects().is_empty(), "a deletion hands a per-file Sub no file");
    assert_eq!(
        engine.profiles().get(profile).unwrap().baseline(),
        &Baseline::Snapshot(TreeSnapshot::Dir(gone)),
        "the view is the baseline",
    );
}

#[test]
fn fire_cycle_per_file_suppresses_post_rebase_phantom_for_non_idempotent_format() {
    // PerFile mirror of the Subtree test. A formatter-style non-idempotent command rewrites foo.rs's
    // content **in place** (same inode, different leaf-hash inputs — `size` here, the same shape as
    // a real formatter's `mtime`/`size` change). The slot survives `graft` (same inode/device →
    // identity match). Post-rebase the baseline carries the post-Effect leaf hash, so a phantom event
    // at the same file diffs empty against the rebased baseline — no re-fire.
    //
    // `sized_file_snapshot` builds a `foo.rs` LeafEntry with an explicit `size` so post-rebase
    // carries a different leaf hash for the same `inode` (the canonical `dir_snapshot` bakes `size =
    // 0`).
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();

    // PerStableFile Sub on the anchor; CONTENT events so per-leaf FDs are issued. Seed baseline
    // empty.
    let request = SubAttachRequest {
        events: ClassSet::CONTENT,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(empty_program(), EffectScope::PerStableFile),
        },
        ..anchor_request("fmt", SubAttachAnchor::Resource(resource))
    };
    let (_sub, profile, seed_done) =
        attach_and_complete_seed_with(&mut engine, request, &dir_snapshot(&[]), now);

    // Burst 1 — verify response = pre_emit (foo.rs at inode 42, size 0). The Seed → Standard diff
    // (created foo.rs) drives one PerFile Effect.
    let pre_emit = sized_file_snapshot("foo.rs", EntryKind::File, 42, 0);
    let stable_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &pre_emit,
        seed_done + Duration::from_millis(10),
    );
    assert_eq!(stable_out.effects().len(), 1, "one PerFile Effect for foo.rs");
    let effect_key = stable_out.effects()[0].key();
    assert!(matches!(effect_key, EffectKey::PerFile { .. }), "expected PerFile key for foo.rs");

    // EffectComplete::Ok goes probe-first: Awaiting → Rebasing directly, minting the WholeSubtree
    // rebase probe in this step's output.
    let effect_complete_at = seed_done + Duration::from_millis(20);
    let rebase_out = engine.step(
        Input::EffectComplete(EffectCompletion::new(&stable_out.effects()[0], EffectOutcome::Ok)),
        effect_complete_at,
    );
    let rebase_correlation = first_probe_correlation(&rebase_out)
        .expect("EffectComplete drives Awaiting → Rebasing with the rebase probe in flight");

    // Rebase response: foo.rs at the **same inode 42** (in-place formatter rewrite, slot identity
    // preserved) but `size = 1` — changes the leaf hash without triggering a delete/create cycle.
    let post_effect = sized_file_snapshot("foo.rs", EntryKind::File, 42, 1);
    engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation: rebase_correlation,
            outcome: proven(post_effect.clone()),
        }),
        effect_complete_at + Duration::from_millis(5),
    );

    // Burst 2 — phantom event. The verify probe responds with post_effect (foo.rs at inode 42, size
    // 1 — the "formatted" content). The diff is empty (baseline == response), so the per-file fire
    // finds no file to run on, and the burst returns to Idle without entering Awaiting.
    let phantom_out = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &post_effect,
        seed_done + Duration::from_millis(40),
    );
    assert!(phantom_out.effects().is_empty(), "an empty diff gives the phantom no file to run on");
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
}

/// `PerStableFile` contract regression: a `PerStableFile` Sub's Effect fires iff its file is in the
/// diff, re-fires on a *subsequent real change* to that file, and is deduped by **nothing but diff
/// membership**.
///
/// The load-bearing step is Burst 2: the Sub ran in Burst 1, yet a real `foo.rs` content change must
/// still fire a fresh `PerFile` Effect. A suppression gate keyed on the Sub having run makes Burst
/// 2 emit zero effects, and this test fail.
#[test]
fn fire_cycle_per_file_refires_on_real_change() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let now = Instant::now();

    // PerStableFile Sub on the anchor; CONTENT events so per-leaf FDs are issued. Seed baseline
    // empty.
    let request = SubAttachRequest {
        events: ClassSet::CONTENT,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(empty_program(), EffectScope::PerStableFile),
        },
        ..anchor_request("fmt", SubAttachAnchor::Resource(resource))
    };
    let (sub, profile, seed_done) =
        attach_and_complete_seed_with(&mut engine, request, &dir_snapshot(&[]), now);

    // Burst 1 — foo.rs created (inode 42, size 0). Seed → Standard diff (created foo.rs) drives
    // exactly one PerFile Effect.
    let snapshot1 = sized_file_snapshot("foo.rs", EntryKind::File, 42, 0);
    let out1 = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &snapshot1,
        seed_done + Duration::from_millis(10),
    );
    let per_file1: Vec<_> = out1
        .effects()
        .iter()
        .filter(|effect| matches!(effect.key(), EffectKey::PerFile { sub: s, .. } if s == sub))
        .collect();
    assert_eq!(per_file1.len(), 1, "Burst 1: PerFile Effect fires for the created foo.rs");
    let effect1 = per_file1[0];

    // EffectComplete::Ok goes probe-first to Rebasing. Idempotent command: rebase response leaves
    // foo.rs unchanged (inode 42, size 0). baseline := view carries foo.rs.
    let _ =
        complete_effect_to_rebasing(&mut engine, effect1, seed_done + Duration::from_millis(20));
    // The rebase read leaves foo.rs unchanged (inode 42, size 0) → Stable, baseline := view carries
    // foo.rs.
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(snapshot1),
        seed_done + Duration::from_millis(30),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "the idempotent command's rebase ends at Idle (empty residual ⇒ no restart)",
    );
    // Burst 2 — a *real* change: foo.rs rewritten in place (same inode 42, size 0 → 1). The diff
    // carries foo.rs as modified, so the PerFile Effect MUST re-fire: PerFile emission is gated by
    // diff membership alone.
    let snapshot2 = sized_file_snapshot("foo.rs", EntryKind::File, 42, 1);
    let out2 = drive_to_awaiting(
        &mut engine,
        profile,
        resource,
        &snapshot2,
        seed_done + Duration::from_millis(40),
    );
    let per_file2 = out2
        .effects()
        .iter()
        .filter(|effect| matches!(effect.key(), EffectKey::PerFile { sub: s, .. } if s == sub))
        .count();
    assert_eq!(
        per_file2, 1,
        "Burst 2: PerFile Effect RE-FIRES on a real foo.rs change; \
         PerFile is gated by diff membership alone",
    );
}

/// The user-reported scp regression, reduced to its Standard-burst shape. A structure-only Profile
/// attached to a Dir; scp creates the destination file (a `structure` change at the anchor) then
/// streams data into it across many settle windows, kernel-silent without being tree-quiescent: no
/// per-file FDs wired, no `CONTENT` subscription to catch `NOTE_WRITE`.
///
/// Every read that finds the file first seen or moved reopens the window: the first shows it for
/// the first time, the second shows it grown, which no event announced (`size = 10` → `size = 4096`)
/// — both fold to `Retry`; the third read (file stabilised) shows nothing new, closes `Stable`, and
/// the burst fires exactly once.
#[test]
fn scp_into_structure_only_does_not_fire_during_growing_file() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "dest");
    let now = Instant::now();
    let (_sub, profile) = attach_structure_only(&mut engine, resource, now);

    // Cold-Seed bypass: an empty-dir baseline pins on one Authoritative read (a first read is the
    // baseline ⇒ its answer is not sorted, even on a structure-only mask).
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Open the Standard burst — the `scp` create at the anchor.
    let burst_start = seed_done + Duration::from_millis(1);
    engine.step(
        Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        burst_start,
    );

    // Two settle-spaced still-moving reads (file growing in place): first seen, then grown with no
    // event; both fold to Retry. **No fire** — the regression-guarded contract.
    let snapshot1 = sized_file_snapshot("scp.bin", EntryKind::File, 21, 10);
    let snapshot2 = sized_file_snapshot("scp.bin", EntryKind::File, 21, 4096);
    assert_ne!(
        snapshot1.dir_hash(),
        snapshot2.dir_hash(),
        "the growing-leaf answers must differ so a read finds the file moved",
    );
    let mut at = burst_start;
    for read in [&snapshot1, &snapshot2] {
        at += SETTLE * 2;
        drain_due(&mut engine, at);
        let out = answer_probe(&mut engine, profile, proven(Arc::clone(read)), at);
        assert!(out.effects().is_empty(), "a read that finds the file still moving must NOT fire");
    }

    // Third read: the file is now stable. Nothing new ⇒ Stable ⇒ fire.
    at += SETTLE * 2;
    drain_due(&mut engine, at);
    let stable_out = answer_probe(&mut engine, profile, proven(Arc::clone(&snapshot2)), at);
    assert_eq!(
        stable_out.effects().len(),
        1,
        "the third read (nothing new) fires exactly one Effect",
    );
}
