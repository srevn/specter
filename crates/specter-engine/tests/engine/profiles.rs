//! Multi-Profile composition end-to-end. Two Profiles co-located on one Resource share `watch_demand`
//! via refcount aggregation. A `Draining` burst's release is exercised through the burst lifecycle:
//! a parent that stabilises while a covered descendant is mid-Standard-burst enters `Draining`, and
//! the `finish_burst_to_idle` sweep re-evaluates the fresh covered-descendant query for every
//! Draining Profile — releasing it, onto a timer already due that takes its reconfirm read, exactly
//! when no covered descendant holds it, robust under mid-burst topology moves (interpose / reap)
//! and across a restart from what a rebase leaves.

use specter_core::testkit::{dir_snapshot, proven};
use specter_core::{
    ActiveBurst, BurstFinish, ClassSet, EffectCompletion, EntryKind, FsEvent, Input, OverflowScope,
    PathScope, PostFirePhase, PreFirePhase, ProbeOutcome, ProbeRequest, ProbeResponse, ProfileId,
    ProfileState, ProofAuthority, ProofObligation, ResourceKind, ResourceRole, StepOutput,
    SubAttachAnchor, SubAttachRequest, SubtreeScan, TimerKind, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, SETTLE, anchor_request, answer_probe, attach,
    attach_returning, complete_effect_to_rebasing, conclude_with, drain_due, probe_requests,
    probes, seed_to_idle, settle_timer, verify,
};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Step `profile`'s resting timer at `at`, returning the step.
///
/// A Draining burst a descendant's finish released rests on a timer already due, and its pop takes
/// the reconfirm read. Stepped by its own id, so a sibling Profile's timers stay put.
fn step_reconfirm(engine: &mut Engine, profile: ProfileId, at: Instant) -> StepOutput {
    let timer = settle_timer(engine, profile);
    engine.step(Input::TimerExpired { profile, kind: TimerKind::Settle, id: timer }, at)
}

#[test]
fn two_profiles_one_resource_share_watch_demand() {
    // Two Profiles at the same anchor (different config_hash). After both attaches:
    // anchor.watch_demand == 2; only one Watch op was emitted (the 0→1 edge).
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);

    let scan_a = SubtreeScan::builder().build();
    let scan_b = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();

    let request_a = SubAttachRequest {
        scan: scan_a,
        ..anchor_request("build", SubAttachAnchor::Resource(resource))
    };
    let out_a = engine.step(Input::AttachSub(request_a), Instant::now());
    let watch_count_a =
        out_a.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    assert_eq!(watch_count_a, 1, "0→1 edge emits one Watch");

    let request_b = SubAttachRequest {
        scan: scan_b,
        ..anchor_request("lint", SubAttachAnchor::Resource(resource))
    };
    let out_b = engine.step(Input::AttachSub(request_b), Instant::now());
    let watch_count_b =
        out_b.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    assert_eq!(watch_count_b, 0, "1→2 edge emits no Watch");

    assert_eq!(engine.tree().get(resource).unwrap().watch_demand(), 2);
    let _ = engine.cancel_all_probes();
}

#[test]
fn parent_stays_gated_across_child_run_restart() {
    // A parent that stabilised while a covered child was mid-Standard-burst sits in `Draining`; its
    // exit is the fresh `coverage::has_holding_descendant` sweep run at every `finish_burst_to_idle`
    // — a query, not a cached counter. The parent must NOT reconfirm while the child cycles Verifying
    // → Awaiting → Rebasing → (residual restart) → Batching → Verifying: the child's burst never
    // stops holding it — the residual restart is an in-place PostFire→PreFire move, so there is no
    // finish-then-start flicker for the sweep to misread as a gap — and the parent reconfirms exactly
    // once, at the restarted burst's single `finish_burst_to_idle`.
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let foo =
        engine.tree_mut().ensure_child(src, "foo", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(foo, ResourceKind::Dir);
    let bar =
        engine.tree_mut().ensure_child(foo, "bar", ResourceRole::User).expect("test live parent");
    // A File leaf: the restarted burst's LCA of the residual `{bar}` is a leaf the listing holds,
    // so the restart re-probes the directory that lists it, the anchor `foo` — a deterministic stable
    // finish on its baseline.
    engine.tree_mut().set_kind(bar, ResourceKind::File);

    let scan = SubtreeScan::builder().build();
    let now = Instant::now();
    // The child's view of /src/foo carries `bar` so the engine covers it as a descendant — an FsEvent
    // there can then absorb. Its burst reads `baz` beside it, which the baseline lacks, and every
    // later child response reads that same tree, so the restarted burst concludes on its baseline.
    let child_snapshot = dir_snapshot(&[("bar", EntryKind::File, 9)]);
    let child_changed = dir_snapshot(&[("bar", EntryKind::File, 9), ("baz", EntryKind::File, 10)]);

    // Parent: recursive @ /src, `metadata` alone — its own anchor's change drives it, and the content
    // events below it do not (the test's later residual-absorb step drives only the child). No watch
    // speaks for its subtree, so every closing read reads it whole. Driven inline below.
    let (_, parent_profile) = attach(
        &mut engine,
        "parent",
        SubAttachAnchor::Resource(src),
        scan.clone(),
        ClassSet::METADATA,
        MAX_SETTLE,
        now,
    );
    // The parent's cold Seed pins on one Authoritative response — drive it to a settled `Idle`
    // baseline before the child attach so the child's Seed has a clean settle window.
    let parent_seed_done = seed_to_idle(&mut engine, parent_profile, &dir_snapshot(&[]), now);

    // Child: recursive @ /src/foo, CONTENT mask so a content change at /src/foo/bar reaches the
    // child's post-fire burst.
    let (_, child_profile) = attach(
        &mut engine,
        "child",
        SubAttachAnchor::Resource(foo),
        scan,
        ClassSet::CONTENT,
        MAX_SETTLE,
        now,
    );
    // Drive the child's cold Seed to Idle past the parent's consumed settle windows so the Standard
    // timeline below is quiet-window-clean.
    let child_seed_done =
        seed_to_idle(&mut engine, child_profile, &child_snapshot, parent_seed_done);

    // Child Standard burst FIRST (so it gates the parent), then the parent's own Standard burst.
    // Both Seeds consumed their settle windows above; rebase the Standard timeline past them.
    let t1 = child_seed_done + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    engine.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::METADATA) }, t1);

    // Drain settle timers → both Profiles reach their Verifying probe.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // Closures: observe the parent's gate purely from the public surface.
    let parent_is_draining = |engine: &Engine| {
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Draining),
        )
    };

    // Parent verifies and stabilises while the child is still mid-Standard-burst → `Draining` (gated
    // by the covered child): its read shows `a.rs`, which its baseline lacks, for the first time,
    // reopening its window; its closing read a settle on shows nothing new, and the gate diverts it
    // to Draining because `has_holding_descendant` is true.
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "child gates the parent before the parent stabilises",
    );
    let parent_changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let parent_verify = conclude_with(
        &mut engine,
        parent_profile,
        || proven(Arc::clone(&parent_changed)),
        t2 + SETTLE,
    );
    let parent_parked_at = parent_verify.at;
    assert!(
        !probes(&parent_verify.out, parent_profile),
        "Draining-divert emits no reconfirm probe (parent went Verifying → Draining)",
    );
    assert!(
        parent_is_draining(&engine),
        "parent enters Draining (stable verdict gated by the child)"
    );

    // Child verifies stable → fires (`Awaiting`): its first read shows `baz` for the first time,
    // reopening its window, and its closing read a settle on fires. The parent is parked in Draining
    // holding only its `BurstDeadline`, so the child's reads leave the parent untouched.
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "child still gates the parent before it stabilises",
    );
    let child_verify = conclude_with(
        &mut engine,
        child_profile,
        || proven(Arc::clone(&child_changed)),
        parent_parked_at + SETTLE,
    );
    let child_parked_at = child_verify.at;
    let child_effect = child_verify
        .out
        .effects()
        .first()
        .cloned()
        .expect("child fired one Effect at the stable verdict");
    assert!(
        !probes(&child_verify.out, parent_profile) && parent_is_draining(&engine),
        "parent does not reconfirm at the child's stable verdict",
    );

    // Rebase tail kept inline (irregular: final-window absorb + residual restart).
    //
    // EffectComplete (last completion, ReturnToIdle) routes Awaiting → Rebasing DIRECTLY
    // (probe-first): the WholeSubtree rebase probe is minted in this very step. No finish, no sweep
    // — the child stays Active(PostFire(Rebasing)) while it reads, so the parent stays gated.
    let rebase_out = engine.step(
        Input::EffectComplete(EffectCompletion::new(
            &child_effect,
            specter_core::EffectOutcome::Ok,
        )),
        child_parked_at,
    );
    let rebase_correlation = engine
        .pending_probe_for(child_profile)
        .expect("EffectComplete drove Awaiting → Rebasing with the rebase probe in flight");
    assert!(
        !probes(&rebase_out, parent_profile) && parent_is_draining(&engine),
        "parent does not reconfirm at EffectComplete → Rebasing (child stays \
         Active(PostFire), gate held)",
    );
    assert!(
        matches!(
            engine.profiles().get(child_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PostFire(burst), _)
                if matches!(burst.phase, PostFirePhase::Rebasing { .. }),
        ),
        "child entered Active(PostFire(Rebasing)) directly on EffectComplete (probe-first)",
    );

    // Descendant edit absorbed during the Rebasing round-trip — the residual that seeds the restart.
    let t_absorb = child_parked_at + SETTLE;
    let absorb_out = engine.step(
        Input::FsEvent { resource: bar, event: FsEvent::Changed(ClassSet::CONTENT) },
        t_absorb,
    );
    assert!(
        !probes(&absorb_out, parent_profile) && parent_is_draining(&engine),
        "parent does not reconfirm while the residual is absorbed",
    );

    // Authoritative ⇒ commit + rebase_baseline; a residual that holds something + ReturnToIdle ⇒
    // restart_or_finish restarts. THE key assertion: the child's burst never stops holding (no
    // finish-then-start flicker), so the parent must not reconfirm in this step and stays Draining.
    let t_restart = t_absorb + Duration::from_millis(5);
    let restart_out = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: child_profile,
            correlation: rebase_correlation,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: child_changed.clone(),
                authority: ProofAuthority::Authoritative,
            },
        }),
        t_restart,
    );
    assert!(
        matches!(
            engine.profiles().get(child_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Batching { .. }),
        ),
        "child restarted a fresh debounced burst from the residual",
    );
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "the restarted burst still holds its ancestor",
    );
    assert!(
        !probes(&restart_out, parent_profile) && parent_is_draining(&engine),
        "parent stays gated across the in-place restart — no flicker",
    );

    // Drive the restarted burst to its single finish. The restarted Standard burst's first
    // Authoritative response concludes on its baseline — baseline.hash() == view.hash(), the rebase
    // just synced them — so it runs nothing and finishes to Idle. One walk, one response, then
    // finish. The Draining sweep at that finish releases the parent onto a timer already due.
    let t_rdrain = t_restart + SETTLE;
    drain_due(&mut engine, t_rdrain);
    let finish_out =
        answer_probe(&mut engine, child_profile, proven(child_changed.clone()), t_rdrain);
    assert!(
        finish_out.effects().is_empty(),
        "restarted-burst Authoritative concludes on its baseline (baseline == view)",
    );
    assert!(
        matches!(engine.profiles().get(child_profile).unwrap().state(), ProfileState::Idle),
        "restarted burst finished to Idle (zero effects ⇒ direct finish)",
    );
    assert!(
        !probes(&finish_out, parent_profile),
        "the restarted burst's single finish releases the parent onto a due timer",
    );
    let reconfirm = step_reconfirm(&mut engine, parent_profile, t_rdrain);
    assert!(
        probes(&reconfirm, parent_profile),
        "the parent reconfirms exactly once — at that timer's pop",
    );
    assert!(
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Verifying { .. }),
        ),
        "the parent's due timer took its reconfirm read",
    );
    let _ = engine.cancel_all_probes();
}

/// The outer gate and the Effect read the deadline apart: a parent held in `Draining` by a running
/// child fires past it once its deadline is reached, and, its read having met its window closed,
/// its Effect is not forced.
#[test]
fn a_natural_answer_at_a_reached_deadline_fires_past_a_running_descendant_unforced() {
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let foo =
        engine.tree_mut().ensure_child(src, "foo", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(foo, ResourceKind::Dir);
    let now = Instant::now();
    let (_, parent) = attach(
        &mut engine,
        "parent",
        SubAttachAnchor::Resource(src),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let parent_seeded = seed_to_idle(&mut engine, parent, &dir_snapshot(&[]), now);
    let (_, child) = attach(
        &mut engine,
        "child",
        SubAttachAnchor::Resource(foo),
        SubtreeScan::builder().build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let child_seeded = seed_to_idle(&mut engine, child, &dir_snapshot(&[]), parent_seeded);

    // One change at `foo` opens both bursts, each with a look at once; the parent's look shows `x`,
    // which its baseline lacks, and its closing read concludes while the child's look is in flight,
    // so the gate holds the parent in `Draining`.
    let opened = child_seeded + Duration::from_millis(10);
    engine.step(
        Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        opened,
    );
    drain_due(&mut engine, opened);
    let changed = dir_snapshot(&[("x", EntryKind::File, 1)]);
    let _ = answer_probe(&mut engine, parent, proven(Arc::clone(&changed)), opened);
    drain_due(&mut engine, opened + SETTLE * 2);
    let _ = verify(&mut engine, parent, &changed, opened + SETTLE * 2);
    assert!(
        matches!(
            engine.profiles().get(parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), _)
                if matches!(burst.phase, PreFirePhase::Draining)
        ),
        "the running child holds the parent in Draining",
    );

    // Both deadlines are reached; the parent reads at once, the child's walk is still in flight.
    let reached = opened + MAX_SETTLE;
    drain_due(&mut engine, reached);
    let fired = verify(&mut engine, parent, &changed, reached);
    let effect = fired.out.effects().first().expect("the parent fires past the running child");
    assert!(!effect.forced, "its read met the window closed: the run is not forced");
    assert!(engine.profiles().get(child).unwrap().holds_ancestors(), "the child is still running");
    let _ = engine.cancel_all_probes();
}

#[test]
fn interposing_covering_profile_mid_burst_does_not_strand_draining_ancestor() {
    // A covered child is mid-Standard-burst; its Draining ancestor's covering chain is rewritten by
    // a hot-reload attach that interposes a new covering Profile between them. The ancestor's
    // Draining exit is the fresh `coverage::{has_holding_descendant, chain_reaches}` query recomputed
    // at every `finish_burst_to_idle`, so the interpose changes the covering chain's *path* but not
    // the *truth* of the query: the ancestor reconfirms iff no covered descendant holds it at the
    // child's finish — topology-move-invariant by construction, with no cached counter to desync.
    // So the mid-burst interpose is inert: the ancestor reconfirms when the child finishes, no panic,
    // no strand.
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let mid =
        engine.tree_mut().ensure_child(src, "mid", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(mid, ResourceKind::Dir);
    let foo =
        engine.tree_mut().ensure_child(mid, "foo", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(foo, ResourceKind::Dir);

    let scan = SubtreeScan::builder().build();
    let now = Instant::now();

    // Parent @ /src (recursive) — covers /src/mid/foo, no Profile at /src/mid yet, so the child's
    // covering chain is child → parent. DEFAULT_EVENTS so the parent's closing read folds to Stable
    // (the gated-Draining path the test pins).
    let (_, parent_profile) = attach(
        &mut engine,
        "parent",
        SubAttachAnchor::Resource(src),
        scan.clone(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive the parent's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the
    // child Seed below stays untouched).
    let parent_seed_done = seed_to_idle(&mut engine, parent_profile, &dir_snapshot(&[]), now);

    let (_, child_profile) = attach(
        &mut engine,
        "child",
        SubAttachAnchor::Resource(foo),
        scan.clone(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive the child's Seed, rebased strictly past the parent Seed's consumed settle window.
    let child_seed_done =
        seed_to_idle(&mut engine, child_profile, &dir_snapshot(&[]), parent_seed_done);

    // Child Standard burst FIRST (so it gates the parent), then parent's. The Seed drives pushed
    // the clock past `now`; rebase the Standard timeline past them.
    let t1 = child_seed_done + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    engine.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // Parent stabilises while the child gates it → Draining. The parent's read shows `a.rs`, which
    // its baseline lacks, for the first time, reopening its window; its closing read a settle on
    // folds to `Stable`, and the child still being mid-burst routes the parent through
    // `transition_to_draining` instead of firing.
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "child gates the parent before the parent stabilises",
    );
    let parent_changed = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let parent_verify = conclude_with(
        &mut engine,
        parent_profile,
        || proven(Arc::clone(&parent_changed)),
        t2 + SETTLE,
    );
    let parent_parked_at = parent_verify.at;
    assert!(
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Draining),
        ),
        "parent enters Draining",
    );

    // HOT-RELOAD INTERPOSE: attach a new covering Profile at /src/mid while the child is mid-burst
    // and the parent is Draining. This is the exact mid-burst topology move that desynced the old
    // refcount's `+1` / `-1` chain walks.
    let (_, mid_profile, mid_out) = attach_returning(
        &mut engine,
        "mid",
        SubAttachAnchor::Resource(mid),
        scan,
        NO_EVENTS,
        MAX_SETTLE,
        parent_parked_at,
    );
    assert!(
        !probes(&mid_out, parent_profile),
        "the interpose itself must not reconfirm the parent"
    );
    // Interposed Profile is in its own Seed burst — not Standard, so it does not itself gate the
    // parent.
    assert!(!engine.profiles().get(mid_profile).unwrap().holds_ancestors());

    // Drive the child through its full fire cycle: its read shows `b.rs`, which its baseline lacks,
    // for the first time, and its closing read a settle on fires. The parent is parked in Draining
    // holding only its BurstDeadline, and the interposed `mid` Profile sits in Seed with no expirable
    // settle timer, so the child's settle drain disturbs neither. No reconfirm until the child
    // finishes.
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "child still gates the Draining parent before it stabilises",
    );
    let child_changed = dir_snapshot(&[("b.rs", EntryKind::File, 2)]);
    let child_verify = conclude_with(
        &mut engine,
        child_profile,
        || proven(Arc::clone(&child_changed)),
        parent_parked_at + SETTLE,
    );
    let child_parked_at = child_verify.at;
    let stable_out = child_verify.out;
    let child_effect = stable_out
        .effects()
        .first()
        .cloned()
        .expect("child fired one Effect at the stable verdict");
    assert!(
        !probes(&stable_out, parent_profile),
        "parent does not reconfirm until the child's burst finishes",
    );

    // The child's command wrote nothing, so its last completion ends its burst: child
    // finish_burst_to_idle. The sweep re-evaluates the parent's fresh query (child now Idle,
    // interposed Profile only Seed) → false → the parent rests on a timer already due, whose pop
    // takes the reconfirm read. No panic (the old `dirty_descendants underflow` debug_assert is
    // gone), no strand.
    let _ = engine.step(
        Input::EffectComplete(EffectCompletion::new(
            &child_effect,
            specter_core::EffectOutcome::Ok,
        )),
        child_parked_at,
    );
    let reconfirm = step_reconfirm(&mut engine, parent_profile, child_parked_at);
    assert!(
        probes(&reconfirm, parent_profile),
        "the child's finish releases the parent despite the interposed Profile: it reconfirms",
    );
    assert!(
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Verifying { .. }),
        ),
        "parent is not stranded — released, its due timer took the read",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn sweep_reconfirms_draining_ancestor_off_the_finishers_chain() {
    // Draining-exit soundness guard: the trigger is a sweep of *every* Draining Profile, not a walk
    // of the finishing Profile's covering chain. `A`(/src, max_depth=1) is gated into Draining by a
    // deep descendant `P`(/src/mid/foo) *via the intermediate broader* `B`(/src/mid): A's chain to
    // P is P → B → A. `B` is then reaped (its Sub detached) while A is still Draining, so P's live
    // chain collapses to P → (nothing) — A no longer covers `foo` directly (max_depth=1), so A is
    // unreachable from the finisher. A chain-coupled trigger would strand A forever; the sweep
    // re-checks A directly and reconfirms it.
    //
    // Event isolation is by the class filter, not by coverage tricks: a `content` change is
    // CONTENT-class, which `B`'s NO_EVENTS mask drops wherever it lands, and `A`'s depth leaves `foo`
    // uncovered. So the `foo` event drives only P, and the `src` event only A.
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let mid =
        engine.tree_mut().ensure_child(src, "mid", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(mid, ResourceKind::Dir);
    let foo =
        engine.tree_mut().ensure_child(mid, "foo", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(foo, ResourceKind::Dir);

    let now = Instant::now();
    // A covers /src/mid (depth 1) but NOT /src/mid/foo (depth 2): once the intermediate B is gone,
    // A is off P's chain.
    let scan_a = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let unbounded = SubtreeScan::builder().build();

    // A: DEFAULT_EVENTS, so a closing read that shows nothing new folds to Stable. max_depth=1 keeps
    // A off P's covering set anyway, so the descendant `foo` event never reaches A.
    let (_, profile_a) = attach(
        &mut engine,
        "a",
        SubAttachAnchor::Resource(src),
        scan_a,
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive A's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the B and P Seeds
    // below stay untouched).
    let seed_done_a = seed_to_idle(&mut engine, profile_a, &dir_snapshot(&[]), now);

    // B @ /src/mid (recursive): covers /src/mid/foo, so it sits on P's chain (P → B → A). It never
    // bursts — the only event under it is the `foo` content change, a descendant CONTENT event its
    // NO_EVENTS mask drops — so DetachSub reaps it immediately.
    let (sub_b, profile_b) = attach(
        &mut engine,
        "b",
        SubAttachAnchor::Resource(mid),
        unbounded.clone(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive B's Seed, rebased strictly past A's consumed settle window. B then sits pinned at `Idle`
    // — exactly the state the later immediate-reap detach requires.
    let seed_done_b = seed_to_idle(&mut engine, profile_b, &dir_snapshot(&[]), seed_done_a);

    // P @ /src/mid/foo (recursive), on DEFAULT_EVENTS: a closing read that shows nothing new fires,
    // and the rebase concludes on its one fully read answer.
    let (_, profile_p) = attach(
        &mut engine,
        "p",
        SubAttachAnchor::Resource(foo),
        unbounded,
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive P's Seed, rebased strictly past B's consumed settle window.
    let seed_done_p = seed_to_idle(&mut engine, profile_p, &dir_snapshot(&[]), seed_done_b);

    // P's Standard burst from its own anchor `foo` (drives only P), then A's own Standard burst from
    // its anchor `src`. The three Seed drives pushed the clock past `now`; rebase the Standard
    // timeline past them.
    let t1 = seed_done_p + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    engine.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    assert!(
        matches!(engine.profiles().get(profile_b).unwrap().state(), ProfileState::Idle),
        "B stays Idle (the foo event is a descendant CONTENT event its \
         NO_EVENTS mask drops)",
    );

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // A stabilises while P gates it through the chain P → B → A → A enters Draining. A's read shows
    // `a.rs`, which its baseline lacks, for the first time; its closing read a settle on folds to
    // `Stable`, and P still being mid-burst routes A through `transition_to_draining` instead of
    // firing.
    assert!(
        engine.profiles().get(profile_p).unwrap().holds_ancestors(),
        "P gates A (via the intermediate B) before A stabilises",
    );
    let changed_a = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let verify_a =
        conclude_with(&mut engine, profile_a, || proven(Arc::clone(&changed_a)), t2 + SETTLE);
    let parked_at_a = verify_a.at;
    assert!(
        matches!(
            engine.profiles().get(profile_a).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Draining),
        ),
        "A enters Draining (gated through the intermediate B)",
    );

    // Reap the intermediate B (Idle ⇒ immediate reap). P's live chain collapses to P → (nothing): A
    // does not cover `foo` directly (max_depth=1), so A is OFF the finisher's chain.
    let detach_out = engine.step(Input::DetachSub(sub_b), parked_at_a);
    assert!(engine.profiles().get(profile_b).is_none(), "B reaped immediately (it was Idle)");
    assert!(
        !probes(&detach_out, profile_a)
            && engine.profiles().get(profile_a).unwrap().state().is_draining(),
        "reaping B does not itself reconfirm A — A is still gated by the \
         still-bursting P, just no longer through a chain that reaches it",
    );

    // Drive P through its full fire cycle: its read shows `p.rs`, which its baseline lacks, for the
    // first time, and its closing read a settle on fires. A is parked in Draining holding only its
    // BurstDeadline, so P's settle drain does not disturb it (and no `finish_burst_to_idle` runs in
    // a drain, so the sweep cannot fire early). At P's single finish the sweep re-checks *every*
    // Draining Profile; A is found and reconfirmed even though P's chain no longer reaches it. (A
    // chain-coupled trigger would strand A here forever.)
    assert!(
        engine.profiles().get(profile_p).unwrap().holds_ancestors(),
        "P still gates the Draining A before it stabilises",
    );
    let changed_p = dir_snapshot(&[("p.rs", EntryKind::File, 3)]);
    let verify_p = conclude_with(
        &mut engine,
        profile_p,
        || proven(Arc::clone(&changed_p)),
        parked_at_a + SETTLE,
    );
    let parked_at_p = verify_p.at;
    let stable_p = verify_p.out;
    let effect_p =
        stable_p.effects().first().cloned().expect("P fired one Effect at the stable verdict");
    // P's command writes its tree: the change at `foo` is said to P alone, as the one that opened
    // its burst was, so P's last completion sends its rebase.
    let rebase_out_p = complete_effect_to_rebasing(&mut engine, &effect_p, parked_at_p);
    assert!(
        !probes(&stable_p, profile_a) && !probes(&rebase_out_p, profile_a),
        "A does not reconfirm until P's burst actually finishes",
    );
    // P's post-fire rebase: this answers the in-flight rebase probe directly — response → commit →
    // finish. P stays Active(PostFire(Rebasing)) until that single response step (the completion's
    // step above already proved no reconfirm while it is Rebasing), so A reconfirms only at P's
    // single finish_burst_to_idle, which runs on this rebase-response step.
    let _ = answer_probe(&mut engine, profile_p, proven(changed_p), parked_at_p);

    // Response Authoritative ⇒ commit → P finish_burst_to_idle → the sweep re-checks every Draining
    // Profile.
    let reconfirm = step_reconfirm(&mut engine, profile_a, parked_at_p);
    assert!(
        probes(&reconfirm, profile_a),
        "the sweep releases A even though P's chain no longer reaches it: it reconfirms",
    );
    assert!(
        matches!(
            engine.profiles().get(profile_a).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Verifying { .. }),
        ),
        "A is not stranded — the sweep released it, and its due timer took the read",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn co_located_profiles_independently_record_shared_resource_obligation() {
    // Two config_hash-distinct Profiles share one Resource /src. A single FsEvent on the shared
    // resource fans to *every* covering Profile (on_fs_event iterates the covering set), and each
    // Profile is told the resource's path on its *own* (its closing read's chain). There is no
    // per-resource global filter that one Profile's in-flight burst could use to blind another —
    // the property that keeps a co-resident Profile's probe from mtime-skipping a genuinely changed
    // directory.
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);

    let scan_a = SubtreeScan::builder().build();
    let scan_b = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let now = Instant::now();

    let (_, profile_a) = attach(
        &mut engine,
        "a",
        SubAttachAnchor::Resource(resource),
        scan_a,
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );

    let (_, profile_b) = attach(
        &mut engine,
        "b",
        SubAttachAnchor::Resource(resource),
        scan_b,
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );

    assert_ne!(profile_a, profile_b, "distinct config_hash ⇒ distinct Profiles");
    assert_eq!(
        engine.tree().get(resource).unwrap().watch_demand(),
        2,
        "both Profiles contribute the shared resource's watch",
    );

    // Drive both Seeds → Idle with a baseline. Each Seed pins only on its own Authoritative response.
    // Driving A by *A's own* settle id does not touch B's independent Seed (per-Profile correlation +
    // per-Profile timer id); B is then driven by its own fresh probe, rebased strictly past A's
    // consumed window — `seed_to_idle` asserts each `profile` independently reaches `Idle`.
    let seed_done_a = seed_to_idle(&mut engine, profile_a, &dir_snapshot(&[]), now);
    let seed_done_b = seed_to_idle(&mut engine, profile_b, &dir_snapshot(&[]), seed_done_a);

    // One FsEvent on the shared anchor fans to both Profiles; each opens its own Standard burst
    // seeded with the resource. The Seed drives pushed the clock past `now`; rebase past them.
    let t0 = seed_done_b + Duration::from_millis(10);
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
    let resource_path = engine.tree().get(resource).unwrap().path().clone();
    for profile in [profile_a, profile_b] {
        let burst = match engine.profiles().get(profile).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => burst,
            other => panic!("expected Active(PreFire) for {profile:?}, got {other:?}"),
        };
        assert_eq!(
            burst.named.chains().iter().collect::<Vec<_>>(),
            [&resource_path],
            "{profile:?} is told the shared resource's path on its own: its closing read's one chain",
        );
    }

    // A second external event on the shared resource while both bursts are in flight: again fanned
    // to each Profile independently. No Profile's in-flight burst removes the resource's path from
    // another's provenance (obligation basis).
    let t1 = t0 + SETTLE / 2;
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    for profile in [profile_a, profile_b] {
        let burst = match engine.profiles().get(profile).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => burst,
            other => panic!("expected Active(PreFire) for {profile:?}, got {other:?}"),
        };
        assert!(
            burst.named.chains().contains(&resource_path),
            "{profile:?} is still told the shared resource's path after a mid-burst event — no global \
             filter poisons a co-resident Profile",
        );
    }
}

/// Fixture for the sensor-overflow × Draining-ancestor scenario. A recursive parent Profile `A` at
/// `/src` is parked in `Draining`, gated by its covered child Profile `D` at `/src/child` which is
/// mid-Standard-burst (its Verify probe still in flight). `A`'s mask speaks for its whole subtree,
/// so its closing reads read the chains of what it was told, not the whole subtree, until it owes
/// that.
struct DrainingFixture {
    engine: Engine,
    parent_profile: ProfileId,
    child_profile: ProfileId,
    /// The fixture clock at the point the parent reached `Draining` (after the quiescence confirm);
    /// subsequent steps reuse it so the scenario stays deterministic.
    parked_at: Instant,
}

/// Build [`DrainingFixture`].
fn draining_parent_gated_by_child() -> DrainingFixture {
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let child_dir =
        engine.tree_mut().ensure_child(src, "child", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(child_dir, ResourceKind::Dir);

    let scan = SubtreeScan::builder().build();
    let now = Instant::now();

    // Child `D` @ /src/child.
    let (_, child_profile) = attach(
        &mut engine,
        "child",
        SubAttachAnchor::Resource(child_dir),
        scan.clone(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive the child's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the
    // parent Seed below stays untouched).
    let child_seed_done = seed_to_idle(&mut engine, child_profile, &dir_snapshot(&[]), now);

    // Parent `A` @ /src — recursive, so it covers /src/child.
    let (_, parent_profile) = attach(
        &mut engine,
        "parent",
        SubAttachAnchor::Resource(src),
        scan,
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    // Drive the parent's Seed, rebased strictly past the child Seed's consumed settle window.
    let parent_seed_done =
        seed_to_idle(&mut engine, parent_profile, &dir_snapshot(&[]), child_seed_done);

    // Child Standard burst from its own anchor `child_dir`; parent Standard burst from its own anchor
    // `src`. The Seed drives pushed the clock past `now`; rebase the Standard timeline past them.
    let t1 = parent_seed_done + Duration::from_millis(10);
    engine.step(
        Input::FsEvent { resource: child_dir, event: FsEvent::Changed(ClassSet::CONTENT) },
        t1,
    );
    engine.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    // Drain settle timers → both Profiles reach their Verify probe.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // Parent stabilises while the child still gates it → Draining: its read shows `a.rs`, which its
    // baseline lacks, for the first time, reopening its window; its closing read a settle on shows
    // nothing new, and the child still being mid-burst routes the parent through
    // `transition_to_draining` instead of firing.
    assert!(
        engine.profiles().get(child_profile).unwrap().holds_ancestors(),
        "child gates the parent before the parent stabilises",
    );
    let parent_tree = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let parked_at = conclude_with(
        &mut engine,
        parent_profile,
        || proven(Arc::clone(&parent_tree)),
        t2 + SETTLE,
    )
    .at;
    assert!(
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Draining),
        ),
        "fixture: parent parked in Draining",
    );
    assert!(
        engine.pending_probe_for(child_profile).is_some(),
        "fixture: child's Verify probe still in flight (gating descendant)",
    );

    DrainingFixture { engine, parent_profile, child_profile, parked_at }
}

#[test]
fn global_overflow_keeps_a_draining_ancestor_owing_its_reconfirm_the_whole_subtree() {
    // An overflow lands while `A` is `Draining`, held by its covered child `D`, whose closing read
    // is in flight. `A` keeps its place and owes the whole subtree; `D`, still proving its quiet,
    // is reseeded in place, reading its whole subtree at once. `D`'s end releases `A` onto a timer
    // already due, whose reconfirm reads the whole subtree.
    let DrainingFixture { mut engine, parent_profile, child_profile, parked_at } =
        draining_parent_gated_by_child();
    assert!(
        engine
            .profiles()
            .get(parent_profile)
            .and_then(specter_core::Profile::pre_fire_burst)
            .is_some_and(|burst| matches!(burst.owed, PathScope::Paths(_))),
        "fixture: before the overflow, the ancestor's reconfirm owes the chains it was told",
    );

    let out = engine.step(Input::SensorOverflow { scope: OverflowScope::Global }, parked_at);

    assert!(
        out.probe_ops().iter().all(|op| op.owner() != parent_profile),
        "the overflow step emits nothing for the draining ancestor",
    );
    assert!(
        matches!(
            engine.profiles().get(parent_profile).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle)
                if matches!(burst.phase, PreFirePhase::Draining)
                    && matches!(burst.owed, PathScope::Whole),
        ),
        "the ancestor keeps its place, owing the whole subtree",
    );
    let whole = |read: Option<&ProbeRequest>| {
        matches!(
            read,
            Some(ProbeRequest::Subtree { obligation: ProofObligation::WholeSubtree, .. })
        )
    };
    let child_read = probe_requests(&out).find(|request| request.owner() == child_profile);
    assert!(
        whole(child_read),
        "the child is reseeded in place, reading its whole subtree at once; got {child_read:?}",
    );

    // The child's read shows its tree as it was: it concludes on its baseline and ends, and the sweep
    // releases the ancestor.
    let _ = answer_probe(&mut engine, child_profile, proven(dir_snapshot(&[])), parked_at);
    let reconfirm = step_reconfirm(&mut engine, parent_profile, parked_at);
    let parent_read = probe_requests(&reconfirm).find(|request| request.owner() == parent_profile);
    assert!(
        whole(parent_read),
        "the ancestor's reconfirm reads the whole subtree; got {parent_read:?}",
    );
    assert!(
        engine.profiles().get(parent_profile).unwrap().view().is_some(),
        "the ancestor's view is kept across the overflow",
    );

    let _ = engine.cancel_all_probes();
}
