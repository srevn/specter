//! Multi-Profile composition end-to-end. Two Profiles co-located on one Resource share `watch_demand`
//! via refcount aggregation. A `Draining` burst's release is exercised through the burst lifecycle:
//! a parent that stabilises while a covered descendant is mid-Standard-burst enters `Draining`, and
//! the `finish_burst_to_idle` sweep re-evaluates the fresh covered-descendant query for every
//! Draining Profile — releasing it, onto a timer already due that takes its reconfirm read, exactly
//! when no covered descendant remains in an Active Standard burst, robust under mid-burst topology
//! moves (interpose / reap) and across a fire-tail residual restart.

use specter_core::testkit::{dir_snap, empty_program, proven};
use specter_core::{
    ActiveBurst, BurstFinish, BurstIntent, ClassSet, EffectCompletion, EffectScope, EntryKind,
    FsEvent, Input, OverflowScope, Owed, PostFirePhase, PreFirePhase, ProbeOp, ProbeOutcome,
    ProbeRequest, ProbeResponse, ProfileId, ProfileState, ProofAuthority, ProofObligation,
    ResourceId, ResourceKind, ResourceRole, SubAttachAnchor, SubAttachRequest, SubId, SubtreeScan,
    WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, SETTLE, answer_walk, conclude_with, drain_due,
    rebase_post_fire_to_idle, reconfirm_probed, seed_to_idle, step_reconfirm, verify,
};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn two_profiles_one_resource_share_watch_demand() {
    // Two Profiles at the same anchor (different config_hash). After both attaches:
    // anchor.watch_demand == 2; only one Watch op was emitted (the 0→1 edge).
    let mut e = Engine::new();
    let r = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(r, ResourceKind::Dir);

    let cfg_a = SubtreeScan::builder().build();
    let cfg_b = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();

    let req_a = SubAttachRequest::for_anchor(
        "build".into(),
        SubAttachAnchor::Resource(r),
        cfg_a,
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        NO_EVENTS,
    );
    let out_a = e.step(Input::AttachSub(req_a), Instant::now());
    let watch_count_a =
        out_a.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    assert_eq!(watch_count_a, 1, "0→1 edge emits one Watch");

    let req_b = SubAttachRequest::for_anchor(
        "lint".into(),
        SubAttachAnchor::Resource(r),
        cfg_b,
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        NO_EVENTS,
    );
    let out_b = e.step(Input::AttachSub(req_b), Instant::now());
    let watch_count_b =
        out_b.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    assert_eq!(watch_count_b, 0, "1→2 edge emits no Watch");

    assert_eq!(e.tree().get(r).unwrap().watch_demand(), 2);
    let _ = e.cancel_all_in_flight_probes();
}

#[test]
fn parent_stays_gated_across_child_fire_tail_restart() {
    // A parent that stabilised while a covered child was mid-Standard-burst sits in `Draining`; its
    // exit is the fresh `coverage::has_active_standard_descendant` sweep run at every
    // `finish_burst_to_idle` — a query, not a cached counter. The parent must NOT reconfirm while
    // the child cycles Verifying → Awaiting → Settling → Rebasing → (residual restart) → Batching →
    // Verifying: the child never leaves the Active Standard burst — the residual restart is an
    // in-place PostFire→PreFire move, so there is no finish-then-start flicker for the sweep to
    // misread as a gap — and the parent reconfirms exactly once, at the restarted burst's single
    // `finish_burst_to_idle`.
    let mut e = Engine::new();
    let src = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(src, ResourceKind::Dir);
    let foo = e.tree_mut().ensure_child(src, "foo", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(foo, ResourceKind::Dir);
    let bar = e.tree_mut().ensure_child(foo, "bar", ResourceRole::User).expect("test live parent");
    // A File leaf: the restarted burst's LCA of the residual `{bar}` is a leaf the listing holds,
    // so the restart re-probes the directory that lists it, the anchor `foo` — a deterministic stable
    // finish on its baseline.
    e.tree_mut().set_kind(bar, ResourceKind::File);

    let cfg = SubtreeScan::builder().build();
    let now = Instant::now();
    // The child's view of /src/foo carries `bar` so the engine covers it as a descendant — an FsEvent
    // there can then absorb. Its burst reads `baz` beside it, which the baseline lacks, and every
    // later child response reads that same tree, so the restarted burst concludes on its baseline.
    let child_snap = dir_snap(&[("bar", EntryKind::File, 9)]);
    let child_changed = dir_snap(&[("bar", EntryKind::File, 9), ("baz", EntryKind::File, 10)]);

    // Parent: recursive @ /src, `metadata` alone — its own anchor's change drives it, and the content
    // events below it do not (the test's later residual-absorb step drives only the child). No watch
    // speaks for its subtree, so every closing read reads it whole. Driven inline below.
    let out_p = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "parent".into(),
            SubAttachAnchor::Resource(src),
            cfg.clone(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::METADATA,
        )),
        now,
    );
    let sid_p = specter_core::testkit::first_attached_sub(&out_p).expect("attach_sub succeeded");
    let pid_parent = e.subs().get(sid_p).unwrap().profile();
    // The parent's cold Seed pins on one Authoritative response — drive it to a settled `Idle`
    // baseline before the child attach so the child's Seed has a clean settle window.
    let parent_seed_done = seed_to_idle(&mut e, pid_parent, &dir_snap(&[]), now);

    // Child: recursive @ /src/foo, CONTENT mask so a content change at /src/foo/bar reaches the
    // post-fire absorb arm.
    let out_c = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "child".into(),
            SubAttachAnchor::Resource(foo),
            cfg,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            ClassSet::CONTENT,
        )),
        now,
    );
    let sid_c = specter_core::testkit::first_attached_sub(&out_c).expect("attach_sub succeeded");
    let pid_child = e.subs().get(sid_c).unwrap().profile();
    // Drive the child's cold Seed to Idle past the parent's consumed settle windows so the Standard
    // timeline below is quiet-window-clean.
    let child_seed_done = seed_to_idle(&mut e, pid_child, &child_snap, parent_seed_done);

    // Child Standard burst FIRST (so it gates the parent), then the parent's own Standard burst.
    // Both Seeds consumed their settle windows above; rebase the Standard timeline past them.
    let t1 = child_seed_done + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    e.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::METADATA) }, t1);

    // Drain settle timers → both Profiles reach their Verifying probe.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut e, t2);

    // Closures: observe the parent's gate purely from the public surface.
    let parent_is_draining = |eng: &Engine| {
        matches!(
            eng.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Draining),
        )
    };

    // Parent verifies and stabilises while the child is still mid-Standard-burst → `Draining` (gated
    // by the covered child): its read shows `a.rs`, which its baseline lacks, for the first time,
    // reopening its window; its closing read a settle on shows nothing new, and the gate diverts it
    // to Draining because `has_active_standard_descendant` is true.
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "child gates the parent before the parent stabilises",
    );
    let parent_changed = dir_snap(&[("a.rs", EntryKind::File, 1)]);
    let v_p =
        conclude_with(&mut e, pid_parent, || proven(Arc::clone(&parent_changed)), t2 + SETTLE);
    let parent_parked_at = v_p.at;
    assert!(
        !reconfirm_probed(&v_p.out, pid_parent),
        "Draining-divert emits no reconfirm probe (parent went Verifying → Draining)",
    );
    assert!(parent_is_draining(&e), "parent enters Draining (stable verdict gated by the child)");

    // Child verifies stable → fires (`Awaiting`): its first read shows `baz` for the first time,
    // reopening its window, and its closing read a settle on fires. The parent is parked in Draining
    // holding only its `BurstDeadline`, so the child's reads leave the parent untouched.
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "child still gates the parent before it stabilises",
    );
    let v_c = conclude_with(
        &mut e,
        pid_child,
        || proven(Arc::clone(&child_changed)),
        parent_parked_at + SETTLE,
    );
    let child_parked_at = v_c.at;
    let child_effect =
        v_c.out.effects().first().cloned().expect("child fired one Effect at the stable verdict");
    assert!(
        !reconfirm_probed(&v_c.out, pid_parent) && parent_is_draining(&e),
        "parent does not reconfirm at the child's stable verdict",
    );

    // Rebase tail kept inline (irregular: final-window absorb + residual restart — not the clean
    // rebase_post_fire_to_idle shape).
    //
    // EffectComplete (last completion, ReturnToIdle) routes Awaiting → Rebasing DIRECTLY
    // (probe-first): the WholeSubtree rebase probe is minted in this very step — no first Settling
    // window, no PostFireSettle timer. No finish, no sweep — the child stays
    // Active(PostFire(Rebasing)) for the whole loop, so the parent stays gated.
    let rebase_out = e.step(
        Input::EffectComplete(EffectCompletion::of(&child_effect, specter_core::EffectOutcome::Ok)),
        child_parked_at,
    );
    let rebase_corr = e
        .pending_probe_for(pid_child)
        .expect("EffectComplete drove Awaiting → Rebasing with the rebase probe in flight");
    assert!(
        !reconfirm_probed(&rebase_out, pid_parent) && parent_is_draining(&e),
        "parent does not reconfirm at EffectComplete → Rebasing (child stays \
         Active(PostFire), gate held)",
    );
    assert!(
        matches!(
            e.profiles().get(pid_child).unwrap().state(),
            ProfileState::Active(ActiveBurst::PostFire(post), _)
                if matches!(post.phase, PostFirePhase::Rebasing(_)),
        ),
        "child entered Active(PostFire(Rebasing)) directly on EffectComplete (probe-first)",
    );

    // Descendant edit absorbed during the Rebasing round-trip — the final-window residual that seeds
    // the restart. `last_event_time` is also updated; no PostFireSettle is in flight while Rebasing,
    // so the absorb writes purely into the residual.
    let t_absorb = child_parked_at + SETTLE;
    let absorb_out = e.step(
        Input::FsEvent { resource: bar, event: FsEvent::Changed(ClassSet::CONTENT) },
        t_absorb,
    );
    assert!(
        !reconfirm_probed(&absorb_out, pid_parent) && parent_is_draining(&e),
        "parent does not reconfirm while the residual is absorbed",
    );

    // Authoritative ⇒ commit + rebase_baseline; non-empty residual + ReturnToIdle ⇒
    // restart_burst_from_fire_tail_residual. THE key assertion: the child never leaves the Active
    // Standard burst (no finish-then-start flicker), so the parent must not reconfirm in this step
    // and stays Draining.
    let t_restart = t_absorb + Duration::from_millis(5);
    let restart_out = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid_child,
            correlation: rebase_corr,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: child_changed.clone(),
                authority: ProofAuthority::Authoritative,
            },
        }),
        t_restart,
    );
    assert!(
        matches!(
            e.profiles().get(pid_child).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Batching { .. }),
        ),
        "child restarted a fresh debounced burst from the residual",
    );
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "the restarted burst is still an Active Standard burst (stays counted)",
    );
    assert!(
        !reconfirm_probed(&restart_out, pid_parent) && parent_is_draining(&e),
        "parent stays gated across the in-place restart — no flicker",
    );

    // Drive the restarted burst to its single finish. The restarted Standard burst's first
    // Authoritative response concludes on its baseline — baseline.hash() == current.hash(), the
    // rebase just synced them — so it runs nothing and finishes to Idle. One walk, one response,
    // then finish. The Draining sweep at that finish releases the parent onto a timer already due.
    let t_rdrain = t_restart + SETTLE;
    drain_due(&mut e, t_rdrain);
    let verify_corr =
        e.pending_probe_for(pid_child).expect("restarted burst's Verifying probe in flight");
    let finish_out = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid_child,
            correlation: verify_corr,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: child_changed.clone(),
                authority: ProofAuthority::Authoritative,
            },
        }),
        t_rdrain,
    );
    assert!(
        finish_out.effects().is_empty(),
        "restarted-burst Authoritative concludes on its baseline (baseline == current)",
    );
    assert!(
        matches!(e.profiles().get(pid_child).unwrap().state(), ProfileState::Idle),
        "restarted burst finished to Idle (zero effects ⇒ direct finish)",
    );
    assert!(
        !reconfirm_probed(&finish_out, pid_parent),
        "the restarted burst's single finish releases the parent onto a due timer",
    );
    let reconfirm = step_reconfirm(&mut e, pid_parent, t_rdrain);
    assert!(
        reconfirm_probed(&reconfirm, pid_parent),
        "the parent reconfirms exactly once — at that timer's pop",
    );
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Verifying { .. }),
        ),
        "the parent's due timer took its reconfirm read",
    );
    let _ = e.cancel_all_in_flight_probes();
}

/// The outer gate and the Effect read the deadline apart: a parent held in `Draining` by a running
/// child fires past it once its deadline is reached, and, its read having met its window closed,
/// its Effect is not forced.
#[test]
fn a_natural_answer_at_a_reached_deadline_fires_past_a_running_descendant_unforced() {
    let mut e = Engine::new();
    let src = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(src, ResourceKind::Dir);
    let foo = e.tree_mut().ensure_child(src, "foo", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(foo, ResourceKind::Dir);
    let now = Instant::now();
    let attach = |e: &mut Engine, name: &str, anchor: ResourceId| {
        let request = SubAttachRequest::for_anchor(
            name.into(),
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        );
        let out = e.step(Input::AttachSub(request), now);
        let sid = specter_core::testkit::first_attached_sub(&out).expect("attach_sub succeeded");
        e.subs().get(sid).unwrap().profile()
    };
    let parent = attach(&mut e, "parent", src);
    let parent_seeded = seed_to_idle(&mut e, parent, &dir_snap(&[]), now);
    let child = attach(&mut e, "child", foo);
    let child_seeded = seed_to_idle(&mut e, child, &dir_snap(&[]), parent_seeded);

    // One change at `foo` opens both bursts, each with a look at once; the parent's look shows `x`,
    // which its baseline lacks, and its closing read concludes while the child's look is in flight,
    // so the gate holds the parent in `Draining`.
    let opened = child_seeded + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::STRUCTURE) }, opened);
    drain_due(&mut e, opened);
    let changed = dir_snap(&[("x", EntryKind::File, 1)]);
    let _ = answer_walk(&mut e, parent, proven(Arc::clone(&changed)), opened);
    drain_due(&mut e, opened + SETTLE * 2);
    let _ = verify(&mut e, parent, &changed, opened + SETTLE * 2);
    assert!(
        matches!(
            e.profiles().get(parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), _)
                if matches!(pre.phase, PreFirePhase::Draining)
        ),
        "the running child holds the parent in Draining",
    );

    // Both deadlines are reached; the parent reads at once, the child's walk is still in flight.
    let reached = opened + MAX_SETTLE;
    drain_due(&mut e, reached);
    let fired = verify(&mut e, parent, &changed, reached);
    let effect = fired.out.effects().first().expect("the parent fires past the running child");
    assert!(!effect.forced, "its read met the window closed: the run is not forced");
    assert!(
        e.profiles().get(child).unwrap().state().in_active_standard_burst(),
        "the child is still running",
    );
    let _ = e.cancel_all_in_flight_probes();
}

#[test]
fn interposing_covering_profile_mid_burst_does_not_strand_draining_ancestor() {
    // A covered child is mid-Standard-burst; its Draining ancestor's covering chain is rewritten by
    // a hot-reload attach that interposes a new covering Profile between them. The ancestor's
    // Draining exit is the fresh `coverage::{has_active_standard_descendant, chain_reaches}` query
    // recomputed at every `finish_burst_to_idle`, so the interpose changes the covering chain's
    // *path* but not the *truth* of the query: the ancestor reconfirms iff no covered descendant is
    // in an Active Standard burst at the child's finish — topology-move-invariant by construction,
    // with no cached counter to desync. So the mid-burst interpose is inert: the ancestor reconfirms
    // when the child finishes, no panic, no strand.
    let mut e = Engine::new();
    let src = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(src, ResourceKind::Dir);
    let mid = e.tree_mut().ensure_child(src, "mid", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(mid, ResourceKind::Dir);
    let foo = e.tree_mut().ensure_child(mid, "foo", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(foo, ResourceKind::Dir);

    let cfg = SubtreeScan::builder().build();
    let now = Instant::now();

    // Parent @ /src (recursive) — covers /src/mid/foo, no Profile at /src/mid yet, so the child's
    // covering chain is child → parent. DEFAULT_EVENTS so the parent's closing read folds to Stable
    // (the gated-Draining path the test pins).
    let out_p = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "parent".into(),
            SubAttachAnchor::Resource(src),
            cfg.clone(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_p = specter_core::testkit::first_attached_sub(&out_p).expect("attach_sub succeeded");
    let pid_parent = e.subs().get(sid_p).unwrap().profile();
    // Drive the parent's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the
    // child Seed below stays untouched).
    let parent_seed_done = seed_to_idle(&mut e, pid_parent, &dir_snap(&[]), now);

    let out_c = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "child".into(),
            SubAttachAnchor::Resource(foo),
            cfg.clone(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_c = specter_core::testkit::first_attached_sub(&out_c).expect("attach_sub succeeded");
    let pid_child = e.subs().get(sid_c).unwrap().profile();
    // Drive the child's Seed, rebased strictly past the parent Seed's consumed settle window.
    let child_seed_done = seed_to_idle(&mut e, pid_child, &dir_snap(&[]), parent_seed_done);

    // Child Standard burst FIRST (so it gates the parent), then parent's. The Seed drives pushed
    // the clock past `now`; rebase the Standard timeline past them.
    let t1 = child_seed_done + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    e.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut e, t2);

    // Parent stabilises while the child gates it → Draining. The parent's read shows `a.rs`, which
    // its baseline lacks, for the first time, reopening its window; its closing read a settle on
    // folds to `Stable`, and the child still being mid-burst routes the parent through
    // `transition_to_draining` instead of firing.
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "child gates the parent before the parent stabilises",
    );
    let parent_changed = dir_snap(&[("a.rs", EntryKind::File, 1)]);
    let v_parent =
        conclude_with(&mut e, pid_parent, || proven(Arc::clone(&parent_changed)), t2 + SETTLE);
    let parent_parked_at = v_parent.at;
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Draining),
        ),
        "parent enters Draining",
    );

    // HOT-RELOAD INTERPOSE: attach a new covering Profile at /src/mid while the child is mid-burst
    // and the parent is Draining. This is the exact mid-burst topology move that desynced the old
    // refcount's `+1` / `-1` chain walks.
    let out_m = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "mid".into(),
            SubAttachAnchor::Resource(mid),
            cfg,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        )),
        parent_parked_at,
    );
    let sid_m = specter_core::testkit::first_attached_sub(&out_m).expect("attach_sub succeeded");
    let pid_mid = e.subs().get(sid_m).unwrap().profile();
    assert!(
        !out_m.probe_ops().iter().any(|op| matches!(
            op,
            ProbeOp::Probe { request } if request.owner() == pid_parent
        )),
        "the interpose itself must not reconfirm the parent",
    );
    // Interposed Profile is in its own Seed burst — not Standard, so it does not itself gate the
    // parent.
    assert!(!e.profiles().get(pid_mid).unwrap().state().in_active_standard_burst());

    // Drive the child through its full fire cycle: its read shows `b.rs`, which its baseline lacks,
    // for the first time, and its closing read a settle on fires. The parent is parked in Draining
    // holding only its BurstDeadline, and the interposed `mid` Profile sits in Seed with no expirable
    // settle timer, so the child's settle drain disturbs neither. No reconfirm until the child
    // finishes.
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "child still gates the Draining parent before it stabilises",
    );
    let child_changed = dir_snap(&[("b.rs", EntryKind::File, 2)]);
    let v_child = conclude_with(
        &mut e,
        pid_child,
        || proven(Arc::clone(&child_changed)),
        parent_parked_at + SETTLE,
    );
    let child_parked_at = v_child.at;
    let stable_out = v_child.out;
    let child_effect = stable_out
        .effects()
        .first()
        .cloned()
        .expect("child fired one Effect at the stable verdict");
    let rebase_out = e.step(
        Input::EffectComplete(EffectCompletion::of(&child_effect, specter_core::EffectOutcome::Ok)),
        child_parked_at,
    );
    assert!(
        !reconfirm_probed(&stable_out, pid_parent) && !reconfirm_probed(&rebase_out, pid_parent),
        "parent does not reconfirm until the child's burst finishes",
    );

    // Child post-fire rebase: EffectComplete already drove Awaiting → Rebasing (probe-first), so
    // this answers the in-flight rebase probe directly — response → commit → finish. The child stays
    // Active(PostFire(Rebasing)) until that single response step (the EffectComplete step above
    // already proved no reconfirm while it is Rebasing), so the parent reconfirms only at the child's
    // single finish_burst_to_idle, which now runs on this rebase-response step.
    let r = rebase_post_fire_to_idle(&mut e, pid_child, &child_changed, child_parked_at);

    // Response Authoritative ⇒ commit → child finish_burst_to_idle. The sweep re-evaluates the
    // parent's fresh query (child now Idle, interposed Profile only Seed) → false → parent
    // reconfirms. No panic (the old `dirty_descendants underflow` debug_assert is gone), no strand.
    let reconfirm = step_reconfirm(&mut e, pid_parent, r.finish_at);
    assert!(
        reconfirm_probed(&reconfirm, pid_parent),
        "the child's finish releases the parent despite the interposed Profile: it reconfirms",
    );
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Verifying { .. }),
        ),
        "parent is not stranded — released, its due timer took the read",
    );
    let _ = e.cancel_all_in_flight_probes();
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
    let mut e = Engine::new();
    let src = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(src, ResourceKind::Dir);
    let mid = e.tree_mut().ensure_child(src, "mid", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(mid, ResourceKind::Dir);
    let foo = e.tree_mut().ensure_child(mid, "foo", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(foo, ResourceKind::Dir);

    let now = Instant::now();
    // A covers /src/mid (depth 1) but NOT /src/mid/foo (depth 2): once the intermediate B is gone,
    // A is off P's chain.
    let a_cfg = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let unbounded = SubtreeScan::builder().build();

    // A: DEFAULT_EVENTS, so a closing read that shows nothing new folds to Stable. max_depth=1 keeps
    // A off P's covering set anyway, so the descendant `foo` event never reaches A.
    let out_a = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "a".into(),
            SubAttachAnchor::Resource(src),
            a_cfg,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_a = specter_core::testkit::first_attached_sub(&out_a).expect("attach_sub succeeded");
    let pid_a = e.subs().get(sid_a).unwrap().profile();
    // Drive A's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the B and P Seeds
    // below stay untouched).
    let a_seed_done = seed_to_idle(&mut e, pid_a, &dir_snap(&[]), now);

    // B @ /src/mid (recursive): covers /src/mid/foo, so it sits on P's chain (P → B → A). It never
    // bursts — the only event under it is the `foo` content change, a descendant CONTENT event its
    // NO_EVENTS mask drops — so DetachSub reaps it immediately.
    let out_b = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "b".into(),
            SubAttachAnchor::Resource(mid),
            unbounded.clone(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            NO_EVENTS,
        )),
        now,
    );
    let sid_b = specter_core::testkit::first_attached_sub(&out_b).expect("attach_sub succeeded");
    let pid_b = e.subs().get(sid_b).unwrap().profile();
    // Drive B's Seed, rebased strictly past A's consumed settle window. B then sits pinned at `Idle`
    // — exactly the state the later immediate-reap detach requires.
    let b_seed_done = seed_to_idle(&mut e, pid_b, &dir_snap(&[]), a_seed_done);

    // P @ /src/mid/foo (recursive), on DEFAULT_EVENTS: a closing read that shows nothing new fires,
    // and the rebase concludes on its one fully read answer.
    let out_pp = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "p".into(),
            SubAttachAnchor::Resource(foo),
            unbounded,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_p = specter_core::testkit::first_attached_sub(&out_pp).expect("attach_sub succeeded");
    let pid_p = e.subs().get(sid_p).unwrap().profile();
    // Drive P's Seed, rebased strictly past B's consumed settle window.
    let p_seed_done = seed_to_idle(&mut e, pid_p, &dir_snap(&[]), b_seed_done);

    // P's Standard burst from its own anchor `foo` (drives only P), then A's own Standard burst from
    // its anchor `src`. The three Seed drives pushed the clock past `now`; rebase the Standard
    // timeline past them.
    let t1 = p_seed_done + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: foo, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    e.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    assert!(
        matches!(e.profiles().get(pid_b).unwrap().state(), ProfileState::Idle),
        "B stays Idle (the foo event is a descendant CONTENT event its \
         NO_EVENTS mask drops)",
    );

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut e, t2);

    // A stabilises while P gates it through the chain P → B → A → A enters Draining. A's read shows
    // `a.rs`, which its baseline lacks, for the first time; its closing read a settle on folds to
    // `Stable`, and P still being mid-burst routes A through `transition_to_draining` instead of
    // firing.
    assert!(
        e.profiles().get(pid_p).unwrap().state().in_active_standard_burst(),
        "P gates A (via the intermediate B) before A stabilises",
    );
    let a_changed = dir_snap(&[("a.rs", EntryKind::File, 1)]);
    let v_a = conclude_with(&mut e, pid_a, || proven(Arc::clone(&a_changed)), t2 + SETTLE);
    let a_parked_at = v_a.at;
    assert!(
        matches!(
            e.profiles().get(pid_a).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Draining),
        ),
        "A enters Draining (gated through the intermediate B)",
    );

    // Reap the intermediate B (Idle ⇒ immediate reap). P's live chain collapses to P → (nothing): A
    // does not cover `foo` directly (max_depth=1), so A is OFF the finisher's chain.
    let detach_out = e.step(Input::DetachSub(sid_b), a_parked_at);
    assert!(e.profiles().get(pid_b).is_none(), "B reaped immediately (it was Idle)");
    assert!(
        !reconfirm_probed(&detach_out, pid_a)
            && e.profiles().get(pid_a).unwrap().state().is_draining(),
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
        e.profiles().get(pid_p).unwrap().state().in_active_standard_burst(),
        "P still gates the Draining A before it stabilises",
    );
    let p_changed = dir_snap(&[("p.rs", EntryKind::File, 3)]);
    let v_p = conclude_with(&mut e, pid_p, || proven(Arc::clone(&p_changed)), a_parked_at + SETTLE);
    let p_parked_at = v_p.at;
    let p_stable = v_p.out;
    let p_effect =
        p_stable.effects().first().cloned().expect("P fired one Effect at the stable verdict");
    let p_rebase_out = e.step(
        Input::EffectComplete(EffectCompletion::of(&p_effect, specter_core::EffectOutcome::Ok)),
        p_parked_at,
    );
    assert!(
        !reconfirm_probed(&p_stable, pid_a) && !reconfirm_probed(&p_rebase_out, pid_a),
        "A does not reconfirm until P's burst actually finishes",
    );
    // P's post-fire rebase: EffectComplete already drove Awaiting → Rebasing (probe-first), so this
    // answers the in-flight rebase probe directly — response → commit → finish. P stays
    // Active(PostFire(Rebasing)) until that single response step (the EffectComplete step above
    // already proved no reconfirm while it is Rebasing), so A reconfirms only at P's single
    // finish_burst_to_idle, which now runs on this rebase-response step.
    let p_r = rebase_post_fire_to_idle(&mut e, pid_p, &p_changed, p_parked_at);

    // Response Authoritative ⇒ commit → P finish_burst_to_idle → the sweep re-checks every Draining
    // Profile.
    let reconfirm = step_reconfirm(&mut e, pid_a, p_r.finish_at);
    assert!(
        reconfirm_probed(&reconfirm, pid_a),
        "the sweep releases A even though P's chain no longer reaches it: it reconfirms",
    );
    assert!(
        matches!(
            e.profiles().get(pid_a).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Verifying { .. }),
        ),
        "A is not stranded — the sweep released it, and its due timer took the read",
    );
    let _ = e.cancel_all_in_flight_probes();
}

#[test]
fn co_located_profiles_independently_record_shared_resource_obligation() {
    // Two config_hash-distinct Profiles share one Resource /src. A single FsEvent on the shared
    // resource fans to *every* covering Profile (on_fs_event iterates the covering set), and each
    // Profile is told the resource's path on its *own* (its closing read's chain). There is no
    // per-resource global filter that one Profile's in-flight burst could use to blind another —
    // the property that keeps a co-resident Profile's probe from mtime-skipping a genuinely changed
    // directory.
    let mut e = Engine::new();
    let r = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(r, ResourceKind::Dir);

    let cfg_a = SubtreeScan::builder().build();
    let cfg_b = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let now = Instant::now();

    let attach_out = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "a".into(),
            SubAttachAnchor::Resource(r),
            cfg_a,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_a =
        specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
    let pid_a = e.subs().get(sid_a).unwrap().profile();

    let attach_out = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "b".into(),
            SubAttachAnchor::Resource(r),
            cfg_b,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_b =
        specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
    let pid_b = e.subs().get(sid_b).unwrap().profile();

    assert_ne!(pid_a, pid_b, "distinct config_hash ⇒ distinct Profiles");
    assert_eq!(
        e.tree().get(r).unwrap().watch_demand(),
        2,
        "both Profiles contribute the shared resource's watch",
    );

    // Drive both Seeds → Idle with a baseline. Each Seed pins only on its own Authoritative response.
    // Driving A by *A's own* settle id does not touch B's independent Seed (per-Profile correlation +
    // per-Profile timer id); B is then driven by its own fresh probe, rebased strictly past A's
    // consumed window — `seed_to_idle` asserts each `pid` independently reaches `Idle`.
    let a_seed_done = seed_to_idle(&mut e, pid_a, &dir_snap(&[]), now);
    let b_seed_done = seed_to_idle(&mut e, pid_b, &dir_snap(&[]), a_seed_done);

    // One FsEvent on the shared anchor fans to both Profiles; each opens its own Standard burst
    // seeded with the resource. The Seed drives pushed the clock past `now`; rebase past them.
    let t0 = b_seed_done + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
    let r_path = e.tree().get(r).unwrap().path().clone();
    for pid in [pid_a, pid_b] {
        let pre = match e.profiles().get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            other => panic!("expected Active(PreFire) for {pid:?}, got {other:?}"),
        };
        assert_eq!(
            pre.named.chains().iter().collect::<Vec<_>>(),
            [&r_path],
            "{pid:?} is told the shared resource's path on its own: its closing read's one chain",
        );
    }

    // A second external event on the shared resource while both bursts are in flight: again fanned
    // to each Profile independently. No Profile's in-flight burst removes the resource's path from
    // another's provenance (obligation basis).
    let t1 = t0 + SETTLE / 2;
    e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    for pid in [pid_a, pid_b] {
        let pre = match e.profiles().get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre,
            other => panic!("expected Active(PreFire) for {pid:?}, got {other:?}"),
        };
        assert!(
            pre.named.chains().contains(&r_path),
            "{pid:?} is still told the shared resource's path after a mid-burst event — no global \
             filter poisons a co-resident Profile",
        );
    }
}

/// Fixture for the sensor-overflow × Draining-ancestor scenarios. A recursive parent Profile `A` at
/// `/src` is parked in `Draining`, gated by its covered child Profile `D` at `/src/child` which is
/// mid-Standard-burst (its Verify probe still in flight). `A`'s mask speaks for its whole subtree,
/// so its closing reads read the chains of what it was told, not the whole subtree, until it owes
/// that.
struct DrainingFixture {
    e: Engine,
    src: ResourceId,
    pid_parent: ProfileId,
    pid_child: ProfileId,
    sid_parent: SubId,
    /// The tree the parent's burst read, which its baseline lacks `a.rs` of.
    parent_tree: Arc<specter_core::DirSnapshot>,
    /// The fixture clock at the point the parent reached `Draining` (after the quiescence confirm);
    /// subsequent steps reuse it so the scenario stays deterministic.
    parked_at: Instant,
}

/// Build [`DrainingFixture`]. The child Profile is attached *first* so its `ProfileId` takes the
/// earlier slotmap slot — `Engine::profiles().iter()` (the very iterator the Global overflow snapshot
/// consumes) then yields the descendant `D` before the ancestor `A`. That descendant-before-ancestor
/// order is the one that exercises the sweep↔reseed-loop seam: `finish_burst_to_idle(D)`'s Draining
/// sweep releases `A` *before* a reseed loop would otherwise reach `A`. The order is asserted, not
/// assumed, so a future slotmap change cannot silently make the fixture order-lucky.
fn draining_parent_gated_by_child() -> DrainingFixture {
    let mut e = Engine::new();
    let src = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(src, ResourceKind::Dir);
    let child_dir =
        e.tree_mut().ensure_child(src, "child", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(child_dir, ResourceKind::Dir);

    let cfg = SubtreeScan::builder().build();
    let now = Instant::now();

    // Child `D` @ /src/child FIRST — earlier slot ⇒ iterates before `A`.
    let out_c = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "child".into(),
            SubAttachAnchor::Resource(child_dir),
            cfg.clone(),
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_child =
        specter_core::testkit::first_attached_sub(&out_c).expect("attach_sub succeeded");
    let pid_child = e.subs().get(sid_child).unwrap().profile();
    // Drive the child's Seed to a pinned `Idle` baseline (per-Profile, by-id timer steps so the
    // parent Seed below stays untouched).
    let child_seed_done = seed_to_idle(&mut e, pid_child, &dir_snap(&[]), now);

    // Parent `A` @ /src — recursive, so it covers /src/child.
    let out_p = e.step(
        Input::AttachSub(SubAttachRequest::for_anchor(
            "parent".into(),
            SubAttachAnchor::Resource(src),
            cfg,
            MAX_SETTLE,
            SETTLE,
            empty_program(),
            EffectScope::SubtreeRoot,
            DEFAULT_EVENTS,
        )),
        now,
    );
    let sid_parent =
        specter_core::testkit::first_attached_sub(&out_p).expect("attach_sub succeeded");
    let pid_parent = e.subs().get(sid_parent).unwrap().profile();
    // Drive the parent's Seed, rebased strictly past the child Seed's consumed settle window.
    let parent_seed_done = seed_to_idle(&mut e, pid_parent, &dir_snap(&[]), child_seed_done);

    // The descendant-before-ancestor premise — asserted, not assumed.
    let order: Vec<ProfileId> = e.profiles().iter().map(|(id, _)| id).collect();
    let pos = |target: ProfileId| {
        order.iter().position(|&id| id == target).expect("profile present in iteration")
    };
    assert!(
        pos(pid_child) < pos(pid_parent),
        "fixture premise: covered child must iterate before its ancestor \
         (descendant-before-ancestor is the order that drives the \
         sweep↔reseed-loop seam)",
    );

    // Child Standard burst from its own anchor `child_dir`; parent Standard burst from its own anchor
    // `src`. The Seed drives pushed the clock past `now`; rebase the Standard timeline past them.
    let t1 = parent_seed_done + Duration::from_millis(10);
    e.step(Input::FsEvent { resource: child_dir, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    e.step(Input::FsEvent { resource: src, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    // Drain settle timers → both Profiles reach their Verify probe.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut e, t2);

    // Parent stabilises while the child still gates it → Draining: its read shows `a.rs`, which its
    // baseline lacks, for the first time, reopening its window; its closing read a settle on shows
    // nothing new, and the child still being mid-burst routes the parent through
    // `transition_to_draining` instead of firing.
    assert!(
        e.profiles().get(pid_child).unwrap().state().in_active_standard_burst(),
        "child gates the parent before the parent stabilises",
    );
    let parent_tree = dir_snap(&[("a.rs", EntryKind::File, 1)]);
    let parked_at =
        conclude_with(&mut e, pid_parent, || proven(Arc::clone(&parent_tree)), t2 + SETTLE).at;
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Draining),
        ),
        "fixture: parent parked in Draining",
    );
    assert!(
        e.pending_probe_for(pid_child).is_some(),
        "fixture: child's Verify probe still in flight (gating descendant)",
    );

    DrainingFixture { e, src, pid_parent, pid_child, sid_parent, parent_tree, parked_at }
}

#[test]
fn global_overflow_keeps_a_draining_ancestor_owing_its_reconfirm_the_whole_subtree() {
    // Overflow-with-Draining-ancestor regression. A Global sensor overflow lands while `A` is
    // `Draining` and its covered child `D` is mid-burst, with `D` iterating before `A`. The overflow
    // loop processes `D` first: `finish_burst_to_idle(D)`'s Draining sweep releases `A` to
    // `Batching`, on a timer already due. Without the snapshot-time Draining exclusion the loop then
    // reaches `A` (now `Batching`, so an iteration-time phase guard never sees `Draining`), tears
    // it down, and reseeds it — discarding `A`'s verified-stable `current` and the descendant-driven
    // reconfirm. The snapshot-time exclusion removes `A` from the loop entirely, so its due timer
    // takes the single reconfirm read — and the overflow, which put `A`'s view in doubt, owes that
    // read the whole subtree.
    let DrainingFixture { mut e, pid_parent, pid_child, parked_at, .. } =
        draining_parent_gated_by_child();

    assert!(
        e.profiles().get(pid_parent).unwrap().current().is_some(),
        "fixture: Draining ancestor holds a verified-stable `current`",
    );
    assert!(
        e.profiles()
            .get(pid_parent)
            .and_then(specter_core::Profile::pre_fire_burst)
            .is_some_and(|pre| matches!(pre.owed, Owed::Paths(_))),
        "fixture: before the overflow, the ancestor's reconfirm owes the chains it was told",
    );

    let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, parked_at);

    // The overflow step holds no op for the ancestor — the child's finish released it onto a due
    // timer — and its pop one, the reconfirm Probe: never a Cancel, never a second same-owner emit.
    let owner = pid_parent;
    assert!(
        out.probe_ops().iter().all(|op| op.owner() != owner),
        "the overflow step emits nothing for the released ancestor",
    );
    let reconfirm = step_reconfirm(&mut e, pid_parent, parked_at);
    let parent_ops: Vec<&ProbeOp> =
        reconfirm.probe_ops().iter().filter(|op| op.owner() == owner).collect();
    assert_eq!(
        parent_ops.len(),
        1,
        "exactly one probe op for the Draining ancestor (≤1-per-owner)",
    );
    assert!(
        matches!(
            parent_ops[0],
            ProbeOp::Probe {
                request: ProbeRequest::Subtree { obligation: ProofObligation::WholeSubtree, .. }
            }
        ),
        "the single ancestor op is the reconfirm Probe, reading the whole subtree",
    );

    // DISCRIMINATOR. Post-fix `A` stays on the descendant-driven Standard reconfirm the sweep armed.
    // Pre-fix the reseed loop tears it down and it returns as `Seed`. `intent == Standard` is the
    // assertion that fails without the snapshot-time exclusion.
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Verifying { .. })
                    && pre.intent == BurstIntent::Standard,
        ),
        "Draining ancestor reconfirms as Standard — NOT reseeded to Seed",
    );

    // The verified-stable snapshot survived: a reseed would have routed `A` through
    // `finish_burst_to_idle`, discarding it.
    assert!(
        e.profiles().get(pid_parent).unwrap().current().is_some(),
        "ancestor's verified `current` preserved across overflow",
    );

    // Surgical: the in-scope, non-Draining descendant IS still reseeded — the exclusion is
    // Draining-only, not a blanket overflow skip.
    assert!(
        matches!(
            e.profiles().get(pid_child).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), _)
                if pre.intent == BurstIntent::Seed,
        ),
        "non-Draining descendant still reseeded (exclusion is Draining-only)",
    );

    let _ = e.cancel_all_in_flight_probes();
}

#[test]
fn resource_overflow_excludes_draining_ancestor_keeps_reconfirm() {
    // The Resource-scoped arm of the same exclusion. A covered descendant's anchor is always a strict
    // tree-descendant of its ancestor's anchor, and `OverflowScope::Resource(r)` selects the whole
    // subtree rooted at `r` — so a Draining ancestor and its gating descendant are *necessarily*
    // both in scope when `r` is the ancestor's anchor; the descendant cannot be scoped out while
    // the ancestor is scoped in. This pins the `profiles_in_subtree` snapshot path (distinct from
    // the Global `profiles().iter()` path) so the exclusion cannot silently regress to a Global-only
    // filter. The scope-independent properties (≤1-per-owner, `current` preserved, descendant still
    // reseeded) are proven by the Global test and deliberately not repeated here.
    let DrainingFixture { mut e, src, pid_parent, parked_at, .. } =
        draining_parent_gated_by_child();

    e.step(Input::SensorOverflow { scope: OverflowScope::Resource(src) }, parked_at);
    let _ = step_reconfirm(&mut e, pid_parent, parked_at);

    // The discriminator, reached through the Resource snapshot path: the in-scope Draining ancestor
    // is excluded from the reseed and stays on the sweep's Standard reconfirm instead of returning
    // Seed.
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::ReturnToIdle)
                if matches!(pre.phase, PreFirePhase::Verifying { .. })
                    && pre.intent == BurstIntent::Standard,
        ),
        "in-scope Draining ancestor reconfirms as Standard — NOT reseeded",
    );

    let _ = e.cancel_all_in_flight_probes();
}

#[test]
fn overflow_on_draining_reap_ancestor_defers_reap_to_reconfirm() {
    // Reap sub-shape. The Draining ancestor's sole Sub is detached mid-Draining, flipping its
    // burst-finish directive to a deferred `Reap`. A Global overflow then arrives. Without the
    // snapshot-time exclusion the reseed loop reaches the ancestor (the sweep already released it
    // to `Batching`), takes its `will_reap` branch, and `finish_burst_to_idle` honours the directive
    // — the Profile is reaped *inside the overflow step*, before its descendant-driven reconfirm
    // could run. With the exclusion the ancestor stays out of the loop: the sweep releases it onto
    // a timer already due, the `Reap` directive rides through unchanged, and the reap is correctly
    // deferred to that reconfirm's resolution (the standard Draining-exit contract, covered
    // elsewhere).
    let DrainingFixture {
        mut e, pid_parent, pid_child, sid_parent, parent_tree, parked_at, ..
    } = draining_parent_gated_by_child();

    // Detach the ancestor's sole Sub mid-Draining → deferred Reap.
    let _ = e.step(Input::DetachSub(sid_parent), parked_at);
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::Reap { .. })
                if matches!(pre.phase, PreFirePhase::Draining),
        ),
        "fixture: ancestor is Draining with a deferred Reap directive",
    );
    assert!(matches!(
        e.profiles().get(pid_parent).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. }),
    ));

    let out = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, parked_at);

    // DISCRIMINATOR. Post-fix the ancestor is NOT reaped inside the overflow step — it survives as
    // the sweep's reconfirm with the Reap directive intact. Pre-fix the loop's `will_reap` branch
    // reaps it here, so the Profile would already be gone.
    assert!(
        e.profiles().get(pid_parent).is_some(),
        "Draining+Reap ancestor NOT reaped inside the overflow step",
    );
    let reconfirm_step = step_reconfirm(&mut e, pid_parent, parked_at);
    assert!(
        matches!(
            e.profiles().get(pid_parent).unwrap().state(),
            ProfileState::Active(ActiveBurst::PreFire(pre), BurstFinish::Reap { .. })
                if matches!(pre.phase, PreFirePhase::Verifying { .. })
                    && pre.intent == BurstIntent::Standard,
        ),
        "ancestor reconfirms as Standard with the Reap directive preserved",
    );

    let owner = pid_parent;
    assert!(
        out.probe_ops().iter().all(|op| op.owner() != owner),
        "the overflow step emits nothing for the released ancestor (no reap Cancel)",
    );
    let parent_ops: Vec<&ProbeOp> =
        reconfirm_step.probe_ops().iter().filter(|op| op.owner() == owner).collect();
    assert_eq!(parent_ops.len(), 1, "one probe op for the ancestor");
    assert!(
        matches!(parent_ops[0], ProbeOp::Probe { .. }),
        "the single ancestor op is the reconfirm Probe (not a reap Cancel)",
    );

    // The deferred reap completes on the reconfirm's resolution: the child reseed left it non-gating
    // (Seed), so the reconfirm, reading the tree the burst read, settles and `finish_burst_to_idle`
    // honours `Reap`.
    let reconfirm = e.pending_probe_for(pid_parent).expect("ancestor reconfirm probe in flight");
    let _ = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid_parent,
            correlation: reconfirm,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: parent_tree,
                authority: ProofAuthority::Authoritative,
            },
        }),
        parked_at,
    );
    assert!(
        e.profiles().get(pid_parent).is_none(),
        "deferred Reap honoured once the reconfirm resolved — ancestor reaped",
    );
    let _ = e.profiles().get(pid_child); // child untouched by the reap

    let _ = e.cancel_all_in_flight_probes();
}
