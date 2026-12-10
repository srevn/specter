//! Anchor-loss lifecycle: terminal-driven recovery end-to-end.
//!
//! An *observed* loss — an anchor terminal event, or probe `Vanished` — re-enters pending descent
//! at the `watch_root_parent` inside the loss step itself, `witnessed = true`. The descent
//! re-classifies the anchor from the parent listing and materialises into a Seed told the appearance,
//! its read at its birth, whose stable verdict runs where the returned anchor differs from the
//! baseline the loss kept. The replace family pins the consequences: atomic replaces re-fire with
//! post-replace content, save storms debounce to one fire per settle window, repeated terminals loop
//! finalize → descend → Seed safely, a descendant-LCA `Vanished` resolves a live anchor in one hop,
//! and a delete-then-write save parks the descent (narrated) until the create lands.
//!
//! The probe-shape pins: `discard_anchor_state` clears `Profile.kind` at every loss, so a stale kind
//! cannot misroute the recovery probe (`Some(File)` against a recreated-as-Dir slot would emit a
//! wasted `ProbeRequest::AnchorFile`). The two loss flavors then diverge:
//!
//! - **Observed loss**: the parent's directory listing re-classifies the anchor's kind *before* any
//!   anchor probe is emitted — the recovery Seed probes with the freshly-observed shape in both flip
//!   directions (File→Dir ⇒ Subtree; Dir→File ⇒ `AnchorFile`), one anchor probe per recovery.
//! - **Probe `Failed`**: the Profile parks anchorless (`ProfileState::Parked`) with `kind = None`.
//!   A recovery event at the anchor slot re-enters descent through the event-scan recovery arm; the
//!   re-classifying descent feeds the kind-agnostic Subtree arm of the materialised Seed.

use super::{assert_seed_verifying, fire_standard_once};
use specter_core::testkit::{anchor_ok, dir_snapshot, file_leaf, proven, segment_observed};
use specter_core::{
    AnchorClaim, Baseline, ClassSet, Departure, Diagnostic, EntryKind, FsEvent, ProbeFailure,
    ProbeOutcome, ProbeRequest, ProbeResponse, ProfileId, ProfileState, ResourceId, ResourceKind,
    ResourceRole, Sub, SubAttachAnchor, SubId, SubtreeScan,
};
use specter_engine::testkit::{
    MAX_SETTLE, SETTLE, Verify, answer_probe, attach_returning, complete_effect_to_rebasing,
    conclude_with, drain_due, pre_place_dir, probe_requests, seed_to_idle, seed_to_idle_with,
};
use specter_engine::{Engine, Input, StepOutput};
use std::time::{Duration, Instant};

/// [`attach_returning`] at a pre-placed anchor with the suite's recursive `Subtree` config.
fn attach_at(
    engine: &mut Engine, name: &str, anchor: ResourceId, events: ClassSet, max_settle: Duration,
    now: Instant,
) -> (SubId, ProfileId, StepOutput) {
    attach_returning(
        engine,
        name,
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        events,
        max_settle,
        now,
    )
}

/// Pre-place `/watch/app.log` — a File anchor under a Dir parent, the atomic-save fixture shape.
fn place_file_anchor(engine: &mut Engine) -> (ResourceId, ResourceId) {
    let parent = pre_place_dir(engine, &["watch"]);
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "app.log", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::File);
    (parent, anchor)
}

/// One atomic-replace cycle against a single-Profile file watch: the anchor terminal re-enters
/// descent (witnessed) inside the loss step; the rename's parent STRUCTURE notification is absorbed
/// by the descent, whose probe is in flight; the descent finds the replacement (`inode`) and
/// materialises into a Seed told the appearance, its read sent at its birth. Returns (the recovery
/// verdict's step, instant after).
fn replace_cycle(
    engine: &mut Engine, profile: ProfileId, parent: ResourceId, inode: u64, now: Instant,
) -> (StepOutput, Instant) {
    let anchor = engine.profiles().get(profile).unwrap().resource();
    let t1 = now + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t1);
    {
        let live = engine.profiles().get(profile).expect("profile survives anchor loss");
        assert!(
            matches!(live.state(), ProfileState::Pending(_)),
            "observed loss re-enters descent in the loss step itself",
        );
        assert!(live.view().is_none());
    }
    // Parent STRUCTURE event (the rename's dir notification): the live descent absorbs it — the latch
    // is already set and the in-flight gate drops the re-probe.
    let t2 = t1 + Duration::from_millis(1);
    let _ = engine.step(
        Input::FsEvent { resource: parent, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        t2,
    );
    // Descent finds the replacement file -> materialize -> a Seed told the appearance.
    let out = answer_probe(engine, profile, segment_observed(Some(EntryKind::File)), t2);
    assert!(out.effects().is_empty(), "descent itself never fires");
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "the Seed's read leaves with the materialization"
    );
    // The Seed's first read is over no view, which reopens its window; the read a `settle` on folds
    // the recovery verdict.
    let Verify { out: verdict, at } =
        conclude_with(engine, profile, || anchor_ok(file_leaf(EntryKind::File, inode)), t2);
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Idle | ProfileState::Active(_, _)
    ));
    (verdict, at + SETTLE)
}

#[test]
fn recovery_from_file_to_dir_anchor_uses_subtree_probe() {
    // Multi-Profile sharing a File-classified anchor. Profile P loses its anchor via probe Vanished;
    // `discard_anchor_state` clears `kind`. With Q's anchor claim keeping the watch alive, a
    // subsequent FsEvent at the anchor routes through `drive_burst` into `start_seed_burst` for P
    // (Idle, view=None). Post-fix: kind=None, start_seed_burst routes through the kind-agnostic
    // Subtree arm — recovery in one round-trip via descent regardless of the recreated anchor's
    // shape. Pre-fix the cached `Some(File)` misrouted as a `ProbeRequest::AnchorFile` and wasted a
    // round-trip.
    let mut engine = Engine::new();
    let parent = engine.tree_mut().ensure_root("var", ResourceRole::User);
    engine.tree_mut().set_kind(parent, ResourceKind::Dir);
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "log", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::File);

    // Q first — completes its Seed (File anchor → AnchorOk) → Idle, kind=Some(File).
    let t_q = Instant::now();
    let (_sub_q, profile_q, out_q) = attach_at(
        &mut engine,
        "Q",
        anchor,
        ClassSet::EMPTY,
        MAX_SETTLE + Duration::from_secs(1),
        t_q,
    );
    assert!(probe_requests(&out_q).next().is_some(), "a Seed reads at its birth");
    let _ =
        seed_to_idle_with(&mut engine, profile_q, anchor_ok(file_leaf(EntryKind::File, 1)), t_q);
    assert_eq!(engine.profiles().get(profile_q).unwrap().kind(), Some(ResourceKind::File));

    // P next, its Seed's read in flight from the attach. Attach strictly after Q's two settle
    // windows.
    let t_p = t_q + SETTLE * 3;
    let (_sub_p, profile_p, out_p) =
        attach_at(&mut engine, "P", anchor, ClassSet::EMPTY, MAX_SETTLE, t_p);
    assert!(probe_requests(&out_p).next().is_some(), "a Seed reads at its birth");
    // `Profile.kind` is pinned at construction from the anchor's classified kind, independent of
    // the Seed.
    assert_eq!(engine.profiles().get(profile_p).unwrap().kind(), Some(ResourceKind::File));
    // Both Profiles claim the anchor → watch_demand = 2 (each claim is installed at attach by
    // `seed_at_anchor`, before the Seed).
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 2);

    // Answer P's first read Vanished. discard_anchor_state clears P.kind, P.view, P.baseline,
    // P.anchor_claim. Vanished terminates the Seed on its first response.
    assert_seed_verifying(&engine, profile_p);
    answer_probe(&mut engine, profile_p, ProbeOutcome::Vanished, t_p);
    let live_p = engine.profiles().get(profile_p).expect("P alive");
    assert!(live_p.kind().is_none(), "P.kind cleared by discard_anchor_state");
    assert!(live_p.view().is_none());
    assert!(!matches!(live_p.baseline(), Baseline::Snapshot(_)));
    assert_eq!(live_p.anchor_claim(), AnchorClaim::None);
    assert!(
        matches!(live_p.state(), ProfileState::Pending(_)),
        "observed loss re-enters descent in the loss step itself",
    );
    // Q's claim keeps the anchor alive.
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);

    // Answer the loss step's descent probe: the segment re-classifies the anchor from the live
    // filesystem — `log` is a Dir now. Materialization re-reads kind from the segment, so the stale
    // `Some(File)` cannot leak into the recovery probe's shape: the witnessed descent opens a Seed
    // told the appearance, whose read leaves with the materialization through the Subtree arm, where
    // a stale `Some(File)` would have emitted a `ProbeRequest::AnchorFile`.
    let mat_at = t_p + SETTLE;
    let mat_out =
        answer_probe(&mut engine, profile_p, segment_observed(Some(EntryKind::Dir)), mat_at);
    assert_eq!(
        engine.profiles().get(profile_p).unwrap().kind(),
        Some(ResourceKind::Dir),
        "kind re-classified from the parent's directory listing",
    );
    let probe_p = probe_requests(&mat_out)
        .find(|request| request.owner() == profile_p)
        .expect("P emits a recovery Seed probe");
    assert!(
        matches!(probe_p, ProbeRequest::Subtree { .. }),
        "freshly-observed Dir routes recovery through the Subtree probe; got {probe_p:?}",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn recovery_from_dir_to_file_anchor_bounded_to_one_round_trip() {
    // The Dir→File flip direction: the loss step's descent re-classifies the anchor as a File from
    // the parent listing, so the recovery Seed probes `AnchorFile` — the cheap lstat shape — and
    // the recovery stays bounded at one anchor probe.
    let mut engine = Engine::new();
    let parent = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(parent, ResourceKind::Dir);
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "build", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    // Q's Seed (Dir anchor → SubtreeProven) → Idle.
    let t_q = Instant::now();
    let (_sub_q, profile_q, out_q) = attach_at(
        &mut engine,
        "Q",
        anchor,
        ClassSet::EMPTY,
        MAX_SETTLE + Duration::from_secs(1),
        t_q,
    );
    assert!(probe_requests(&out_q).next().is_some(), "a Seed reads at its birth");
    let _ = seed_to_idle(&mut engine, profile_q, &dir_snapshot(&[]), t_q);

    // P attaches strictly after Q's two settle windows. `Profile.kind` is pinned at construction
    // from the anchor's classified kind, independent of the Seed's read.
    let t_p = t_q + SETTLE * 3;
    let (_sub_p, profile_p, out_p) =
        attach_at(&mut engine, "P", anchor, ClassSet::EMPTY, MAX_SETTLE, t_p);
    assert!(probe_requests(&out_p).next().is_some(), "a Seed reads at its birth");
    assert_eq!(engine.profiles().get(profile_p).unwrap().kind(), Some(ResourceKind::Dir));

    // Answer P's first read Vanished. The loss step clears P.kind and re-enters descent at the
    // parent.
    assert_seed_verifying(&engine, profile_p);
    answer_probe(&mut engine, profile_p, ProbeOutcome::Vanished, t_p);
    assert!(engine.profiles().get(profile_p).unwrap().kind().is_none());
    assert!(matches!(engine.profiles().get(profile_p).unwrap().state(), ProfileState::Pending(_)));

    // The descent probe re-classifies the anchor: `build` is a File now. Materialization opens a
    // Seed told the appearance, whose read leaves with it. The bound: P's recovery emits exactly
    // one anchor probe, and the freshly-observed File routes it through the cheap `AnchorFile` lstat
    // shape.
    let mat_at = t_p + SETTLE;
    let mat_out =
        answer_probe(&mut engine, profile_p, segment_observed(Some(EntryKind::File)), mat_at);
    assert_eq!(
        engine.profiles().get(profile_p).unwrap().kind(),
        Some(ResourceKind::File),
        "kind re-classified from the descent probe's segment answer",
    );
    assert_eq!(
        probe_requests(&mat_out).count(),
        1,
        "exactly one anchor probe emitted for P during recovery",
    );
    let probe_p = probe_requests(&mat_out).next().expect("recovery probe emitted");
    assert!(
        matches!(probe_p, ProbeRequest::AnchorFile { .. }),
        "Dir→File recovery probes the freshly-observed File shape; got {probe_p:?}",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn anchor_loss_via_probe_failed_clears_kind_and_recovers_via_subtree() {
    // Mirror of `recovery_from_file_to_dir_anchor_uses_subtree_probe` for the Failed dispatch path.
    // dispatch_pre_fire_failed shares the helper; the post-recovery probe must be Subtree.
    let mut engine = Engine::new();
    let parent = engine.tree_mut().ensure_root("var", ResourceRole::User);
    engine.tree_mut().set_kind(parent, ResourceKind::Dir);
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "log", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::File);

    // Q's Seed (File anchor → AnchorOk) → Idle.
    let t_q = Instant::now();
    let (_sub_q, profile_q, out_q) = attach_at(
        &mut engine,
        "Q",
        anchor,
        ClassSet::EMPTY,
        MAX_SETTLE + Duration::from_secs(1),
        t_q,
    );
    assert!(probe_requests(&out_q).next().is_some(), "a Seed reads at its birth");
    let _ =
        seed_to_idle_with(&mut engine, profile_q, anchor_ok(file_leaf(EntryKind::File, 1)), t_q);

    // P attaches strictly after Q's two settle windows, its Seed reading at its birth.
    let t_p = t_q + SETTLE * 3;
    let (_sub_p, profile_p, out_p) =
        attach_at(&mut engine, "P", anchor, ClassSet::EMPTY, MAX_SETTLE, t_p);
    assert!(probe_requests(&out_p).next().is_some(), "a Seed reads at its birth");

    // Answer P's first read Failed. dispatch_pre_fire_failed clears P.kind and terminates the Seed
    // on its first response.
    assert_seed_verifying(&engine, profile_p);
    answer_probe(
        &mut engine,
        profile_p,
        ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }),
        t_p,
    );
    assert!(engine.profiles().get(profile_p).unwrap().kind().is_none());

    // The park left P `Parked`-anchorless. A recovery FsEvent at the anchor slot routes through the
    // event-scan recovery arm (which selects a `Parked` Profile whose own anchor slot is the event
    // resource) into a Pending descent — the descent probe materializes at the parent prefix.
    let recovery_t0 = t_p + SETTLE;
    let recovery_out = engine.step(
        Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::CONTENT) },
        recovery_t0,
    );
    assert!(
        matches!(engine.profiles().get(profile_p).unwrap().state(), ProfileState::Pending(_)),
        "recovery from a probe-Failed park re-enters descent",
    );
    assert_eq!(
        probe_requests(&recovery_out).count(),
        1,
        "the recovery descent probes the parent prefix immediately",
    );

    // The descent re-classifies the anchor as a Dir (File→Dir flip) → cold Seed (unwitnessed
    // recovery). The Seed's read at its birth materializes inline with the descent's terminal
    // response and must be Subtree-shaped: the Failed-driven discard left kind=None, and the descent
    // observed a Dir.
    let settle_out =
        answer_probe(&mut engine, profile_p, segment_observed(Some(EntryKind::Dir)), recovery_t0);
    let probe_p = probe_requests(&settle_out)
        .find(|request| request.owner() == profile_p)
        .expect("P emits a recovery Seed probe");
    assert!(matches!(probe_p, ProbeRequest::Subtree { .. }));
    let _ = engine.cancel_all_probes();
}

/// A static file watch replaced atomically runs where its return differs from the baseline: the
/// replacement differs from the baseline its first read pinned, which the loss keeps, so it runs
/// once the settle window passes.
#[test]
fn replace_of_anchor_runs_where_its_return_differs_from_the_baseline() {
    let mut engine = Engine::new();
    let (parent, anchor) = place_file_anchor(&mut engine);

    let now = Instant::now();
    let (sub, profile, _) =
        attach_at(&mut engine, "static", anchor, ClassSet::DEFAULT_SUBTREE_ROOT, MAX_SETTLE, now);
    let t0 = seed_to_idle_with(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 1)), now);

    // Replace 1 -> 2: the replacement differs from the baseline, so it runs.
    let (verdict, t1) = replace_cycle(&mut engine, profile, parent, 2, t0 + SETTLE);
    assert_eq!(verdict.effects().len(), 1, "the replace runs");
    assert!(engine.subs().get(sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0));

    // Drain the fire cycle: effect Ok -> rebase -> Idle.
    let _ = complete_effect_to_rebasing(&mut engine, &verdict.effects()[0], t1);
    let _ = answer_probe(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 2)), t1);
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
    let _ = engine.cancel_all_probes();
}

/// Ordering race: the rename's parent STRUCTURE notification often *precedes* the anchor terminal.
/// The early parent event is a no-op against a healthy Profile (anchor present — not a recovery
/// candidate), and the terminal itself then drives the descent, so recovery completes with NO
/// post-terminal parent event at all — the live-daemon stall is structurally dead.
#[test]
fn parent_event_before_terminal_still_recovers_and_fires() {
    let mut engine = Engine::new();
    let (parent, anchor) = place_file_anchor(&mut engine);

    let now = Instant::now();
    let (sub, profile, _) = attach_at(
        &mut engine,
        "ordering-race",
        anchor,
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let t0 = seed_to_idle_with(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 1)), now);
    let t1 = fire_standard_once(&mut engine, sub, anchor, 2, t0 + SETTLE);

    // The parent notification lands FIRST: the Profile is still healthy, so nothing moves.
    let t2 = t1 + Duration::from_millis(10);
    let _ = engine.step(
        Input::FsEvent { resource: parent, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        t2,
    );
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
    assert!(engine.pending_probe_for(profile).is_none());

    // The terminal lands second — and is itself the recovery driver. No further parent event is
    // delivered for the rest of the test.
    let t3 = t2 + Duration::from_millis(1);
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t3);
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)));
    let out = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), t3);
    assert!(out.effects().is_empty());
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || anchor_ok(file_leaf(EntryKind::File, 3)), t3);
    assert_eq!(out.effects().len(), 1, "recovery fires with no post-terminal parent event");
    let _ = engine.cancel_all_probes();
}

/// `dispatch_pre_fire_vanished` (Standard route) at a descendant LCA while the anchor survives: an
/// `rm -rf` racing the walk yields `Vanished` at the LCA descendant. The descent resolves the
/// ambiguity in one hop — the anchor re-materializes from the parent listing and the triggered Seed
/// fires (the `rm` was a change) instead of the watch parking dead.
#[test]
fn standard_vanished_at_descendant_lowest_common_ancestor_recovers_live_anchor_and_fires() {
    let mut engine = Engine::new();
    let dir = pre_place_dir(&mut engine, &["watch", "data"]);
    let now = Instant::now();
    let (sub, profile, _) = attach_at(
        &mut engine,
        "descendant-lca",
        dir,
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let t0 = seed_to_idle_with(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("f.txt", EntryKind::File, 1)])),
        now,
    );
    let child =
        engine.tree().find(Some(dir), "f.txt").expect("per-file reconcile created the child slot");

    // A change at the child opens a Standard burst whose closing read — and probe target — roots at
    // the child itself.
    let t1 = t0 + SETTLE;
    let _ = engine
        .step(Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let _ = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, t2);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)),
        "descendant-LCA Vanished re-enters descent rather than parking a dead watch",
    );

    // The descent probe shows the anchor alive: re-materialize -> a Seed told the appearance, its
    // read at its birth and its closing read a settle on -> the rm's change fires once settled.
    let out = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t2);
    assert!(out.effects().is_empty());
    let Verify { out, .. } = conclude_with(&mut engine, profile, || proven(dir_snapshot(&[])), t2);
    assert_eq!(
        out.effects().len(),
        1,
        "the interrupted change still fires after the one-hop recovery",
    );
    assert!(engine.subs().get(sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0));
    let _ = engine.cancel_all_probes();
}

/// Save storm: N replace cycles inside one settle window debounce to exactly one fire — each terminal
/// lands while the previous cycle's Seed reads, loops finalize → descend → Seed, and only the last
/// save's Seed survives its settle window.
#[test]
fn replace_storm_within_settle_window_fires_once() {
    let mut engine = Engine::new();
    let (_parent, anchor) = place_file_anchor(&mut engine);

    let now = Instant::now();
    let (sub, profile, _) =
        attach_at(&mut engine, "storm", anchor, ClassSet::DEFAULT_SUBTREE_ROOT, MAX_SETTLE, now);
    let t0 = seed_to_idle_with(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 1)), now);

    // Three replaces 10ms apart — all inside one settle window. The anchor's slot id is stable across
    // replaces ((parent, segment) identity).
    let mut t = t0 + SETTLE;
    let mut fired_during_storm = 0;
    for _ in 0..3 {
        t += Duration::from_millis(10);
        let _ = engine
            .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t);
        assert!(
            matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)),
            "every terminal in the storm re-enters descent",
        );
        let out = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), t);
        fired_during_storm += out.effects().len();
        assert!(
            engine.pending_probe_for(profile).is_some(),
            "each cycle's Seed reads at its birth"
        );
    }
    assert_eq!(fired_during_storm, 0, "nothing fires inside the storm");

    // The storm ends; the last save's Seed survives its settle window -> exactly one fire, with
    // the last save's content.
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || anchor_ok(file_leaf(EntryKind::File, 4)), t);
    assert_eq!(out.effects().len(), 1, "the storm debounces to one fire");
    assert!(engine.subs().get(sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0));
    let _ = engine.cancel_all_probes();
}

/// A repeated terminal during the recovery Seed's *Verifying* phase: the loss wrapper cancels the
/// armed verify slot (tripwire-safe), re-enters descent with a fresh correlation, the cancelled
/// walk's late response drops stale without disturbing the descent, and the last save fires exactly
/// once.
#[test]
fn repeated_terminal_mid_verifying_cancels_and_recovers() {
    let mut engine = Engine::new();
    let (_parent, anchor) = place_file_anchor(&mut engine);

    let now = Instant::now();
    let (sub, profile, _) = attach_at(
        &mut engine,
        "mid-verify",
        anchor,
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let t0 = seed_to_idle_with(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 1)), now);

    // First replace: descend, materialize (inode 2) -> the Seed's read in flight from its birth, an
    // armed probe slot.
    let t1 = t0 + SETTLE;
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t1);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), t1);
    let t2 = t1 + SETTLE * 2;
    let stale_correlation =
        engine.pending_probe_for(profile).expect("recovery Seed verify probe in flight");

    // Second terminal lands mid-Verifying: cancel the armed slot, re-enter descent with a fresh
    // correlation.
    let t3 = t2 + Duration::from_millis(1);
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t3);
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)));
    let descent_correlation =
        engine.pending_probe_for(profile).expect("descent probe re-armed by the second loss");
    assert_ne!(descent_correlation, stale_correlation, "fresh correlation minted");

    // The cancelled walk's late response drops stale; the descent is undisturbed.
    let out = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation: stale_correlation,
            outcome: anchor_ok(file_leaf(EntryKind::File, 2)),
        }),
        t3,
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. })),
        "late verify response drops stale",
    );
    assert_eq!(engine.pending_probe_for(profile), Some(descent_correlation));

    // Recovery completes against the second replacement -> exactly one fire.
    let out = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), t3);
    assert!(out.effects().is_empty());
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || anchor_ok(file_leaf(EntryKind::File, 3)), t3);
    assert_eq!(out.effects().len(), 1, "the last save fires exactly once");
    assert!(engine.subs().get(sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0));
    let _ = engine.cancel_all_probes();
}

/// A non-atomic delete-then-write save: the witnessed descent finds the prefix but not the awaited
/// segment and parks — narrated via `PendingPathAwaitingSegment` (witnessed descents only;
/// attach-time descents park silently as their steady state) — then the create's parent notification
/// re-probes, the advance does not narrate, and the latched recovery still owes — and fires — the
/// save's fire.
#[test]
fn delete_then_write_parks_narrated_then_recovers() {
    let mut engine = Engine::new();
    let (parent, anchor) = place_file_anchor(&mut engine);

    let now = Instant::now();
    let (_sub, profile, _) = attach_at(
        &mut engine,
        "del-then-write",
        anchor,
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let t0 = seed_to_idle_with(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 1)), now);

    // The delete: the loss step re-enters descent witnessed; the write hasn't landed yet, so the
    // parent listing lacks the segment — the descent parks, narrated.
    let t1 = t0 + SETTLE;
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) }, t1);
    let parked = answer_probe(&mut engine, profile, segment_observed(None), t1);
    assert!(
        parked.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::PendingPathAwaitingSegment { profile: p, prefix, segment }
                if *p == profile && *prefix == parent && segment == "app.log",
        )),
        "witnessed park narrates the awaited segment; got {:?}",
        parked.diagnostics,
    );
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)));
    assert!(engine.pending_probe_for(profile).is_none(), "parked descent awaits the next event");

    // The write lands: the parent notification re-probes; the advancing response materialises a Seed
    // told the appearance, its read at its birth, without narrating a park.
    let t2 = t1 + Duration::from_millis(5);
    let _ = engine.step(
        Input::FsEvent { resource: parent, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        t2,
    );
    let advanced = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), t2);
    assert!(
        !advanced
            .diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::PendingPathAwaitingSegment { .. })),
        "an advancing response never narrates a park",
    );
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "the Seed's read leaves with the materialization"
    );

    // The latch persisted through the park: the recovery owes — and fires — the save's fire.
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || anchor_ok(file_leaf(EntryKind::File, 2)), t2);
    assert_eq!(out.effects().len(), 1, "the delete-then-write save fires once recovered");
    let _ = engine.cancel_all_probes();
}
