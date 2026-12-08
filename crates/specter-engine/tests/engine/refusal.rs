use specter_core::testkit::{PRESSURE, covered_at, dir_snapshot, dir_snapshot_nested, refused};
use specter_core::{
    AnchorClaim, ClaimKind, ClassSet, ContribKey, Departure, Diagnostic, FsEvent, Input, ProbeOp,
    ProbeOutcome, ProbeResponse, ProfileState, ResourceKind, ResourceRole, SubAttachAnchor,
    SubtreeScan, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    MAX_SETTLE, SETTLE, attach, attach_returning, attach_seeded, first_probe_correlation,
    pre_place_dir, seed_to_idle,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ───────────────────────────────────────────────────────────────────────
// Anchor case — single Profile
// ───────────────────────────────────────────────────────────────────────

#[test]
fn anchor_claim_purged_then_detach_no_panic() {
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);

    let t0 = Instant::now();
    let (sub, profile) = attach(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), t0);
    assert_eq!(engine.profiles().get(profile).unwrap().anchor_claim(), AnchorClaim::Held);
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 1);

    // Reject the kernel watch on the anchor.
    let purge_out = engine.step(refused(root, PRESSURE), Instant::now());

    // Anchor claim cleared; counter zeroed.
    assert_eq!(engine.profiles().get(profile).unwrap().anchor_claim(), AnchorClaim::None);
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 0);
    // ProfileClaimPurged{Anchor} surfaces.
    assert!(
        purge_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileClaimPurged {
                profile: p, claim, resource, ..
            } if *p == profile
                && *claim == ClaimKind::Anchor
                && *resource == root)),
        "ProfileClaimPurged{{Anchor}} emitted",
    );

    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped cleanly");
}

// ───────────────────────────────────────────────────────────────────────
// Anchor case — multi-Profile (transitive bug surface)
// ───────────────────────────────────────────────────────────────────────

#[test]
fn anchor_claim_purged_for_two_profiles_clears_kind_on_both() {
    // Two Profiles share an anchor classified as Dir. WatchOpRejected on the anchor purges the kernel
    // watch and runs `lose_anchor` for each anchor claimer; the helper's `discard_anchor_state` must
    // clear `Profile.kind` on each so any subsequent recovery uses the safe Subtree fallback rather
    // than misrouting against a recreated anchor of a different shape.
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);

    let t_p = Instant::now();
    let (_sub_p, profile_p) = attach(
        &mut engine,
        "P",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t_p,
    );
    let t_q = t_p + SETTLE * 4;
    let (_sub_q, profile_q) = attach(
        &mut engine,
        "Q",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE + Duration::from_secs(1),
        t_q,
    );
    // Each Seed burst is driven on its own settle timer (the helper steps only the named Profile's
    // Batching id), so P and Q never cross-fire despite sharing the anchor.
    let _ = seed_to_idle(&mut engine, profile_p, &dir_snapshot(&[]), t_p);
    let _ = seed_to_idle(&mut engine, profile_q, &dir_snapshot(&[]), t_q);

    // Pre-condition: both Profiles cache the anchor's kind.
    assert_eq!(engine.profiles().get(profile_p).unwrap().kind(), Some(ResourceKind::Dir));
    assert_eq!(engine.profiles().get(profile_q).unwrap().kind(), Some(ResourceKind::Dir));

    let _ = engine.step(refused(root, PRESSURE), Instant::now());

    assert!(
        engine.profiles().get(profile_p).unwrap().kind().is_none(),
        "P's kind cleared by WatchOpRejected anchor purge",
    );
    assert!(
        engine.profiles().get(profile_q).unwrap().kind().is_none(),
        "Q's kind cleared by WatchOpRejected anchor purge",
    );
    // Sibling assertion that the existing claim-side discipline is also intact — both anchor claims
    // released, counter zeroed.
    assert_eq!(engine.profiles().get(profile_p).unwrap().anchor_claim(), AnchorClaim::None);
    assert_eq!(engine.profiles().get(profile_q).unwrap().anchor_claim(), AnchorClaim::None);
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 0);
}

#[test]
fn anchor_claim_purged_for_two_profiles_each_no_panic() {
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);

    let t_p = Instant::now();
    let (sub_p, profile_p) = attach(
        &mut engine,
        "P",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t_p,
    );
    let t_q = t_p + SETTLE * 4;
    let (_sub_q, profile_q) = attach(
        &mut engine,
        "Q",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE + Duration::from_secs(1),
        t_q,
    );
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 2);
    // Per-Profile settle stepping keeps P and Q from cross-firing.
    let _ = seed_to_idle(&mut engine, profile_p, &dir_snapshot(&[]), t_p);
    let _ = seed_to_idle(&mut engine, profile_q, &dir_snapshot(&[]), t_q);

    // Reject the kernel watch.
    let purge_out = engine.step(refused(root, PRESSURE), Instant::now());

    // Both claims cleared.
    assert_eq!(engine.profiles().get(profile_p).unwrap().anchor_claim(), AnchorClaim::None);
    assert_eq!(engine.profiles().get(profile_q).unwrap().anchor_claim(), AnchorClaim::None);
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 0);

    // Two anchor purge diagnostics surface.
    let anchor_purge_count = purge_out
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            matches!(diagnostic, Diagnostic::ProfileClaimPurged {
            claim: ClaimKind::Anchor, resource, ..
        } if *resource == root)
        })
        .count();
    assert_eq!(anchor_purge_count, 2, "one purge per Profile");

    let seed_vanished_p = engine.step(
        Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
        Instant::now(),
    );
    // No panic. Profile P (Idle, anchor_claim=None) is left alone by covering_profiles' filter
    // (P.state is Idle, not Pending, so it would normally route through lose_anchor). But wait —
    // covering_profiles still includes Idle Profiles. The route is lose_anchor(P) which is a no-op
    // because anchor_claim is already None (post-purge) and was_active is false (state is Idle, not
    // Active). So it's a clean no-op.
    let _ = seed_vanished_p;

    // Detach P; assert clean reap.
    let _ = engine.step(Input::DetachSub(sub_p), Instant::now());
    assert!(engine.profiles().get(profile_p).is_none());
    // Q remains alive.
    assert!(engine.profiles().get(profile_q).is_some());
}

// ───────────────────────────────────────────────────────────────────────
// Watch-root parent case
// ───────────────────────────────────────────────────────────────────────

#[test]
fn watch_root_parent_claim_purged_then_reap_no_panic() {
    let mut engine = Engine::new();
    // Build a parent / anchor pair.
    let parent = engine.tree_mut().ensure_root("var", ResourceRole::User);
    engine.tree_mut().set_kind(parent, ResourceKind::Dir);
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "log", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    let t0 = Instant::now();
    let (sub, profile) = attach(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), t0);
    // The attach installed the watch-root parent claim; parent has +1 STRUCTURE.
    assert_eq!(engine.profiles().get(profile).unwrap().watch_root_parent(), Some(parent));
    assert_eq!(engine.tree().get(parent).unwrap().watch_demand(), 1);
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);

    // Reject the kernel watch on the parent (not the anchor).
    let purge_out = engine.step(refused(parent, PRESSURE), Instant::now());

    // Parent's flag cleared on the Profile; anchor stays watched.
    assert_eq!(engine.profiles().get(profile).unwrap().watch_root_parent(), None);
    assert_eq!(engine.tree().get(parent).map_or(0, specter_core::Resource::watch_demand), 0);
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);

    // Diagnostic surfaces.
    assert!(
        purge_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileClaimPurged {
                profile: p, claim, resource, ..
            } if *p == profile
                && *claim == ClaimKind::WatchRootParent
                && *resource == parent)),
        "ProfileClaimPurged{{WatchRootParent}} emitted",
    );

    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped cleanly");
}

// ───────────────────────────────────────────────────────────────────────
// Descent prefix case (regression-pinning the existing path)
// ───────────────────────────────────────────────────────────────────────

#[test]
fn descent_prefix_claim_purged_then_anchor_appears_no_recovery() {
    // Pending Profile with prefix=/foo. WatchOpRejected at /foo purges the descent. The Profile parks
    // (`ProfileState::Parked`); operator restart is required to recover (no automatic recovery via
    // parent's structure change because the parent watch failed).
    let mut engine = Engine::new();
    let foo = pre_place_dir(&mut engine, &["foo"]);

    let (_, profile, attach_out) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Path(PathBuf::from("/foo/bar")),
        SubtreeScan::builder().build(),
        ClassSet::EMPTY,
        MAX_SETTLE,
        Instant::now(),
    );
    let initial_correlation = first_probe_correlation(&attach_out).expect("descent probe");
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)));

    // Reject the kernel watch on the descent prefix.
    let purge_out = engine.step(refused(foo, PRESSURE), Instant::now());

    // The descent's claim purged — the Profile parks (no recovery channel).
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Parked));
    // Cancel + ProfileClaimPurged{DescentPrefix} surface.
    assert!(
        purge_out
            .probe_ops()
            .iter()
            .any(|op| matches!(op, ProbeOp::Cancel { owner } if *owner == profile)),
        "in-flight descent probe cancelled",
    );
    assert!(
        purge_out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileClaimPurged {
                profile: p, claim, resource, ..
            } if *p == profile
                && *claim == ClaimKind::DescentPrefix
                && *resource == foo)),
        "ProfileClaimPurged{{DescentPrefix}} emitted",
    );

    // Late ProbeResponse for the cancelled correlation drops cleanly.
    let late = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation: initial_correlation,
            outcome: ProbeOutcome::Vanished,
        }),
        Instant::now(),
    );
    assert!(late.diagnostics.iter().any(|d| matches!(d, Diagnostic::StaleProbeResponse { .. })));
}

// ───────────────────────────────────────────────────────────────────────
// The slot's mark
// ───────────────────────────────────────────────────────────────────────

/// A refusal unbinds its slot and keeps a view's claim on it: the anchor's purge asks no narrowed
/// union of the refused watch, the outer watch's entry stays claimed, and the next claim to arrive
/// asks.
#[test]
fn a_refusal_unbinds_its_slot_and_keeps_a_views_claim() {
    let mut engine = Engine::new();
    let w = pre_place_dir(&mut engine, &["p", "w"]);
    let p = engine.tree().parent(w).expect("w's parent");
    let scan = SubtreeScan::builder().build();
    let start = Instant::now();
    let _ = attach_seeded(
        &mut engine,
        "inner",
        SubAttachAnchor::Resource(w),
        scan.clone(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        &dir_snapshot(&[]),
        start,
    );
    let (_, outer, at) = attach_seeded(
        &mut engine,
        "outer",
        SubAttachAnchor::Resource(p),
        scan.clone(),
        ClassSet::STRUCTURE,
        MAX_SETTLE,
        &dir_snapshot_nested(&[("w", covered_at(2, &[]))]),
        start,
    );

    let out = engine.step(refused(w, PRESSURE), at);

    assert!(
        !out.watch_ops
            .iter()
            .any(|op| matches!(op, WatchOp::Watch { resource, .. } if *resource == w)),
        "no narrowed union is asked of the refused watch: {:?}",
        out.watch_ops,
    );
    let claims: Vec<ContribKey> =
        engine.tree().get(w).expect("the view holds w").contributions().keys().copied().collect();
    assert_eq!(claims, [ContribKey::Descendant(outer)], "the view's claim stays");

    let (_, late, attach) = attach_returning(
        &mut engine,
        "late",
        SubAttachAnchor::Resource(w),
        scan,
        ClassSet::STRUCTURE,
        MAX_SETTLE,
        at,
    );
    assert!(
        attach.watch_ops.iter().any(|op| matches!(
            op,
            WatchOp::Watch { resource, asker: Some(key), .. }
                if *resource == w && *key == ContribKey::Anchor(late)
        )),
        "the next claim to arrive asks: {:?}",
        attach.watch_ops,
    );
    let _ = engine.cancel_all_probes();
}
