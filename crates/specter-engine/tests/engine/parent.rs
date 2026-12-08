//! Watch-root-parent infrastructure. Each User Profile contributes a `+1` `watch_demand` to its
//! parent Resource so the engine can detect rename/delete of the anchor itself; the contribution is
//! released on `detach_sub` reap.

use specter_core::testkit::dir_snapshot;
use specter_core::{
    Input, ResourceKind, ResourceRole, SubAttachAnchor, SubAttachRequest, SubtreeScan, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{MAX_SETTLE, NO_EVENTS, anchor_request, attach, seed_to_idle};
use std::num::NonZeroU32;
use std::time::Instant;

#[test]
fn attach_sub_creates_watch_root_parent_contribution() {
    // Tree has /root and /root/src. attach_sub at /root/src; /root's watch_demand bumps; /root/src
    // watch_demand bumps; Profile records /root as its watch_root_parent.
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("root", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);
    let src =
        engine.tree_mut().ensure_child(root, "src", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(src, ResourceKind::Dir);

    let (_, profile) = attach(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(src),
        SubtreeScan::builder().build(),
        NO_EVENTS,
        MAX_SETTLE,
        Instant::now(),
    );

    assert_eq!(engine.tree().get(src).unwrap().watch_demand(), 1, "anchor watched");
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 1, "watch_root_parent contributes");
    assert_eq!(
        engine.profiles().get(profile).unwrap().watch_root_parent(),
        Some(root),
        "Profile caches its watch_root_parent",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn root_anchor_has_no_watch_root_parent() {
    // attach_sub at /src directly (no parent in Tree). watch_root_parent stays None — root rename
    // detection is unavailable.
    let mut engine = Engine::new();
    let src = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(src, ResourceKind::Dir);
    let (_, profile) = attach(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(src),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        NO_EVENTS,
        MAX_SETTLE,
        Instant::now(),
    );
    assert!(engine.profiles().get(profile).unwrap().watch_root_parent().is_none());
    let _ = engine.cancel_all_probes();
}

#[test]
fn detach_sub_releases_watch_root_parent_contribution() {
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("root", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);
    let src =
        engine.tree_mut().ensure_child(root, "src", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(src, ResourceKind::Dir);

    let now = Instant::now();
    let (sub, profile) = attach(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(src),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );

    // Drive Seed → Idle.
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 1);

    // Detach. The detach releases the anchor's contribution and the watch-root parent's contribution;
    // `Tree::try_reap` cascades up from the now-orphaned anchor and reaps `/root` in the same step
    // (no other claims). Both slots emit `Unwatch` on the way out.
    let out = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(
        engine.tree().get(root).is_none_or(|r| r.watch_demand() == 0),
        "/root's watch_demand back to 0 (or slot reaped by the cascade)",
    );
    let unwatch_count =
        out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Unwatch { .. })).count();
    // One Unwatch each for anchor and watch_root_parent (sorted by id).
    assert!(unwatch_count >= 2, "anchor + parent both unwatched");
}

#[test]
fn multiple_profiles_share_one_watch_root_parent() {
    // Sub A at /root/srcA, Sub B at /root/srcB. Both register /root as watch_root_parent. /root's
    // watch_demand = 2.
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("root", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);
    let src_a =
        engine.tree_mut().ensure_child(root, "srcA", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(src_a, ResourceKind::Dir);
    let src_b =
        engine.tree_mut().ensure_child(root, "srcB", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(src_b, ResourceKind::Dir);

    let now = Instant::now();
    let _ = engine.step(
        Input::AttachSub(SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            ..anchor_request("A", SubAttachAnchor::Resource(src_a))
        }),
        now,
    );
    let _ = engine.step(
        Input::AttachSub(SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            ..anchor_request("B", SubAttachAnchor::Resource(src_b))
        }),
        now,
    );
    assert_eq!(
        engine.tree().get(root).unwrap().watch_demand(),
        2,
        "both Profiles contribute to /root's watch_demand",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn watch_root_parent_role_stays_user_when_already_user() {
    // /root is User-anchored by another Profile. Adding a Sub at /root/src registers /root as
    // watch_root_parent but does NOT demote its role.
    let mut engine = Engine::new();
    let root = engine.tree_mut().ensure_root("root", ResourceRole::User);
    engine.tree_mut().set_kind(root, ResourceKind::Dir);
    let src =
        engine.tree_mut().ensure_child(root, "src", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(src, ResourceKind::Dir);

    let now = Instant::now();
    // Sub at /root.
    let _ = engine.step(
        Input::AttachSub(SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            ..anchor_request("outer", SubAttachAnchor::Resource(root))
        }),
        now,
    );
    assert!(matches!(engine.tree().get(root).unwrap().role, ResourceRole::User));

    // Sub at /root/src — /root becomes its watch_root_parent.
    let _ = engine.step(
        Input::AttachSub(SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            ..anchor_request("inner", SubAttachAnchor::Resource(src))
        }),
        now,
    );

    // /root's role stays User (never demote User).
    assert!(matches!(engine.tree().get(root).unwrap().role, ResourceRole::User));
    // watch_demand has both contributions (root's own + inner's parent).
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 2);
    let _ = engine.cancel_all_probes();
}
