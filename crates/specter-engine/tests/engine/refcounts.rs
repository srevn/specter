//! Sub-count derivation invariance.
//!
//! `SubRegistry::at(profile).len()` is the *sole* source of a Profile's live-Sub count, and the
//! `detach_sub` choreography derives its post-detach count from it directly. This pins the invariant:
//! across an arbitrary attach/detach permutation on Subs sharing one Profile, the derived count
//! tracks the live set exactly — no drift, since there is no second counter to drift from.

use specter_core::{ResourceRole, SubAttachAnchor, SubId, SubtreeScan};
use specter_engine::testkit::{self, NO_EVENTS};
use specter_engine::{Engine, Input};
use std::time::Instant;

#[test]
fn subs_at_len_is_the_sole_derived_count_across_attach_detach() {
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, specter_core::ResourceKind::Dir);
    // Identical (resource, SubtreeScan, max_settle, settle, events) ⇒ identical config_hash ⇒ every
    // Sub attaches to one shared Profile.
    let scan = SubtreeScan::builder().build();
    let now = Instant::now();

    let attach = |engine: &mut Engine, name: &str| -> SubId {
        testkit::attach(
            engine,
            name,
            SubAttachAnchor::Resource(resource),
            scan.clone(),
            NO_EVENTS,
            testkit::MAX_SETTLE,
            now,
        )
        .0
    };

    let sub1 = attach(&mut engine, "A");
    let profile = engine.subs().get(sub1).expect("Sub A live").profile();
    assert_eq!(engine.subs().at(profile).len(), 1, "one Sub attached");

    let sub2 = attach(&mut engine, "B");
    let sub3 = attach(&mut engine, "C");
    assert_eq!(
        engine.subs().get(sub2).unwrap().profile(),
        profile,
        "B shares the Profile (same config_hash)"
    );
    assert_eq!(engine.subs().get(sub3).unwrap().profile(), profile, "C shares the Profile");
    assert_eq!(engine.subs().at(profile).len(), 3, "count tracks three live Subs");

    // Detach the middle Sub: derived count drops to 2, A and C survive.
    engine.step(Input::DetachSub(sub2), now);
    assert_eq!(engine.subs().at(profile).len(), 2, "count derives the live set, not a mirror");
    assert!(engine.subs().get(sub2).is_none(), "B gone from the registry");
    for survivor in [sub1, sub3] {
        assert_eq!(
            engine.subs().get(survivor).unwrap().profile(),
            profile,
            "survivors still share the Profile"
        );
    }

    // Re-attach pushes the derived count back up — symmetric.
    let sub4 = attach(&mut engine, "D");
    assert_eq!(engine.subs().get(sub4).unwrap().profile(), profile, "D shares the Profile");
    assert_eq!(engine.subs().at(profile).len(), 3, "count climbs back to three");

    // Drain to empty. Each detach derives the next count from the registry alone; the last one leaves
    // zero.
    for (sub, expected) in [(sub1, 2), (sub3, 1), (sub4, 0)] {
        engine.step(Input::DetachSub(sub), now);
        assert_eq!(
            engine.subs().at(profile).len(),
            expected,
            "post-detach count is the registry-derived live count",
        );
    }
    let _ = engine.cancel_all_probes();
}
