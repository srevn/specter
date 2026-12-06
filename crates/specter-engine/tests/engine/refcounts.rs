//! Sub-count derivation invariance.
//!
//! `SubRegistry::at(profile).len()` is the *sole* source of a Profile's live-Sub count, and the
//! `detach_sub` choreography derives its post-detach count from it directly. This pins the invariant:
//! across an arbitrary attach/detach permutation on Subs sharing one Profile, the derived count
//! tracks the live set exactly — no drift, since there is no second counter to drift from.

use specter_core::{Input, ResourceRole, SubAttachAnchor, SubId, SubtreeScan};
use specter_engine::Engine;
use specter_engine::testkit::{self, NO_EVENTS};
use std::time::Instant;

#[test]
fn subs_at_len_is_the_sole_derived_count_across_attach_detach() {
    let mut e = Engine::new();
    let resource = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(resource, specter_core::ResourceKind::Dir);
    // Identical (resource, SubtreeScan, max_settle, settle, events) ⇒ identical config_hash ⇒ every
    // Sub attaches to one shared Profile.
    let cfg = SubtreeScan::builder().build();
    let now = Instant::now();

    let attach = |e: &mut Engine, name: &str| -> SubId {
        testkit::attach(
            e,
            name,
            SubAttachAnchor::Resource(resource),
            cfg.clone(),
            NO_EVENTS,
            testkit::MAX_SETTLE,
            now,
        )
        .0
    };

    let sub1 = attach(&mut e, "A");
    let profile = e.subs().get(sub1).expect("Sub A live").profile();
    assert_eq!(e.subs().at(profile).len(), 1, "one Sub attached");

    let sub2 = attach(&mut e, "B");
    let sub3 = attach(&mut e, "C");
    assert_eq!(
        e.subs().get(sub2).unwrap().profile(),
        profile,
        "B shares the Profile (same config_hash)"
    );
    assert_eq!(e.subs().get(sub3).unwrap().profile(), profile, "C shares the Profile");
    assert_eq!(e.subs().at(profile).len(), 3, "count tracks three live Subs");

    // Detach the middle Sub: derived count drops to 2, A and C survive.
    e.step(Input::DetachSub(sub2), now);
    assert_eq!(e.subs().at(profile).len(), 2, "count derives the live set, not a mirror");
    assert!(e.subs().get(sub2).is_none(), "B gone from the registry");
    for s in [sub1, sub3] {
        assert_eq!(
            e.subs().get(s).unwrap().profile(),
            profile,
            "survivors still share the Profile"
        );
    }

    // Re-attach pushes the derived count back up — symmetric.
    let sub4 = attach(&mut e, "D");
    assert_eq!(e.subs().get(sub4).unwrap().profile(), profile, "D shares the Profile");
    assert_eq!(e.subs().at(profile).len(), 3, "count climbs back to three");

    // Drain to empty. Each detach derives the next count from the registry alone; the last one leaves
    // zero.
    for (sub, expected) in [(sub1, 2), (sub3, 1), (sub4, 0)] {
        e.step(Input::DetachSub(sub), now);
        assert_eq!(
            e.subs().at(profile).len(),
            expected,
            "post-detach count is the registry-derived live count",
        );
    }
    let _ = e.cancel_all_probes();
}
