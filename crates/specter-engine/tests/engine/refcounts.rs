//! The watches on one Profile: counted off the registry alone, so a Profile is reaped with the last
//! watch on it, whatever came and went before.

use specter_core::{Diagnostic, ReapTrigger, SubAttachAnchor};
use specter_engine::Input;
use specter_engine::testkit::{Harness, anchor_request};
use std::path::PathBuf;

/// Watches with one request's identity share one Profile. Across any order of attaches and detaches
/// the Profile counts the watches on it, as the registry holds them, and the detach that takes the
/// last reaps it, and no other.
#[test]
fn watches_sharing_a_profile_are_counted_and_the_last_detach_reaps_it() {
    let mut harness = Harness::new(["/src/"]);
    let attach = |harness: &mut Harness, name: &str| {
        harness.attach(anchor_request(name, SubAttachAnchor::Path(PathBuf::from("/src"))));
    };
    attach(&mut harness, "A");
    harness.read("A");
    let profile = harness.watch("A").profile();
    let watch_count = |harness: &Harness| {
        harness.engine().watches().filter(|watch| watch.profile() == profile).count()
    };
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    for name in ["B", "C"] {
        attach(&mut harness, name);
    }
    assert_eq!(watch_count(&harness), 3, "B and C join A's Profile");

    let detach = |harness: &mut Harness, name: &str| {
        let out = harness.step(Input::DetachSub(harness.watch(name).id()));
        out.diagnostics.contains(&reaped)
    };
    assert!(!detach(&mut harness, "B"));
    assert_eq!(watch_count(&harness), 2, "the count is the live set's, not a mirror's");
    attach(&mut harness, "D");
    assert_eq!(watch_count(&harness), 3, "and climbs back");
    for (name, left) in [("A", 2), ("C", 1)] {
        assert!(!detach(&mut harness, name), "{name}'s detach leaves {left}");
        assert_eq!(watch_count(&harness), left);
    }
    assert!(detach(&mut harness, "D"), "the last detach reaps the Profile");
}
