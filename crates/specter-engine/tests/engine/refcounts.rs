//! The watches on one Profile: counted off the registry alone, so a Profile is reaped with the last
//! watch on it, whatever came and went before, and a watch that joins a burst the last left before
//! its end takes the Profile back from its reap.

use specter_core::{
    ClassSet, Diagnostic, FsEvent, ReapTrigger, StateLabel, SubAttachAnchor, SubAttachRequest,
    SubParameters, WatchState,
};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use std::path::PathBuf;
use std::time::Duration;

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

/// A Profile whose last watch left while its Seed reads outlives it until the burst's end, and a
/// watch of its identity that joins before then takes it back: said so, no watch asked for again.
/// The burst runs on under the joiner: its next window opens for the joiner's settle, not the one
/// the last watch left it, and its end reaps nothing.
#[test]
fn a_watch_joining_a_burst_its_last_watch_left_revives_its_profile() {
    let settling = |name: &str, settle: Duration| {
        let request = anchor_request(name, SubAttachAnchor::Path(PathBuf::from("/anchor")));
        let parameters = SubParameters { settle, ..request.parameters.clone() };
        SubAttachRequest { events: DEFAULT_EVENTS, parameters, ..request }
    };
    let mut harness = Harness::new(["/anchor/"]);
    harness.attach(settling("A", SETTLE / 2));
    let profile = harness.watch("A").profile();
    harness.step(Input::DetachSub(harness.watch("A").id()));
    assert!(harness.engine().watch("A").is_none());
    assert_eq!(harness.engine().active_profile_count(), 1, "its burst outlives it");
    let asked = harness.watcher().asks().len();

    let joined = harness.step(Input::AttachSub(settling("B", SETTLE * 2)));

    assert_eq!(harness.watch("B").profile(), profile, "B takes A's Profile back");
    let revived = Diagnostic::ReapPendingCancelled { profile };
    assert!(joined.diagnostics.contains(&revived), "{:?}", joined.diagnostics);
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    harness.disk_mut().create("/anchor/a");
    harness.inject("/anchor", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("B");
    // The entry's look, due at once.
    harness.advance(Duration::ZERO);
    harness.read("B");
    let WatchState::Batching { reads_in_ms, .. } = harness.watch("B").state(harness.now()) else {
        panic!("the entry met its Seed's read: {:?}", harness.watch("B").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 200, "the window closes B's settle after the entry, not A's");
    let end = harness.conclude("B");
    assert!(
        !end.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProfileReaped { .. })),
        "{:?}",
        end.diagnostics,
    );
    assert_eq!(harness.watch("B").label(), StateLabel::Idle);
}
