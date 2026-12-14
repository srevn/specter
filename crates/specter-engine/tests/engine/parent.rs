//! An anchor's parent: watched for its listing from its watch's attach to its detach, so that the
//! anchor's own removal or rename is heard, whatever the watch's mask, and any other change there
//! reaches no watch; one watch for every watch under it.

use specter_core::{ClassSet, Departure, Diagnostic, FsEvent, StateLabel};
use specter_engine::testkit::{Harness, NO_EVENTS, anchor_request};

/// A watch on `/p/src` watches `/p` for its listing beside its anchor, under a mask that hears
/// nothing, and lets both go when it detaches. Each is asked for once, the anchor first, and no
/// directory above them: the look down its path binds nothing.
#[test]
fn a_watch_watches_its_anchors_parent_until_it_detaches() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    let watcher = harness.watcher();
    assert_eq!(watcher.asks(), ["/p/src", "/p"], "each asked for once");
    assert_eq!(watcher.held(), ["/p", "/p/src"]);
    assert_eq!(watcher.watched("/p"), Some(ClassSet::STRUCTURE), "the parent's listing");

    harness.detach("watch");

    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A change at an anchor's parent that is not the anchor's, an entry made beside it, reaches no
/// watch: said so, as a note at a watched slot no one consumes.
#[test]
fn an_entry_made_beside_the_anchor_reaches_no_watch() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    harness.disk_mut().create("/p/other/");

    let made = harness.inject("/p", FsEvent::Changed(ClassSet::STRUCTURE));

    assert!(
        made.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventNoConsumer { .. })),
        "no watch consumes it: {:?}",
        made.diagnostics,
    );
    assert!(
        !made
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::EventOnUnwatchedResource { .. })),
        "the parent is watched: {:?}",
        made.diagnostics,
    );
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);
}

/// An anchor's parent renamed away while the anchor is held reaches no watch: the claim on the parent
/// goes with the object that left its name, and the watch rests on, holding its anchor's watch on
/// the object that moved with it, and standing on nothing above it until it next finds its anchor.
#[test]
fn a_parent_renamed_away_under_a_held_anchor_reaches_no_watch() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    harness.disk_mut().rename("/p", "/q");

    let moved = harness.inject("/p", FsEvent::Gone(Departure::Renamed));

    assert!(
        moved.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventNoConsumer { .. })),
        "no watch consumes it: {:?}",
        moved.diagnostics,
    );
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);
    assert_eq!(harness.watcher().held(), ["/p/src"], "the parent's watch let go");
}

/// A watch on `/` watches no parent: its own anchor is all it asks for, at its own mask, and the
/// root's removal or rename goes unheard.
#[test]
fn a_watch_on_the_root_watches_no_parent() {
    let mut harness = Harness::new([]);
    harness.attach(anchor_request("watch", "/"));
    harness.read("watch");

    assert_eq!(harness.watcher().held(), ["/"]);
    assert_eq!(harness.watcher().watched("/"), Some(NO_EVENTS), "no parent's claim joins it");
}

/// Two watches whose anchors share a parent share its watch: the first to detach leaves it held,
/// and the last lets it go.
#[test]
fn watches_that_share_a_parent_hold_its_watch_until_the_last_detaches() {
    let mut harness = Harness::new(["/p/a/", "/p/b/"]);
    for name in ["a", "b"] {
        harness.attach(anchor_request(name, &format!("/p/{name}")));
        harness.read(name);
    }
    let asked = harness.watcher().asks().len();

    harness.detach("a");
    assert_eq!(harness.watcher().watched("/p"), Some(ClassSet::STRUCTURE), "b's parent still");
    assert_eq!(harness.watcher().asks().len(), asked, "and asked nothing again");

    harness.detach("b");
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A parent another watch is anchored at watches its listing for the watch under it beside its own
/// mask, and narrows back to its own mask once the watch under it detaches.
#[test]
fn a_parents_own_watch_narrows_back_when_the_watch_under_it_detaches() {
    let mut harness = Harness::new(["/p/src/"]);
    for (name, anchor) in [("outer", "/p"), ("inner", "/p/src")] {
        harness.attach(anchor_request(name, anchor));
        harness.read(name);
    }
    assert_eq!(harness.watcher().watched("/p"), Some(ClassSet::STRUCTURE));

    harness.detach("inner");

    assert_eq!(harness.watcher().watched("/p"), Some(NO_EVENTS), "the outer watch's own mask");
}
