//! An anchor's parent: watched for its listing from its watch's attach to its detach, so that the
//! anchor's own removal or rename is heard, whatever the watch's mask, and any other change there
//! reaches no watch; one watch for every watch under it.

use specter_core::{ClassSet, Diagnostic, FsEvent, StateLabel, SubAttachAnchor, SubAttachRequest};
use specter_engine::Input;
use specter_engine::testkit::{Harness, NO_EVENTS, anchor_request};
use std::path::PathBuf;

/// The fixtures' watch `name` on `anchor`.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    anchor_request(name, SubAttachAnchor::Path(PathBuf::from(anchor)))
}

/// A watch on `/p/src` watches `/p` for its listing beside its anchor, under a mask that hears
/// nothing, and lets both go when it detaches. The watch its descent held on `/p` is the parent's
/// from the anchor's arrival, never let go and asked for again.
#[test]
fn a_watch_watches_its_anchors_parent_until_it_detaches() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(request("watch", "/p/src"));
    harness.read("watch");
    let watcher = harness.watcher();
    assert_eq!(watcher.asks(), ["/", "/p", "/p/src"], "each asked for once");
    assert_eq!(watcher.held(), ["/p", "/p/src"]);
    assert_eq!(watcher.watched("/p"), Some(ClassSet::STRUCTURE), "the parent's listing");

    harness.step(Input::DetachSub(harness.watch("watch").id()));

    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A change at an anchor's parent that is not the anchor's, an entry made beside it, reaches no
/// watch: said so, as a note at a watched slot no one consumes.
#[test]
fn an_entry_made_beside_the_anchor_reaches_no_watch() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(request("watch", "/p/src"));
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

/// A watch on `/` watches no parent: its own anchor is all it asks for, at its own mask, and the
/// root's removal or rename goes unheard.
#[test]
fn a_watch_on_the_root_watches_no_parent() {
    let mut harness = Harness::new([]);
    harness.attach(request("watch", "/"));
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
        harness.attach(request(name, &format!("/p/{name}")));
        harness.read(name);
    }
    let asked = harness.watcher().asks().len();

    harness.step(Input::DetachSub(harness.watch("a").id()));
    assert_eq!(harness.watcher().watched("/p"), Some(ClassSet::STRUCTURE), "b's parent still");
    assert_eq!(harness.watcher().asks().len(), asked, "and asked nothing again");

    harness.step(Input::DetachSub(harness.watch("b").id()));
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A parent another watch is anchored at watches its listing for the watch under it beside its own
/// mask, and narrows back to its own mask once the watch under it detaches.
#[test]
fn a_parents_own_watch_narrows_back_when_the_watch_under_it_detaches() {
    let mut harness = Harness::new(["/p/src/"]);
    for (name, anchor) in [("outer", "/p"), ("inner", "/p/src")] {
        harness.attach(request(name, anchor));
        harness.read(name);
    }
    assert_eq!(harness.watcher().watched("/p"), Some(ClassSet::STRUCTURE));

    harness.step(Input::DetachSub(harness.watch("inner").id()));

    assert_eq!(harness.watcher().watched("/p"), Some(NO_EVENTS), "the outer watch's own mask");
}
