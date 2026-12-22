//! An anchor's parent: watched for its listing from its watch's attach to its detach, so that the
//! anchor's own removal or rename is heard, whatever the watch's mask; one watch for every watch
//! under it. Its own going, or a watch placed anew on it, has the watch look down its path to say
//! whether it still holds its anchor, and any other change there reaches no watch.

use super::{path, request, said};
use specter_core::{
    ClassSet, Departure, Diagnostic, FsEvent, LookOutcome, ProbeFailure, StateAccount, StateLabel,
    WatchOutcome, WatchRequest,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, NO_EVENTS, PRESSURE, anchor_request};
use specter_engine::{Input, StepOutput};
use std::path::Path;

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
        made.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventNoConsumer { path: entry } if *entry == path("/p")
        )),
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

/// Whether `out` says a note at a watched slot no watch consumed.
fn unconsumed(out: &StepOutput) -> bool {
    out.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventNoConsumer { .. }))
}

/// An anchor's parent renamed away while the anchor is held takes the anchor with it: its departure
/// has the watch look down its path in the step that hears it, and, the path stopping at the parent's
/// name, the watch waits for that name, its watches on the moved tree let go.
#[test]
fn a_parent_renamed_away_under_a_held_anchor_takes_the_anchor_with_it() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    harness.disk_mut().rename("/p", "/q");

    let moved = harness.inject("/p", FsEvent::Gone(Departure::Renamed));

    assert!(!unconsumed(&moved), "the watch consumes it: {:?}", moved.diagnostics);
    let waiting = StateAccount::Pending { awaits: "p".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), waiting);
    assert_eq!(harness.watcher().held(), ["/"], "the moved tree's watches let go");
}

/// `one` on `/p/a`; `/p` swapped for a directory holding `b`, and `two` attached on `/p/b` before
/// the old directory's departure is stepped: `two` stands on the new `/p` by `one`'s watch of the
/// old one. The departure takes `one`'s anchor, whose path now stops, and leaves `two`'s held: its
/// anchor asked again, kept, and its stand taken anew, its first read still the one in flight, whose
/// answer runs nothing.
#[test]
fn a_departure_of_a_directory_another_watch_bound_leaves_a_held_anchor_held() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(anchor_request("one", "/p/a"));
    harness.read("one");
    harness.disk_mut().rename("/p", "/q");
    for made in ["/p/", "/p/b/"] {
        harness.disk_mut().create(made);
    }
    harness.attach(anchor_request("two", "/p/b"));
    let first = harness.request("two").correlation;
    let asked = harness.watcher().asks().len();

    harness.inject("/p", FsEvent::Gone(Departure::Renamed));

    assert_eq!(harness.watch("one").label(), StateLabel::Pending, "its path stops at `a`");
    assert_eq!(harness.watcher().asks()[asked..], ["/p", "/p/b"].map(Path::new));
    assert_eq!(harness.request("two").correlation, first, "its first read is the one in flight");
    let read = harness.conclude("two");
    assert!(read.effects().is_empty(), "the tree it attached over runs nothing: {read:?}");
}

/// `inner` on `/p/a`; `/p` swapped for an empty directory, and `outer` attached at `/p` under a mask
/// that adds nothing to the one watched there: its claim asks all the same, and the ask places the
/// slot's watch on the new directory. The kernel drops the old one's departure with the watch it
/// was queued on, so the answer is the one news `inner` has, and it looks down its path, to wait
/// for `a`.
#[test]
fn a_directory_placed_anew_under_a_held_watch_has_it_look_down_its_path() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(anchor_request("inner", "/p/a"));
    harness.read("inner");
    harness.disk_mut().rename("/p", "/q");
    harness.disk_mut().create("/p/");

    harness.attach(anchor_request("outer", "/p"));

    let waiting =
        StateAccount::Pending { awaits: "a".into(), under: path("/p"), unwatchable: None };
    assert_eq!(harness.watch("inner").state(harness.now()), waiting);
}

/// `a_directory_placed_anew_under_a_held_watch_has_it_look_down_its_path`, `inner`'s stand taken by
/// a kept answer: `first`, anchored at `/p` under a mask that hears nothing, holds `/p`'s watch,
/// and `inner`'s claim widens it to its listing, which the kernel keeps. `/p` swapped and placed
/// anew, `inner` looks down its path all the same, to wait for `a`.
#[test]
fn a_stand_a_kept_answer_moved_is_put_in_doubt_when_placed_anew() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(anchor_request("first", "/p"));
    harness.read("first");
    harness.attach(anchor_request("inner", "/p/a"));
    harness.read("inner");
    harness.disk_mut().rename("/p", "/q");
    harness.disk_mut().create("/p/");

    harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("outer", "/p") });

    let waiting =
        StateAccount::Pending { awaits: "a".into(), under: path("/p"), unwatchable: None };
    assert_eq!(harness.watch("inner").state(harness.now()), waiting);
}

/// A held watch whose parent's departure is stale, the parent still there, finds its path whole and
/// takes its stand anew; that ask finds nothing at the name, as a bind can where a look found it,
/// so the watch holds its anchor on and stands on the directory above: three asks, its anchor's,
/// its parent's and `/`'s.
#[test]
fn a_held_watch_whose_stand_taken_anew_finds_nothing_stands_above() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    let asked = harness.watcher().asks().len();
    harness.watcher_mut().answer_next("/p", WatchOutcome::Vanished);

    harness.inject("/p", FsEvent::Gone(Departure::Renamed));

    assert_eq!(harness.watcher().asks()[asked..], ["/p", "/", "/p/src"].map(Path::new));
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle, "it holds its anchor");
    assert_eq!(harness.watcher().watched("/"), Some(ClassSet::STRUCTURE), "it stands on `/`");
}

/// A held watch whose stand's watch, asked again, finds nothing looks down its path: `outer`,
/// attached at `/p`, asks for `/p`'s watch, and the bind finds nothing there, as a bind can where a
/// look found the name. The watch finds its path whole, asks for its anchor's watch again and holds
/// on.
#[test]
fn a_held_watch_whose_stand_asked_again_finds_nothing_looks_down_its_path() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.read("watch");
    let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());
    harness.watcher_mut().answer_next("/p", WatchOutcome::Vanished);

    harness.attach(anchor_request("outer", "/p"));

    let src = Path::new("/p/src");
    assert!(harness.watcher().looks()[looked..].contains(&src), "{:?}", harness.watcher().looks());
    assert!(harness.watcher().asks()[asked..].contains(&src), "{:?}", harness.watcher().asks());
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle, "it holds its anchor");
}

/// A watch on `/g/p/w` whose parent refuses its watch stands on `/g`, whose listing is its one word
/// of `/g/p`. An entry made in `/g` has it ask its anchor's watch again and no more: `/g/p` is not
/// asked, and nothing is said. `/g/p` renamed away is its anchor's loss.
#[test]
fn a_listing_above_a_refusing_directory_has_a_held_watch_look_down_its_path() {
    let mut harness = Harness::new(["/g/p/w/"]);
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    harness.attach(anchor_request("watch", "/g/p/w"));
    harness.read("watch");
    let asked = harness.watcher().asks().len();

    harness.disk_mut().create("/g/other/");
    let beside = harness.inject("/g", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().asks()[asked..], ["/g/p/w"].map(Path::new));
    assert_eq!(said(&beside), [""; 0], "{:?}", beside.diagnostics);
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);

    harness.disk_mut().rename("/g/p", "/g/q");
    harness.inject("/g", FsEvent::Changed(ClassSet::STRUCTURE));

    let waiting =
        StateAccount::Pending { awaits: "p".into(), under: path("/g"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), waiting);
}

/// A watch whose path is removed whole and made again while its command runs, as a build makes its
/// output anew, climbs to where that path stopped, and stands again on the nearest directory above
/// its anchor that takes its watch: the parent, or, where that refuses, the one above.
#[test]
fn a_held_watch_whose_path_is_made_again_during_its_run_stands_nearest_its_anchor_again() {
    for (refusing, nearest) in [(None, "/a/b"), (Some("/a/b"), "/a")] {
        let mut harness = Harness::new(["/a/b/w/f"]);
        if let Some(dir) = refusing {
            harness.watcher_mut().refuse(dir, PRESSURE);
        }
        harness.attach(request("watch", "/a/b/w", DEFAULT_EVENTS));
        harness.read("watch");
        harness.disk_mut().write("/a/b/w/f", 1);
        harness.inject("/a/b/w/f", FsEvent::Changed(ClassSet::CONTENT));
        harness.conclude("watch");
        let stands = |harness: &Harness| {
            let mut above = ["/", "/a", "/a/b"].into_iter();
            above.find(|dir| harness.watcher().watched(dir).is_some())
        };

        harness.disk_mut().remove("/a");
        harness.inject("/a/b/w", FsEvent::Gone(Departure::Removed));
        assert_eq!(stands(&harness), Some("/"), "its path stops at `a`");
        for made in ["/a/", "/a/b/", "/a/b/w/"] {
            harness.disk_mut().create(made);
        }
        harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));

        assert_eq!(harness.watch("watch").label(), StateLabel::Awaiting);
        assert_eq!(stands(&harness), Some(nearest));
    }
}

/// A held watch that stands on no directory, each up to `/` having refused its watch, asks its
/// anchor's parent again as its anchor is saved, as at its first hold, and stands there once that
/// takes its watch.
#[test]
fn a_held_watch_that_stands_nowhere_asks_its_anchors_parent_again_at_a_save() {
    let mut harness = Harness::new(["/w/f"]);
    harness.watcher_mut().refuse("/w", PRESSURE);
    harness.watcher_mut().refuse("/", PRESSURE);
    harness.attach(anchor_request("watch", "/w/f"));
    harness.read("watch");
    assert_eq!(harness.watcher().held(), ["/w/f"]);
    harness.watcher_mut().accept("/w");
    harness.disk_mut().replace("/w/f");

    harness.inject("/w/f", FsEvent::Gone(Departure::Removed));

    assert_eq!(harness.watcher().held(), ["/w", "/w/f"]);
}

/// Two watches on `/g/p/w`: `/g/p` refused its watch as `one` attached, so `one` stands on `/g`,
/// and had stopped refusing by `two`'s attach, so `two` stands on `/g/p`. `/g/p` is renamed away,
/// and `/g` says so first: `one` looks, and loses its anchor, whose slot has departed; that tells
/// `two`, which holds its anchor at the same slot, to look too. Each waits for `p` in that step.
#[test]
fn an_anchor_one_watchs_look_finds_gone_is_told_to_each_that_holds_it() {
    let mut harness = Harness::new(["/g/p/w/"]);
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    harness.attach(anchor_request("one", "/g/p/w"));
    harness.read("one");
    harness.watcher_mut().accept("/g/p");
    harness.attach(anchor_request("two", "/g/p/w"));
    harness.read("two");
    harness.disk_mut().rename("/g/p", "/g/q");

    harness.inject("/g", FsEvent::Changed(ClassSet::STRUCTURE));

    let waiting =
        StateAccount::Pending { awaits: "p".into(), under: path("/g"), unwatchable: None };
    for name in ["one", "two"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }
}

/// `an_anchor_one_watchs_look_finds_gone_is_told_to_each_that_holds_it`, `one`'s look refused at
/// the anchor's name: it says nothing of what the name holds, so it is `one`'s alone. `one` parks
/// on it, and `two`, which would meet it too were it to look, rests on over the anchor it holds.
#[test]
fn a_look_refused_to_one_watch_is_told_to_no_other_that_holds_its_anchor() {
    let mut harness = Harness::new(["/g/p/w/"]);
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    harness.attach(anchor_request("one", "/g/p/w"));
    harness.read("one");
    harness.watcher_mut().accept("/g/p");
    harness.attach(anchor_request("two", "/g/p/w"));
    harness.read("two");
    harness.watcher_mut().deny("/g/p/w", ProbeFailure::Denied { errno: 13 });

    harness.disk_mut().create("/g/other/");
    harness.inject("/g", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watch("one").label(), StateLabel::Parked);
    assert_eq!(harness.watch("two").label(), StateLabel::Idle);
}

/// A held watch whose look down its path, at a watch placed anew on its parent, is refused at its
/// anchor's name rests on that refusal, said as a lookup's, and says nothing of its path by it: its
/// read in flight is let go, and its anchor, found again at the parent's next change and never read,
/// starts from the tree it finds, running nothing.
#[test]
fn a_look_refused_under_a_held_watch_says_nothing_of_its_path() {
    let mut harness = Harness::new(["/p/src/"]);
    harness.attach(anchor_request("watch", "/p/src"));
    harness.disk_mut().rename("/p", "/q");
    for made in ["/p/", "/p/src/"] {
        harness.disk_mut().create(made);
    }
    let denied = LookOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    harness.watcher_mut().find_next("/p/src", denied);

    let refused = harness.attach(anchor_request("outer", "/p"));

    assert_eq!(said(&refused), ["pending_path_look_failed", "watch_parked"]);
    harness.inject("/p", FsEvent::Changed(ClassSet::STRUCTURE));
    let read = harness.conclude("watch");
    assert!(read.effects().is_empty(), "the tree it finds runs nothing: {read:?}");
}

/// `a_listing_above_a_refusing_directory_has_a_held_watch_look_down_its_path`, its look at `/g/p`
/// wanting memory: the lookup says nothing of the path, so the anchor's watch is asked again and
/// kept, and nothing is said.
#[test]
fn a_look_wanting_memory_under_a_held_watch_asks_its_anchors_watch_again() {
    let mut harness = Harness::new(["/g/p/w/"]);
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    harness.attach(anchor_request("watch", "/g/p/w"));
    harness.read("watch");
    let asked = harness.watcher().asks().len();
    let wanting = LookOutcome::Failed(ProbeFailure::Pressure { errno: 12 });
    harness.watcher_mut().find_next("/g/p", wanting);

    harness.disk_mut().create("/g/other/");
    let beside = harness.inject("/g", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().asks()[asked..], ["/g/p/w"].map(Path::new));
    assert_eq!(said(&beside), [""; 0], "{:?}", beside.diagnostics);
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);
}

/// `a` waits in `/` for `w`, and `b`, attached once `/w` is made, waits in `/w` for `s`. `/w/s` is
/// made with no note of it, and an overflow sends both down their paths: one answer at `/w/s` holds
/// `a`'s anchor and moves `b`'s stand off `/w`, the directory `a` comes to stand on. The anchor is
/// held first, and its claim on `/w` arrives while `b`'s watch still stands there, so `a` stands on
/// that watch and `/w` is not asked again.
#[test]
fn an_anchor_held_as_a_stand_moves_off_its_parent() {
    let mut harness = Harness::new([]);
    harness.attach(anchor_request("a", "/w/s"));
    harness.disk_mut().create("/w/");
    harness.attach(anchor_request("b", "/w/s/x/y"));
    harness.disk_mut().create("/w/s/");
    let asked = harness.watcher().asks().len();

    harness.step(Input::SensorOverflow);

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/w", "/w/s"].map(Path::new));
    assert_eq!(harness.watcher().held(), ["/w", "/w/s"]);
    assert_eq!(harness.watch("a").label(), StateLabel::Verifying, "its anchor held");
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
