//! The events of one drain, each told in its turn before the step asks or looks for any of them: no
//! slot one of them names is let go by another, a watch they send down its path looks once, whatever
//! their order, and whether one reached a watch is said of that one alone. An overflow is told beside
//! those its drain read.

use super::{path, request};
use specter_core::testkit::Disk;
use specter_core::{ClassSet, Diagnostic, StateAccount, StateLabel, WindowAccount, WindowTrigger};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE};

/// A directory removed whole under two watches, each order the kernel may queue its events in ending
/// alike: the file in it, which the outer's view does not list, is told to the outer, though its
/// slot goes with the inner's anchor; and the inner looks down its path once, for its anchor's
/// departure and for the listing that held it.
#[test]
fn each_event_of_a_removed_tree_is_told_before_the_tree_is_let_go() {
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut harness = Harness::new(["/w/d/"]);
        for (name, anchor, events) in
            [("outer", "/w", ClassSet::CONTENT), ("inner", "/w/d", DEFAULT_EVENTS)]
        {
            harness.attach(request(name, anchor, events));
            harness.read(name);
        }
        harness.edit(|disk| disk.create("/w/d/f"));
        harness.advance_to_read("inner");
        harness.read("inner");
        harness.disk_mut().remove("/w/d");
        let looked = harness.watcher().looks().len();

        let drained = harness.watcher_mut().drain();
        assert_eq!(drained.len(), order.len(), "the file's, the directory's, and its listing's");
        let out = harness.step(Input::WatcherEvents(order.map(|at| drained[at]).into()));

        assert_eq!(harness.watch("outer").label(), StateLabel::Batching, "{order:?}: told of `f`");
        let waiting =
            StateAccount::Pending { awaits: "d".into(), under: path("/w"), unwatchable: None };
        assert_eq!(harness.watch("inner").state(harness.now()), waiting, "{order:?}");
        assert_eq!(harness.watcher().looks()[looked..], ["/w", "/w/d"], "{order:?}: once each");
        let said: Vec<_> = out.diagnostics.iter().map(|line| line.tag().as_str()).collect();
        let lines = ["event_class_dropped", "event_class_dropped", "pending_path_awaiting_segment"];
        assert_eq!(said, lines, "{order:?}: {:?}", out.diagnostics);
    }
}

/// An event reached no watch where it alone sent none: an entry made beside `held`'s anchor is said
/// so, though the events before it sent `src` down its path; and the departure of `src`'s directory
/// is not, though the anchor's own had sent `src` already.
#[test]
fn whether_an_event_reached_a_watch_is_said_by_what_it_alone_sent() {
    let mut harness = Harness::new(["/p/src/", "/q/held/"]);
    for (name, anchor) in [("src", "/p/src"), ("held", "/q/held")] {
        harness.attach(request(name, anchor, DEFAULT_EVENTS));
        harness.read(name);
    }

    let out = harness.edit(|disk| {
        disk.remove("/p");
        disk.create("/q/beside");
    });

    let reached_none = out.diagnostics.iter().filter_map(|line| match line {
        Diagnostic::EventNoConsumer { path } => Some(path.clone()),
        _ => None,
    });
    assert_eq!(reached_none.collect::<Vec<_>>(), [path("/q")], "{:?}", out.diagnostics);
}

/// A directory renamed away is told of still, by the watch that went with it, until a read finds
/// its name empty: an entry made in it then opens the window again, at the name it left.
#[test]
fn a_change_in_a_directory_renamed_away_is_told_at_the_name_it_left() {
    let mut harness = Harness::new(["/w/d/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.edit(|disk| disk.rename("/w/d", "/left"));
    harness.advance(SETTLE / 2);

    harness.edit(|disk| disk.create("/left/made"));

    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("the look the rename asked for is out: {:?}", harness.watch("w").label())
    };
    let opened = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/w/d")),
    };
    assert_eq!(burst.opened, Some(opened));
}

/// `w` on `/p/w`, at rest, over a disk holding `stated`; then a drain that overflowed: what the
/// watches heard of `edit`, and the overflow after it.
fn overflowed_after(stated: &str, edit: fn(&mut Disk)) -> Harness {
    let mut harness = Harness::new([stated]);
    harness.attach(request("w", "/p/w", DEFAULT_EVENTS));
    if harness.watch("w").is_probing() {
        harness.read("w");
    }
    edit(harness.disk_mut());
    let mut events = harness.watcher_mut().drain();
    events.push(harness.watcher_mut().overflow());
    harness.step(Input::WatcherEvents(events));
    harness
}

/// A drain tells of a watch's anchor removed, or of the directory it stands on moved away, and then
/// of an overflow: the watch waits where its path stops, the read the overflow had it send let go,
/// and every kernel watch but the one it stands on; and so does one that waited in that directory.
#[test]
fn a_path_gone_in_the_drain_of_an_overflow_is_waited_for() {
    let removed: fn(&mut Disk) = |disk| disk.remove("/p/w");
    let directory_moved: fn(&mut Disk) = |disk| disk.rename("/p", "/q");
    for (stated, edit, awaits, under) in [
        ("/p/w/a", removed, "w", "/p"),
        ("/p/w/a", directory_moved, "p", "/"),
        ("/p/", directory_moved, "p", "/"),
    ] {
        let harness = overflowed_after(stated, edit);

        let waiting =
            StateAccount::Pending { awaits: awaits.into(), under: path(under), unwatchable: None };
        assert_eq!(harness.watch("w").state(harness.now()), waiting, "over {stated}");
        assert_eq!(harness.watcher().held(), [under], "over {stated}");
    }
}

/// An overflow told beside the departure of a watch's anchor, another directory under its name by
/// then, takes that one for no tree to read again: it is held as one that appeared, and runs.
#[test]
fn an_anchor_replaced_in_the_drain_of_an_overflow_appeared() {
    // Stated empty: an entry's own departure would ask for quiet by itself.
    let mut harness = overflowed_after("/p/w/", |disk| {
        disk.remove("/p/w");
        disk.create("/p/w/");
    });

    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("it is read at once: {:?}", harness.watch("w").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "its appearance asks for quiet, as a reseed does not");
    let fired = harness.conclude("w");
    assert_eq!(fired.effects.len(), 1, "it runs: {:?}", fired.diagnostics);
}
