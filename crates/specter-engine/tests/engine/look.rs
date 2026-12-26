//! A look an operator asks for: each watch whose path the disk answers for has the path asked for
//! again and looks down it, and finds there what no kernel told of; one whose path the disk will
//! not look up is left as it is.

use super::{path, reads_whole};
use specter_core::{
    ClassSet, Departure, EffectOutcome, FsEvent, LookOutcome, ProbeFailure, StateAccount,
    StateLabel, WatchRequest,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, PRESSURE, SETTLE, anchor_request, discovery_request,
};
use specter_engine::{Baseline, Input, TreeSnapshot};
use std::path::Path;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// `w` on `/a/b/w`, at rest over its file `f`.
fn watching() -> Harness {
    let mut harness = Harness::new(["/a/b/w/f"]);
    harness.attach(request("w", "/a/b/w"));
    harness.read("w");
    harness
}

/// `/a` renamed away as `left`, and `made` made again in its place: a swap two names above `/a/b/w`,
/// which no watch there is told of.
fn swap(harness: &mut Harness, left: &str, made: &[&str]) {
    harness.disk_mut().rename("/a", left);
    for path in made {
        harness.disk_mut().create(path);
    }
}

/// A held watch's path swapped two names up is found at a look, and again at the next: the directory
/// it stands on is asked for before its anchor, for it left with the old path as the anchor did,
/// and the watch runs on what the new one holds.
#[test]
fn a_path_swapped_unheard_is_found_at_each_look() {
    let mut harness = watching();
    for (left, made) in [("/old", "/a/b/w/g"), ("/older", "/a/b/w/h")] {
        swap(&mut harness, left, &["/a/", "/a/b/", "/a/b/w/", made]);
        let asked = harness.watcher().asks().len();

        harness.step(Input::LookAgain);

        assert_eq!(harness.watcher().asks()[asked..], ["/a/b", "/a/b/w"], "{left}");
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "{left}: {:?}", fired.diagnostics);
        harness.end_run("w", EffectOutcome::Ok);
        assert_eq!(harness.watch("w").label(), StateLabel::Idle, "{left}");
    }
}

/// A held watch whose path a file took a directory's place in waits for that directory: at rest it
/// would read idle, and hear nothing of the path made again.
#[test]
fn a_path_a_file_was_put_on_unheard_is_waited_for() {
    let mut harness = watching();
    swap(&mut harness, "/old", &["/a"]);

    harness.step(Input::LookAgain);

    let waiting = StateAccount::Pending { awaits: "a".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), waiting);
}

/// The directory a watch waits in, swapped unheard, is asked for again before the watch looks: it
/// waits in the new one, whose next listing it hears, and says nothing where the name is not there
/// still. Where it is, the anchor appeared, and the watch runs on all it holds.
#[test]
fn a_directory_waited_in_and_swapped_unheard_is_asked_for_before_the_look() {
    let made = ["/a/", "/a/b/", "/a/b/w/", "/a/b/w/f"];
    for there in [false, true] {
        let mut harness = Harness::new(["/a/b/"]);
        harness.attach(request("w", "/a/b/w"));
        let waiting =
            StateAccount::Pending { awaits: "w".into(), under: path("/a/b"), unwatchable: None };
        assert_eq!(harness.watch("w").state(harness.now()), waiting);
        swap(&mut harness, "/old", if there { &made } else { &made[..2] });
        let asked = harness.watcher().asks().len();

        let looked = harness.step(Input::LookAgain);

        assert_eq!(harness.watcher().asks()[asked], "/a/b");
        if !there {
            assert_eq!(harness.watcher().asks()[asked..], ["/a/b"]);
            assert!(looked.diagnostics.is_empty(), "{:?}", looked.diagnostics);
            assert_eq!(harness.watch("w").state(harness.now()), waiting);
            for path in &made[2..] {
                harness.disk_mut().create(path);
            }
            harness.inject("/a/b", FsEvent::Changed(ClassSet::STRUCTURE));
        }
        let fired = harness.conclude("w");
        assert_eq!(fired.effects.len(), 1, "{:?}", fired.diagnostics);
    }
}

/// A look the disk refuses on the way, a directory closed or a lookup that wants memory, says nothing
/// of the path, and nothing else has: no watch there is asked for, read or moved, whether it holds
/// its anchor, waits, walks a pattern or is a match of one. An ask by the same path would be refused
/// too, and park a watch that runs. The way open again, each is asked for.
#[test]
fn a_path_the_disk_will_not_look_up_leaves_its_watch_as_it_is() {
    let watches = ["held", "waits", "disc", "disc@/a/b/w"];
    let mut harness = Harness::new(["/a/b/w/"]);
    harness.attach(request("held", "/a/b/w"));
    harness.attach(request("waits", "/a/b/none"));
    harness.attach(discovery_request("disc", "/a/b/*"));
    for name in ["held", "disc", "disc@/a/b/w"] {
        harness.read(name);
    }
    let states = |harness: &Harness| watches.map(|name| harness.watch(name).state(harness.now()));
    let before = states(&harness);
    let asked = harness.watcher().asks().len();

    harness.disk_mut().close("/a");
    let closed = harness.step(Input::LookAgain);
    harness.disk_mut().open("/a");
    let short = LookOutcome::Failed(ProbeFailure::Pressure { errno: 12 });
    harness.watcher_mut().find_next("/a", short);
    let wanting = harness.step(Input::LookAgain);

    for out in [closed, wanting] {
        assert!(out.diagnostics.is_empty() && out.probe_ops.is_empty(), "{out:?}");
    }
    assert_eq!(harness.watcher().asks()[asked..], [""; 0]);
    assert_eq!(states(&harness), before);
    harness.step(Input::LookAgain);
    assert!(harness.watcher().asks()[asked..].contains(&Path::new("/a/b/w")), "open again");
}

/// A watch a closed directory on its way parked is found at a look once that is open, and at none
/// before. Parked at its start, it starts from what it finds, and runs nothing; parked since, it
/// runs on what changed there meanwhile.
#[test]
fn a_watch_parked_by_a_closed_directory_is_found_once_it_opens() {
    let at_its_start: fn(&mut Harness) = |harness| {
        harness.disk_mut().close("/a/b");
        harness.attach(request("w", "/a/b/w"));
    };
    let since: fn(&mut Harness) = |harness| {
        harness.attach(request("w", "/a/b/w"));
        harness.read("w");
        // Its anchor renamed away and back has it look down its path, which is refused by then.
        harness.disk_mut().rename("/a/b/w", "/away");
        harness.disk_mut().rename("/away", "/a/b/w");
        harness.disk_mut().close("/a/b");
        harness.inject("/a/b/w", FsEvent::Gone(Departure::Renamed));
    };
    for (park, runs) in [(at_its_start, 0), (since, 1)] {
        let mut harness = Harness::new(["/a/b/w/f"]);
        park(&mut harness);
        harness.step(Input::LookAgain);
        assert_eq!(harness.watch("w").label(), StateLabel::Parked, "closed still");
        harness.disk_mut().create("/a/b/w/g");
        harness.disk_mut().open("/a/b");

        harness.step(Input::LookAgain);

        let concluded = harness.conclude("w");
        assert_eq!(concluded.effects.len(), runs, "{:?}", concluded.diagnostics);
    }
}

/// Where nothing moved a look says, reads and runs nothing: each directory a watch leans on is asked
/// for once, and each anchor, a watch parked on its refusal keeps the refusal, which is no news,
/// and one whose first read is out keeps that read.
#[test]
fn a_look_where_nothing_moved_asks_and_says_nothing() {
    let mut harness = Harness::new(["/p/rests/f", "/p/reads/", "/p/shut/"]);
    harness.watcher_mut().refuse("/p/shut", PRESSURE);
    for name in ["rests", "waits", "shut", "reads"] {
        harness.attach(request(name, &format!("/p/{name}")));
    }
    harness.read("rests");
    let states = |harness: &Harness| {
        ["rests", "waits", "shut", "reads"].map(|name| harness.watch(name).state(harness.now()))
    };
    let before = states(&harness);
    let asked = harness.watcher().asks().len();

    let looked = harness.step(Input::LookAgain);

    assert!(looked.diagnostics.is_empty() && looked.probe_ops.is_empty(), "{looked:?}");
    let asks = ["/p", "/p/rests", "/p/shut", "/p/reads"];
    assert_eq!(harness.watcher().asks()[asked..], asks);
    assert_eq!(states(&harness), before);
}

/// A burst before its fire goes on over the path a look finds in its place: held back by the run of
/// a watch beneath it, or, a change since having it settle again, resting, its look in flight or
/// its closing read. The watch holds the new anchor and reads it whole at once, its deadline
/// standing.
#[test]
fn a_path_found_under_a_burst_is_read_at_once_its_deadline_standing() {
    let drains: fn(&mut Harness) = |_| {};
    let rests: fn(&mut Harness) = |harness| {
        harness.disk_mut().create("/a/b/w/g");
        harness.inject("/a/b/w", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let looks: fn(&mut Harness) = |harness| {
        harness.disk_mut().create("/a/b/w/g");
        harness.inject("/a/b/w", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance_to_read("w");
    };
    let closes: fn(&mut Harness) = |harness| {
        harness.disk_mut().write("/a/b/w/f", 1);
        harness.inject("/a/b/w/f", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance_to_read("w");
    };
    for (act, phase) in [
        (drains, StateLabel::Draining),
        (rests, StateLabel::Batching),
        (looks, StateLabel::Verifying),
        (closes, StateLabel::Verifying),
    ] {
        let mut harness = Harness::new(["/a/b/w/f", "/a/b/w/in/"]);
        for (name, anchor) in [("w", "/a/b/w"), ("in", "/a/b/w/in")] {
            harness.attach(request(name, anchor));
            harness.read(name);
        }
        harness.disk_mut().create("/a/b/w/in/x");
        harness.inject("/a/b/w/in", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.conclude("in");
        harness.conclude("w");
        act(&mut harness);
        assert_eq!(harness.watch("w").label(), phase, "fixture");
        let deadline = |harness: &Harness| match harness.watch("w").state(harness.now()) {
            StateAccount::Batching { burst, .. }
            | StateAccount::Verifying { burst, .. }
            | StateAccount::Draining { burst, .. } => burst.deadline_in_ms,
            other => panic!("w holds no burst: {other:?}"),
        };
        let stood = deadline(&harness);
        swap(&mut harness, "/old", &["/a/", "/a/b/", "/a/b/w/", "/a/b/w/new"]);

        harness.step(Input::LookAgain);

        assert_eq!(harness.watch("w").label(), StateLabel::Verifying, "{phase}");
        assert!(reads_whole(&harness, "w") && harness.watch("w").view().is_none(), "{phase}");
        assert_eq!(deadline(&harness), stood, "{phase}");
    }
}

/// What a look finds of a watch's path while its run is awaited, or the read after it is out, may
/// be the command's own work, as what any ask finds then is: the watch keeps what it holds, and that
/// read says what the name held once the run was over. The run folds the new tree, and the watch
/// rests there; under a run its deadline forced it is owed, and run on once.
#[test]
fn a_path_found_under_a_run_is_left_to_the_read_after_it() {
    let save = |harness: &mut Harness, size| {
        harness.disk_mut().write("/a/b/w/f", size);
        harness.inject("/a/b/w/f", FsEvent::Changed(ClassSet::CONTENT));
    };
    // Four saves a half settle apart never settle: the deadline forces the run on them.
    for (saves, ended) in [(1, false), (1, true), (4, false)] {
        let mut harness = Harness::new(["/a/b/w/f"]);
        let mut watch = request("w", "/a/b/w");
        watch.parameters.settle.max_settle = SETTLE * 2;
        harness.attach(watch);
        harness.read("w");
        for size in 1..=saves {
            save(&mut harness, size);
            harness.advance(SETTLE / 2);
        }
        let [run] = &harness.conclude("w").effects[..] else { panic!("one Effect") };
        assert_eq!(run.forced, saves > 1, "fixture");
        save(&mut harness, 9);
        if ended {
            harness.end_run("w", EffectOutcome::Ok);
        }
        let phase = harness.watch("w").label();
        swap(&mut harness, "/old", &["/a/", "/a/b/", "/a/b/w/", "/a/b/w/new"]);

        harness.step(Input::LookAgain);

        assert_eq!(harness.watch("w").label(), phase, "{saves} saves");
        if !ended {
            harness.end_run("w", EffectOutcome::Ok);
        }
        harness.read("w");
        if saves > 1 {
            let owed = harness.conclude("w");
            assert_eq!(owed.effects.len(), 1, "{:?}", owed.diagnostics);
            harness.end_run("w", EffectOutcome::Ok);
        }
        let rested = harness.watch("w");
        assert_eq!(rested.state(harness.now()), StateAccount::Idle { left_unread: None });
        let Some(TreeSnapshot::Dir(view)) = rested.view() else { panic!("{:?}", rested.view()) };
        assert!(view.entries().contains_key("new"), "the tree that is there");
        assert_eq!(rested.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(view)));
    }
}
