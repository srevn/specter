//! An anchor that leaves its name: its watch looks down its path in the step that hears it. What
//! took the name is held in that step, a change like another, and read as the kind it is; where the
//! name is empty the anchor is lost, and its return held then. Either runs where it differs from
//! the baseline the watch keeps. A read rooted below the anchor that finds its root gone or denied
//! loses nothing.

use super::{lifted, path, reads_in_ms, reads_whole, request, said, unreadable};
use specter_core::testkit::root_path;
use specter_core::{
    ClassSet, Departure, DescentWitness, Diagnostic, EffectOutcome, EntryStat, FsEvent, LossyPath,
    ProbeFailure, ProbeOutcome, ProbeRead, Sample, ScopeAccount, Stamp, StateAccount, StateLabel,
    WatchOutcome, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, SETTLE, probe_response,
};
use specter_engine::{Baseline, ReactionAccount, TreeSnapshot};
use std::path::{Path, PathBuf};
use std::slice;
use std::time::{Duration, UNIX_EPOCH};

/// An anchor whose own watch finds nothing at its name is not held: the ask is the name's absence,
/// seen, which the watch rests on standing on its directory, so no Seed is born on the look's word;
/// the directory's answer sends it down its path again, and what it then finds there appeared. Here
/// the first ask alone answers as if the anchor were gone, the disk holding it before and after:
/// the anchor is asked for twice, its directory between.
#[test]
fn an_anchor_whose_watch_finds_nothing_is_seen_to_go_before_any_seed() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().answer_next("/w", WatchOutcome::Vanished);

    harness.attach(request("w", "/w", DEFAULT_EVENTS));

    assert_eq!(harness.watcher().asks(), ["/w", "/", "/w"]);
    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("w").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the departure is the absence: the anchor's arrival opens it");
}

/// A file anchor a directory took the place of is read as a directory once it is found again: the
/// watch's first read stats a file and finds none, and the Seed of the directory the look after it
/// finds walks it.
#[test]
fn recovery_from_file_to_dir_anchor_uses_subtree_probe() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    assert!(matches!(harness.request("watch").read, ProbeRead::AnchorFile), "a file's stat");

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.read("watch");

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::Subtree(_)), "a directory's walk: {request:?}");
}

/// A directory anchor a file took the place of is read as a file once it is found again: the watch's
/// first read walks a directory and finds none, and the Seed of the file the look after it finds
/// stats it.
#[test]
fn recovery_from_dir_to_file_anchor_uses_anchor_file_probe() {
    let mut harness = Harness::new(["/src/build/"]);
    harness.attach(request("watch", "/src/build", NO_EVENTS));
    assert!(matches!(harness.request("watch").read, ProbeRead::Subtree(_)), "a directory's walk");

    harness.disk_mut().remove("/src/build");
    harness.disk_mut().create("/src/build");
    harness.read("watch");

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::AnchorFile), "a file's stat: {request:?}");
}

/// A read that cannot read its file anchor parks the watch; a directory made in the file's place,
/// heard at the parent, sends it down its path, and the Seed of the directory it finds walks it.
#[test]
fn anchor_loss_via_probe_failed_recovers_via_subtree() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::Subtree(_)), "a directory's walk: {request:?}");
}

/// A file watch whose anchor an atomic save replaces finds the replacement in the step that hears
/// the departure, never resting, so it says no line of its path, and runs once the window the
/// replacement opened closes: the replacement differs from the baseline its first read pinned, which
/// stands.
#[test]
fn replace_of_anchor_runs_where_the_replacement_differs_from_the_baseline() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("static", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("static");
    let found = harness.watch("static").baseline().clone();

    harness.disk_mut().replace("/watch/app.log");
    let saved = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let returned = harness.watch("static");
    assert_eq!(returned.label(), StateLabel::Verifying, "found in the step of the departure");
    assert_eq!(said(&saved), [""; 0], "{:?}", saved.diagnostics);
    assert_eq!(returned.baseline(), &found, "the baseline stands");

    let fired = harness.conclude("static");
    assert_eq!(fired.effects.len(), 1, "the replacement runs: {:?}", fired.diagnostics);
    let (Some(TreeSnapshot::File(replacement)), Baseline::Snapshot(TreeSnapshot::File(original))) =
        (harness.watch("static").view(), &found)
    else {
        panic!("a file's view and baseline: {found:?}")
    };
    assert_ne!(replacement.fs_id(), original.fs_id(), "the run's view is another object");
}

/// An atomic save's note at the parent can come before the anchor's own: at rest it moves nothing,
/// and the anchor's departure after it finds the replacement at once, which runs with no note of
/// the parent's after it.
#[test]
fn parent_event_before_departure_still_recovers_and_fires() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("ordering-race", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("ordering-race");
    harness.disk_mut().replace("/watch/app.log");

    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let resting = harness.watch("ordering-race");
    assert_eq!(
        resting.label(),
        StateLabel::Idle,
        "the parent's note moves a watch at rest nowhere"
    );
    assert!(!resting.is_probing());

    let found = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    assert!(found.effects.is_empty(), "finding its anchor runs nothing");
    let fired = harness.conclude("ordering-race");
    assert_eq!(fired.effects.len(), 1, "it runs with no note of the parent's after the departure");
}

/// A closing read that finds the anchor gone loses it, as a removal racing the read does: the watch
/// waits for it in its directory, and the anchor made there again runs the change the read was sent
/// for, its tree differing from the baseline the loss kept.
#[test]
fn standard_vanished_recovers_live_anchor_and_fires() {
    let mut harness = Harness::new(["/watch/data/f.txt"]);
    harness.attach(request("data", "/watch/data", DEFAULT_EVENTS));
    harness.read("data");
    harness.disk_mut().write("/watch/data/f.txt", 1);
    harness.inject("/watch/data/f.txt", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("data");

    harness.disk_mut().remove("/watch/data");
    harness.read("data");
    let waiting =
        StateAccount::Pending { awaits: "data".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("data").state(harness.now()), waiting, "it waits, not parks");

    harness.disk_mut().create("/watch/data/");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert!(found.effects.is_empty(), "finding its anchor runs nothing");
    let fired = harness.conclude("data");
    assert_eq!(fired.effects.len(), 1, "the interrupted change runs once the anchor is back");
}

/// Saves that replace the anchor faster than its settle run once: each is read at once and opens
/// the one burst's window again, which closes a `settle` after the last.
#[test]
fn replace_storm_within_settle_window_fires_once() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("storm", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("storm");

    for _ in 0..3 {
        harness.advance(Duration::from_millis(10));
        harness.disk_mut().replace("/watch/app.log");
        let saved = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
        assert!(saved.effects.is_empty(), "nothing runs inside the storm");
        assert!(harness.watch("storm").is_probing(), "each replacement is read at once");
    }

    let fired = harness.conclude("storm");
    assert_eq!(fired.effects.len(), 1, "the storm runs once");
}

/// A name replaced each half `settle` until past `max_settle`, a file by a save and a directory made
/// again: the watch on it runs at its deadline, forced, as the one on the directory above does, a
/// replaced path being a change like another. Where a step sees the name empty between the two, its
/// removal ends that watch's wait, deadline and all, and its return starts another: it runs once, a
/// `settle` after the last.
#[test]
fn an_anchor_replaced_past_its_deadline_is_forced_there_and_one_removed_and_made_again_is_not() {
    let save: fn(&mut Harness) = |harness| {
        harness.disk_mut().replace("/w/x");
        harness.inject("/w/x", FsEvent::Gone(Departure::Removed));
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let make_again: fn(&mut Harness) = |harness| {
        harness.disk_mut().remove("/w/x");
        harness.disk_mut().create("/w/x/");
        harness.disk_mut().create("/w/x/a");
        harness.inject("/w/x", FsEvent::Gone(Departure::Removed));
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let remove_then_make: fn(&mut Harness) = |harness| {
        harness.disk_mut().remove("/w/x");
        harness.inject("/w/x", FsEvent::Gone(Departure::Removed));
        harness.disk_mut().create("/w/x");
        harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let at_its_deadline = (SETTLE * 3, true);
    let after_the_last = (SETTLE / 2 * 7 + SETTLE, false);
    for (stated, replace, on_itself) in [
        ("/w/x", save, at_its_deadline),
        ("/w/x/a", make_again, at_its_deadline),
        ("/w/x", remove_then_make, after_the_last),
    ] {
        // Each run of the watch on `anchor`, by when it ran after the first replacement and whether
        // it was forced, each read answered where it is sent.
        let runs = |anchor: &str| {
            let mut harness = Harness::new([stated]);
            let mut watch = request("w", anchor, DEFAULT_EVENTS);
            watch.parameters.settle.max_settle = SETTLE * 3;
            harness.attach(watch);
            harness.read("w");
            let (first, mut ran) = (harness.now(), Vec::new());
            for step in 0..12 {
                if step < 8 {
                    replace(&mut harness);
                }
                harness.advance(Duration::ZERO);
                while harness.watch("w").is_probing() {
                    let out = harness.read("w");
                    let at = harness.now() - first;
                    ran.extend(out.effects.iter().map(|effect| (at, effect.forced)));
                }
                harness.advance(SETTLE / 2);
            }
            ran
        };

        assert_eq!(runs("/w"), [at_its_deadline], "on its directory");
        assert_eq!(runs("/w/x"), [on_itself], "on itself");
    }
}

/// A save while the last one is read has the file that took its name read in place of it: the late
/// answer of the read it superseded is stale and leaves the new one in flight, and the last save
/// runs once.
#[test]
fn a_save_while_the_last_one_is_read_is_read_in_its_place() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("mid-verify", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("mid-verify");
    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let superseded = harness.request("mid-verify").clone();

    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let read = harness.request("mid-verify").correlation;
    assert_ne!(read, superseded.correlation, "the new file's read is its own");

    let stale = harness.step(probe_response(&superseded, harness.disk().probe(&superseded)));
    let line = Diagnostic::StaleProbeResponse {
        owner: superseded.owner,
        correlation: superseded.correlation,
    };
    assert_eq!(stale.diagnostics[..], [line], "said once, by the one gate an answer passes");
    assert_eq!(harness.request("mid-verify").correlation, read, "the read in flight stands");

    let fired = harness.conclude("mid-verify");
    assert_eq!(fired.effects.len(), 1, "the last save runs once");
}

/// A file anchor replaced before its first read answers, then asked for again by a second watch under
/// a wider mask, as a kernel binds the slot anew and drops the departure queued on the old
/// registration: the first watch holds the file its anchor's watch was placed on, so its read in
/// flight, which may have read the file that left, is sent again, and the file the name holds runs
/// once, as one that appeared.
#[test]
fn a_file_placed_anew_under_an_unread_anchor_is_held_as_one_that_appeared() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("first", "/w/f", ClassSet::CONTENT));
    let unread = harness.request("first").correlation;
    harness.disk_mut().replace("/w/f");

    harness.attach(request("second", "/w/f", ClassSet::CONTENT | ClassSet::METADATA));

    assert_ne!(harness.request("first").correlation, unread, "its read is sent again");
    let fired = harness.conclude("first");
    assert_eq!(fired.effects.len(), 1, "it runs once: {:?}", fired.diagnostics);
}

/// A held anchor's watch placed anew, here as a second watch asks for it, is compared with the
/// first's own read of it: just as read, nothing follows; moved, it is held anew, read whole, none
/// of its last view left. Neither is an entry's finding, so no line names one. The answers are set:
/// no disk places a watch anew on the very file a read took.
#[test]
fn a_held_anchor_placed_anew_is_compared_with_its_own_read() {
    let as_read: fn(Stamp) -> Stamp = |stamp| stamp;
    let written: fn(Stamp) -> Stamp = |stamp| Stamp::synthetic(stamp.size() + 1, UNIX_EPOCH);
    for (found, after) in
        [(as_read, (StateLabel::Idle, true)), (written, (StateLabel::Verifying, false))]
    {
        let mut harness = Harness::new(["/w/f"]);
        harness.attach(request("first", "/w/f", ClassSet::CONTENT));
        harness.read("first");
        let Some(TreeSnapshot::File(read)) = harness.watch("first").view() else {
            panic!("a file's view: {:?}", harness.watch("first").view())
        };
        let stamp = found(read.stamp().expect("a regular file's"));
        let bound = EntryStat::File { fs_id: read.fs_id(), stamp };
        harness.watcher_mut().answer_next("/w/f", WatchOutcome::Placed(bound));

        let placed = harness.attach(request("second", "/w/f", ClassSet::CONTENT));

        let first = harness.watch("first");
        assert_eq!((first.label(), first.view().is_some()), after, "{stamp:?}");
        assert!(
            !placed
                .diagnostics
                .iter()
                .any(|line| matches!(line, Diagnostic::BoundNotAsRead { .. })),
            "{:?}",
            placed.diagnostics,
        );
    }
}

/// What a watch was told of its anchor, and which of its directories no read could read, go with
/// the object they were of, replaced as the burst rests or as its read is out. The one that takes
/// the name is read whole, its own unread directory named for it; and a write heard in it, that read
/// not taken, waits for the closing read, no listing of the last object asking for a look before
/// it. `beside`, on the same anchor, reads the new one, so the write is heard.
#[test]
fn what_was_said_and_left_unread_of_a_replaced_anchor_is_not_the_next_ones() {
    for reading in [false, true] {
        let mut harness = Harness::new(["/v/w/f"]);
        for name in ["w", "beside"] {
            harness.attach(request(name, "/v/w", DEFAULT_EVENTS));
            harness.read(name);
        }
        harness.disk_mut().create("/v/w/a/");
        harness.disk_mut().close("/v/w/a");
        harness.inject("/v/w", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance_to_read("w");
        harness.read("w");
        if reading {
            harness.advance_to_read("w");
        }
        harness.disk_mut().rename("/v/w", "/v/old");
        for made in ["/v/w/", "/v/w/f", "/v/w/a/"] {
            harness.disk_mut().create(made);
        }

        harness.inject("/v/w", FsEvent::Gone(Departure::Renamed));

        let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
            panic!("it reads the new one: {:?}", harness.watch("w").state(harness.now()))
        };
        assert_eq!(burst.unread.count, 0, "reading {reading}: {:?}", burst.unread);
        harness.read("beside");
        harness.disk_mut().close("/v/w/a");
        let read = harness.read("w");
        assert_eq!(unreadable(&read), [path("/v/w/a")], "reading {reading}");
        harness.advance(SETTLE / 5);
        harness.disk_mut().write("/v/w/f", 1);
        harness.inject("/v/w/f", FsEvent::Changed(ClassSet::CONTENT));
        assert_eq!(reads_in_ms(&harness, "w"), 100, "reading {reading}: a settle on");
    }
}

/// A departure told of a held anchor that never left its name, as a note raised by a registration
/// the slot has let go is, costs a look and an ask, whose answer finds the anchor the watch holds:
/// at rest it rests on, nothing read, and nothing counted.
#[test]
fn a_stale_departure_of_a_held_anchor_costs_a_look_and_an_ask() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w/f", DEFAULT_EVENTS));
    harness.read("w");
    let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());

    harness.inject("/w/f", FsEvent::Gone(Departure::Removed));

    assert_eq!(harness.watch("w").label(), StateLabel::Idle);
    assert_eq!(harness.watcher().looks()[looked..], ["/w", "/w/f"].map(Path::new));
    assert_eq!(harness.watcher().asks()[asked..], ["/w/f"]);
    let ReactionAccount::Spawn { suppressed_count, .. } = harness.watch("w").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(suppressed_count, 0);
}

/// A save that deletes the anchor and writes it anew: the look its departure sends finds no anchor
/// and the watch waits, said so; the write's note at the parent looks again, and that look, which
/// finds the anchor, says the wait lifted and nothing of waiting; the return runs.
#[test]
fn delete_then_write_awaits_narrated_then_recovers() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("del-then-write", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("del-then-write");
    let watch = harness.watch("del-then-write").id();

    harness.disk_mut().remove("/watch/app.log");
    let lost = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    assert!(
        lost.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathAwaitingSegment { watch: reference, prefix, segment }
                if reference.id == watch && *prefix == path("/watch") && segment == "app.log",
        )),
        "a loss's look that finds nothing says it waits: {:?}",
        lost.diagnostics,
    );
    let waiting = StateAccount::Pending {
        awaits: "app.log".into(),
        under: path("/watch"),
        unwatchable: None,
    };
    assert_eq!(harness.watch("del-then-write").state(harness.now()), waiting);

    harness.disk_mut().create("/watch/app.log");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(said(&found), ["pending_path_materialized"], "{:?}", found.diagnostics);
    assert_eq!(lifted(&found), Some((StateLabel::Pending, DescentWitness::Appeared)));
    assert!(harness.watch("del-then-write").is_probing(), "the return's Seed reads at its birth");
    let fired = harness.conclude("del-then-write");
    assert_eq!(fired.effects.len(), 1, "the save runs once its anchor is back");
}

/// A read that finds nothing at an anchor that is there, as one that raced its rename away and back
/// does, loses nothing: said, it has the watch of the directory above asked for again and then the
/// anchor's, whose answer finds the anchor the watch holds, and is taken as one that could not read.
/// Before a run it is read again a `settle` on, and the change it was sent for runs; after one, what
/// the run absorbed is left to the next change.
#[test]
fn a_read_that_finds_nothing_at_an_anchor_that_is_there_loses_nothing() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w/f", DEFAULT_EVENTS));
    harness.read("w");
    let write = |harness: &mut Harness, size| {
        harness.disk_mut().write("/w/f", size);
        harness.inject("/w/f", FsEvent::Changed(ClassSet::CONTENT));
    };
    let find_nothing = |harness: &mut Harness| {
        let asked = harness.watcher().asks().len();
        let missed = harness.answer("w", ProbeOutcome::Vanished);
        let vanished = Diagnostic::ProbeVanished { watch: harness.watch("w").reference() };
        assert_eq!(missed.diagnostics[..], [vanished]);
        assert_eq!(harness.watcher().asks()[asked..], ["/w", "/w/f"]);
    };

    write(&mut harness, 1);
    harness.advance_to_read("w");
    find_nothing(&mut harness);
    assert_eq!(reads_in_ms(&harness, "w"), 100);
    harness.conclude("w");

    write(&mut harness, 2);
    harness.end_run("w", EffectOutcome::Ok);
    find_nothing(&mut harness);
    let left = ScopeAccount::Paths(Sample { count: 1, first: vec![path("/w/f")] });
    let rests = StateAccount::Idle { left_unread: Some(left) };
    assert_eq!(harness.watch("w").state(harness.now()), rests);
}

/// A read that finds another directory at the anchor's name says so whatever it proves. The one that
/// took the name here, by a swap two names above it that no event said, holds a directory no walk
/// may read: nothing of the answer is the view, and the watch holds that one anew all the same, and
/// reads it whole at once.
#[test]
fn another_directory_at_the_anchors_name_is_held_though_the_answer_is_not_taken() {
    let mut harness = Harness::new(["/a/b/w/f"]);
    harness.attach(request("w", "/a/b/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().rename("/a", "/old");
    for made in ["/a/", "/a/b/", "/a/b/w/", "/a/b/w/shut/"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().close("/a/b/w/shut");
    harness.inject("/a/b/w/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("w");
    let asked = harness.watcher().asks().len();

    let unread = harness.read("w");

    assert_eq!(unreadable(&unread), [path("/a/b/w/shut")]);
    assert_eq!(harness.watcher().asks()[asked..], ["/a/b", "/a/b/w"]);
    assert!(harness.watch("w").view().is_none(), "nothing left of the last one");
    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
}

/// A read that finds no anchor at its name has each directory of its path asked for again that a
/// watch stands on or is anchored at, whichever watch: here `inner`'s own stand, the anchor of
/// `outer` and its stand, and not `/a/b`, which `outer`'s view alone lists.
#[test]
fn a_path_in_doubt_is_asked_for_at_each_directory_a_watch_leans_on() {
    let mut harness = Harness::new(["/a/b/w/f"]);
    for (name, anchor) in [("outer", "/a"), ("inner", "/a/b/w/f")] {
        harness.attach(request(name, anchor, DEFAULT_EVENTS));
        harness.read(name);
    }
    harness.disk_mut().write("/a/b/w/f", 1);
    harness.inject("/a/b/w/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("inner");
    let asked = harness.watcher().asks().len();

    harness.answer("inner", ProbeOutcome::Vanished);

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/a", "/a/b/w", "/a/b/w/f"]);
    assert_eq!(harness.watch("outer").unwatched().entries.count, 0, "nor put in doubt");
}

/// `w` on `/w`, whose view lists `d/e/f`: a write at `f` heard, and the closing read it rests for
/// in flight, rooted at `f`'s listing.
fn walking_below_the_anchor() -> Harness {
    let mut harness = Harness::new(["/w/d/e/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/d/e/f", 1);
    harness.inject("/w/d/e/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d/e"), "rooted at f's listing");
    harness
}

/// A read whose root below the anchor is gone, an `rm -rf` racing it, is no loss of the anchor: the
/// next read, a look taken at once, roots at the listing that held the root, and climbs no further
/// than the removal reached, at depth two, then at depth one, nothing let go and nothing said.
#[test]
fn a_walk_whose_root_below_the_anchor_is_gone_reads_the_listing_that_held_it() {
    let mut harness = walking_below_the_anchor();
    harness.disk_mut().remove("/w/d");
    let held: Vec<PathBuf> = harness.watcher().held().into_iter().map(Path::to_path_buf).collect();

    for listing in ["/w/d", "/w"] {
        let gone = harness.read("w");
        assert!(
            !gone.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
            "a root below the anchor says nothing: {:?}",
            gone.diagnostics,
        );
        assert_eq!(harness.watcher().held(), held, "nothing let go");
        assert_eq!(reads_in_ms(&harness, "w"), 0, "at {listing}");
        harness.advance_to_read("w");
        assert_eq!(root_path(harness.request("w")), Path::new(listing));
    }
}

/// A read whose root below the anchor is another directory by now, which no event said, climbs as
/// from one gone; and the read of the listing that held it asks for the new one's watch.
#[test]
fn a_directory_below_the_anchor_swapped_unheard_is_watched_once_the_listing_above_is_read() {
    let mut harness = walking_below_the_anchor();
    harness.disk_mut().remove("/w/d/e");
    harness.disk_mut().create("/w/d/e/");

    harness.read("w");

    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d"), "the listing that held it");
    let asked = harness.watcher().asks().len();
    harness.read("w");
    assert_eq!(harness.watcher().asks()[asked..], ["/w/d/e"]);
}

/// A closing read in flight as its deadline falls, its root below the anchor gone, is no answer the
/// burst can end on: the next closing read goes in that step, with no rest before it, and its answer
/// is the burst's last.
#[test]
fn a_closing_read_whose_root_is_gone_at_a_reached_deadline_is_followed_at_once() {
    let mut harness = walking_below_the_anchor();
    harness.advance(MAX_SETTLE);
    harness.disk_mut().remove("/w/d/e");

    harness.read("w");

    assert_eq!(root_path(harness.request("w")), Path::new("/w/d"), "the listing that held it");
    let last = harness.read("w");
    let [effect] = &last.effects[..] else { panic!("one Effect: {:?}", last.effects) };
    assert!(effect.forced, "the deadline's");
}

/// A closing read in flight as its deadline falls, which finds nothing at an anchor that is there,
/// is no answer the burst can end on either: the next goes in that step, and its answer is the
/// burst's last. Nothing asked for quiet since the window closed, so the deadline forces no run.
#[test]
fn a_closing_read_that_finds_no_anchor_at_a_reached_deadline_is_followed_at_once() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w/f", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/f", 1);
    harness.inject("/w/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("w");
    harness.advance(MAX_SETTLE);

    harness.answer("w", ProbeOutcome::Vanished);

    let last = harness.read("w");
    let [effect] = &last.effects[..] else { panic!("one Effect: {:?}", last.effects) };
    assert!(!effect.forced);
}

/// A read whose root below the anchor may not be read could not read that directory: it is named
/// once, read again a window later, and at the deadline the burst gives up, the directory named
/// again; the watch neither parks nor lets a watch go.
#[test]
fn a_walk_whose_root_below_the_anchor_may_not_be_read_retries_and_never_parks() {
    let mut harness = walking_below_the_anchor();
    let deadline = harness.now() + MAX_SETTLE;
    let held: Vec<PathBuf> = harness.watcher().held().into_iter().map(Path::to_path_buf).collect();
    let denied = || ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    let root = LossyPath::from(Path::new("/w/d/e"));

    let first = harness.answer("w", denied());
    assert_eq!(
        unreadable(&first),
        slice::from_ref(&root),
        "named as a directory it could not read"
    );
    assert!(
        !first.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeFailed { .. })),
        "it says nothing of the anchor: {:?}",
        first.diagnostics,
    );
    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d/e"), "the same root, again");
    let mut last = harness.answer("w", denied());
    assert!(unreadable(&last).is_empty(), "named once a burst");
    while harness.watch("w").label() != StateLabel::Idle {
        harness.advance_to_read("w");
        assert!(harness.now() <= deadline, "its deadline ends the burst");
        last = harness.answer("w", denied());
    }

    let ceiling = Diagnostic::QuiescenceCeilingUnreadable {
        watch: harness.watch("w").reference(),
        first_unread: root,
    };
    assert!(last.diagnostics.contains(&ceiling), "{:?}", last.diagnostics);
    assert_eq!(harness.watcher().held(), held, "given up, not parked: nothing let go");
}

/// A closing read whose root is gone leaves no directory its burst could not read, all it was sent
/// for having gone with the root: the one it was denied, made again and denied again, is named again.
#[test]
fn a_directory_gone_and_made_again_closed_is_named_again() {
    let mut harness = walking_below_the_anchor();
    let denied = harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    assert_eq!(unreadable(&denied), [path("/w/d/e")]);
    harness.advance_to_read("w");
    harness.disk_mut().remove("/w/d/e");
    harness.read("w");
    // The look at the listing that held it, which shows it gone.
    harness.advance_to_read("w");
    harness.read("w");
    harness.disk_mut().create("/w/d/e/");
    harness.disk_mut().close("/w/d/e");
    harness.inject("/w/d", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");

    let closed = harness.read("w");

    assert_eq!(unreadable(&closed), [path("/w/d/e")], "named again, in the same burst");
}

/// `w` on `/w`, whose view lists `d/f`: its run over a write at `f`, the command having written `f`
/// again, and the read after the run in flight, rooted at `f`'s listing.
fn rebasing_below_the_anchor() -> Harness {
    let mut harness = Harness::new(["/w/d/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/d/f", 1);
    harness.inject("/w/d/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.conclude("w");
    harness.disk_mut().write("/w/d/f", 2);
    harness.inject("/w/d/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.end_run("w", EffectOutcome::Ok);
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d"), "rooted at f's listing");
    harness
}

/// A read after a run whose root below the anchor is gone took nothing of the tree, and is no loss
/// of the anchor: nothing is said, and it goes on at the listing that held the root, the run's still.
/// A removal no event has said by then is the run's own, folded, and the watch rests; one an event
/// said since the run ended is run on, its window open since that event.
#[test]
fn a_rebase_whose_root_below_the_anchor_is_gone_reads_the_listing_that_held_it() {
    for told in [false, true] {
        let mut harness = rebasing_below_the_anchor();
        harness.disk_mut().remove("/w/d");
        if told {
            harness.inject("/w/d", FsEvent::Gone(Departure::Removed));
            harness.delay(SETTLE / 2);
        }

        let gone = harness.read("w");

        assert!(
            !gone.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
            "a root below the anchor gone is no loss: {:?}",
            gone.diagnostics,
        );
        assert_eq!(harness.watch("w").label(), StateLabel::Rebasing, "told {told}");
        assert_eq!(root_path(harness.request("w")), Path::new("/w"), "the listing that held it");
        harness.read("w");
        if told {
            let state = harness.watch("w").state(harness.now());
            let StateAccount::Batching { burst, .. } = state else {
                panic!("a burst restarts on it: {state:?}")
            };
            let opened_path = Some(path("/w/d"));
            let opened =
                WindowAccount { quiet_ms: 50, opened_by: WindowTrigger::Event, opened_path };
            assert_eq!(burst.opened, Some(opened));
            assert_eq!(harness.conclude("w").effects.len(), 1, "it is run on");
        } else {
            let rested = harness.watch("w");
            let rests = StateAccount::Idle { left_unread: None };
            assert_eq!(rested.state(harness.now()), rests);
            let view = rested.view().expect("read");
            assert_eq!(rested.baseline(), &Baseline::Snapshot(view), "folded");
        }
    }
}

/// A read after a run that roots below the anchor says nothing of the name: another directory found
/// there while it is in flight, by another watch's ask, has it sent again, of the whole subtree,
/// and the watch rests on what that reads.
#[test]
fn a_rebase_below_an_anchor_another_watch_finds_replaced_is_sent_again() {
    let mut harness = rebasing_below_the_anchor();
    harness.disk_mut().rename("/w/d", "/d");
    harness.disk_mut().rename("/w", "/old");
    harness.disk_mut().create("/w/");
    harness.disk_mut().rename("/d", "/w/d");

    harness.attach(request("other", "/w", DEFAULT_EVENTS));

    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
    harness.read("w");
    let rested = harness.watch("w");
    assert_eq!(rested.state(harness.now()), StateAccount::Idle { left_unread: None });
    let view = rested.view().expect("read");
    assert_eq!(rested.baseline(), &Baseline::Snapshot(view), "folded");
}

/// A read after a run whose root below the anchor refuses its own `lstat` could not read: the root
/// is named, once, nothing is said of the anchor, which stands, and the watch rests, leaving what
/// its run absorbed to the next change's burst.
#[test]
fn a_rebase_denied_its_root_below_the_anchor_leaves_what_its_run_absorbed() {
    let mut harness = rebasing_below_the_anchor();

    let denied = harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    assert_eq!(unreadable(&denied), [path("/w/d")], "named once");
    assert!(
        !denied.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeFailed { .. })),
        "it says nothing of the anchor: {:?}",
        denied.diagnostics,
    );
    let left = ScopeAccount::Paths(Sample { count: 1, first: vec![path("/w/d/f")] });
    assert_eq!(
        harness.watch("w").state(harness.now()),
        StateAccount::Idle { left_unread: Some(left) }
    );
}
