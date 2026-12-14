//! A watch whose anchor is not there yet: its descent waits under the deepest directory of its path
//! the disk holds — a name no watch is put on, a file mid-path or a link, is one not there yet —
//! and looks again at each change there, a change its look in flight met owed one of its own. The
//! Seed its anchor's arrival opens runs where a look saw the anchor absent first, and pins where
//! every look found its segment at once.

use super::{path, request};
use specter_core::{
    ClassSet, Departure, DescentEntry, DescentWitness, Diagnostic, EffectCompletion, EffectOutcome,
    EntryKind, ForcedWindow, FsEvent, ProbeFailure, ProbeOutcome, ProbeRequest, StateLabel,
    UnwatchableKind, WatchState, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS};
use specter_engine::{Input, WatchReaction};
use std::path::Path;

/// A file that appears after its watch attached is witnessed: the descent's look found it absent,
/// and the look its parent's change sends finds it, so the Seed born there owes its appearance a
/// run, which its second read runs. The watch then runs as any does: a write to its file runs again.
#[test]
fn pending_path_witnessed_appearance_fires() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    let waiting =
        WatchState::Pending { awaits: "app.log".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("pending").state(harness.now()), waiting);

    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let found = harness.read("pending");
    assert!(found.effects().is_empty(), "finding the anchor runs nothing");
    let first = harness.read("pending");
    assert!(first.effects().is_empty(), "a read over no view reopens the window");
    let fired = harness.conclude("pending");
    let [effect] = fired.effects() else { panic!("the appearance runs: {:?}", fired.effects()) };

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(harness.watch("pending").label(), StateLabel::Idle);
    harness.disk_mut().write("/watch/app.log", 1);
    harness.inject("/watch/app.log", FsEvent::Changed(ClassSet::CONTENT));
    let written = harness.conclude("pending");
    assert_eq!(written.effects().len(), 1, "a write to its file runs again");
}

/// The deadline falls while a witnessed appearance's Seed takes its read at its birth: that read is
/// a closing read, so its answer is the burst's last, and the run it forces inside the window the
/// appearance opened is the appearance's — forced by an event. Its line names no entry: the read,
/// over no view, reopened the window at none.
#[test]
fn an_appearance_forced_on_its_first_read_runs_as_its_event() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("pending");
    let first_read = harness.request("pending").correlation();

    harness.advance(MAX_SETTLE);
    assert_eq!(harness.request("pending").correlation(), first_read, "the read in flight is kept");
    let out = harness.read("pending");

    let [effect] = out.effects() else {
        panic!("its answer is the burst's last: {:?}", out.effects())
    };
    assert!(effect.forced, "the deadline cut the appearance's window short");
    let fired = out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::SubFired { forced, .. } => Some(forced),
        _ => None,
    });
    assert_eq!(fired, Some(&Some(ForcedWindow { by: WindowTrigger::Event, path: None })));
}

/// A change at a descent's prefix while its look is in flight is owed a look of its own: the look
/// in flight may have read the prefix before the change, as here, where it finds the anchor still
/// absent. The look owed then finds it, completing the absence and the presence of an appearance,
/// so the Seed runs, as with no race (`pending_path_witnessed_appearance_fires`).
#[test]
fn pending_path_event_racing_inflight_probe_repays_and_fires() {
    let mut harness = Harness::new(["/watch/"]);
    harness.want(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("pending");
    let look = harness.request("pending").clone();
    let before = harness.disk().probe(&look);

    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let in_flight = harness.request("pending").correlation();
    assert_eq!(in_flight, look.correlation(), "the change sends no look while one is in flight");

    harness.answer("pending", before);
    let owed = harness.request("pending").correlation();
    assert_ne!(owed, look.correlation(), "the look the change is owed, sent as the first ends");
    harness.read("pending");
    let WatchState::Verifying { burst, .. } = harness.watch("pending").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("pending").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "an appearance, witnessed through the race, opens its window");
    let fired = harness.conclude("pending");
    assert_eq!(fired.effects().len(), 1, "it runs");
}

/// Changes beside the path at its prefixes while a descent looks are no appearance of its anchor:
/// each look found its segment at once, so the Seed born at the anchor is cold, and pins.
#[test]
fn sibling_churn_during_attach_descent_pins_silently() {
    let mut harness = Harness::new(["/watch/a/b/"]);
    harness.want(request("churn", "/watch/a/b", DEFAULT_EVENTS));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("churn");
    let look = harness.request("churn").correlation();
    harness.disk_mut().create("/watch/sibling");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(harness.request("churn").correlation(), look, "the look in flight stands");

    harness.read("churn");
    let look = harness.request("churn").correlation();
    harness.disk_mut().create("/watch/a/sibling");
    harness.inject("/watch/a", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(harness.request("churn").correlation(), look, "the look in flight stands");

    let found = harness.read("churn");
    assert!(
        found.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathMaterialized {
                entry: DescentEntry::Attach,
                witness: DescentWitness::Unobserved,
                ..
            }
        )),
        "found at once by its attach, never absent: {:?}",
        found.diagnostics,
    );
    let seeded = harness.read("churn");
    assert!(seeded.effects().is_empty(), "the cold Seed pins");
    let WatchReaction::Spawn { history, .. } = harness.watch("churn").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 0);
}

/// A descent's prefix gone while it looks is the whole path's absence: the descent climbs to the
/// parent it can stand on, and the path made again is an appearance, whose Seed runs.
#[test]
fn prefix_vanished_rewind_then_recompletion_fires() {
    let mut harness = Harness::new(["/watch/a/"]);
    harness.want(request("vanish", "/watch/a/b", DEFAULT_EVENTS));
    // `/` lists `watch`, and `/watch` lists `a`: the descent's look at `/watch/a` in flight.
    harness.read("vanish");
    harness.read("vanish");

    harness.disk_mut().remove("/watch/a");
    let rewound = harness.read("vanish");
    assert!(
        rewound
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. })),
        "the climb is said: {:?}",
        rewound.diagnostics,
    );
    let looking =
        WatchState::Pending { awaits: "a".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("vanish").state(harness.now()), looking);

    harness.disk_mut().create("/watch/a/");
    harness.disk_mut().create("/watch/a/b");
    harness.read("vanish");
    let found = harness.read("vanish");
    assert!(found.effects().is_empty(), "finding the anchor runs nothing");
    let fired = harness.conclude("vanish");
    assert_eq!(fired.effects().len(), 1, "the path made again runs");
}

/// A descent's look that cannot read its prefix says so and waits there.
#[test]
fn pending_path_failed_probe_retains_state() {
    let mut harness = Harness::new(["/var/"]);
    harness.want(request("watch", "/var/missing", NO_EVENTS));
    // `/` lists `var`: the descent's look at `/var` in flight.
    harness.read("watch");

    let failed = harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    assert!(
        failed.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathProbeFailed { failure: ProbeFailure::Denied { errno: 13 }, .. }
        )),
        "{:?}",
        failed.diagnostics,
    );
    let waiting =
        WatchState::Pending { awaits: "missing".into(), under: path("/var"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), waiting);
}

/// A descent an attach began waits unsaid where its look finds nothing — its steady state, where a
/// loss's says so — and a change at its prefix looks again at once, with no settle.
#[test]
fn pending_path_event_at_prefix_emits_fresh_probe() {
    let mut harness = Harness::new(["/var/"]);
    harness.want(request("watch", "/var/missing", NO_EVENTS));
    // `/` lists `var`: the descent's look at `/var` in flight.
    harness.read("watch");
    let waiting = harness.read("watch");
    assert!(
        !waiting
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathAwaitingSegment { .. })),
        "an attach's wait is unsaid: {:?}",
        waiting.diagnostics,
    );
    assert!(!harness.watch("watch").is_probing());

    harness.disk_mut().create("/var/other");
    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    assert!(harness.watch("watch").is_probing(), "the change at its prefix looks again");
}

/// Descents that wait at one prefix for one name share its watch, and a change there sends each of
/// them looking, a look each.
#[test]
fn a_change_at_a_prefix_sends_each_descent_waiting_there_looking() {
    let mut harness = Harness::new(["/w/"]);
    for name in ["a", "b", "c"] {
        harness.attach(request(name, &format!("/w/x/{name}"), NO_EVENTS));
        assert!(!harness.watch(name).is_probing(), "{name} waits");
    }
    assert_eq!(harness.watcher().asks(), ["/", "/w"], "each asked for once");

    harness.disk_mut().create("/w/other");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));

    let waiting = WatchState::Pending { awaits: "x".into(), under: path("/w"), unwatchable: None };
    for name in ["a", "b", "c"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
        assert!(harness.watch(name).is_probing(), "{name} looks");
    }
}

/// One change at a directory reaches every watch waiting at it in one step: the descent waiting under
/// it looks again, the watch parked to resume at it looks for its anchor, and a watch of another
/// tree stays at rest.
#[test]
fn event_routes_descent_and_recovery_in_single_pass() {
    let mut harness = Harness::new(["/root/bar/", "/elsewhere/"]);
    harness.attach(request("watch-a", "/root/foo", NO_EVENTS));
    harness.attach(request("watch-b", "/root/bar", DEFAULT_EVENTS));
    harness.read("watch-b");
    harness.disk_mut().create("/root/bar/x");
    harness.inject("/root/bar", FsEvent::Changed(ClassSet::STRUCTURE));
    // The look the listing's change owes cannot read the anchor.
    harness.advance_to_read("watch-b");
    harness.answer("watch-b", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = WatchState::Parked { resumes_at: Some(path("/root")) };
    assert_eq!(harness.watch("watch-b").state(harness.now()), parked);
    harness.attach(request("watch-c", "/elsewhere", NO_EVENTS));
    harness.read("watch-c");

    harness.disk_mut().create("/root/new");
    harness.inject("/root", FsEvent::Changed(ClassSet::STRUCTURE));

    for (name, awaits) in [("watch-a", "foo"), ("watch-b", "bar")] {
        let looking =
            WatchState::Pending { awaits: awaits.into(), under: path("/root"), unwatchable: None };
        assert_eq!(harness.watch(name).state(harness.now()), looking, "{name}");
        assert!(harness.watch(name).is_probing(), "{name} looks");
    }
    let other = harness.watch("watch-c");
    assert_eq!(other.label(), StateLabel::Idle, "a watch of another tree stays at rest");
    assert!(!other.is_probing());
}

/// A path cannot run through a file: a segment that is no directory, and not the anchor, is one not
/// there yet. The descent waits at its prefix, its absence seen, and goes on down when a directory
/// takes the name, where the anchor it finds at once is an appearance.
#[test]
fn a_middle_segment_made_as_a_file_holds_the_descent_at_its_prefix() {
    let mut harness = Harness::new(["/foo/mid"]);
    harness.attach(request("guard", "/foo/mid/bar", NO_EVENTS));

    let waiting =
        WatchState::Pending { awaits: "mid".into(), under: path("/foo"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), waiting, "it waits at its prefix");
    assert!(!harness.watch("guard").is_probing(), "and looks again at the prefix's next change");

    harness.disk_mut().remove("/foo/mid");
    harness.disk_mut().create("/foo/mid/");
    harness.disk_mut().create("/foo/mid/bar/");
    harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("guard");
    let entered =
        WatchState::Pending { awaits: "bar".into(), under: path("/foo/mid"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), entered, "into the directory");
    harness.read("guard");

    let WatchState::Verifying { burst, .. } = harness.watch("guard").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("guard").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the path seen incomplete, the anchor's arrival opens it");
}

/// A descent ends only on what a watch is put on: a symbolic link or a special file at the anchor's
/// name is one not there yet. The descent says what holds the name and keeps it until a look finds
/// the name empty, waiting at its prefix with no watch there; a regular file that then takes the
/// name is an appearance. A special file is no object of the disk, so its look is answered by hand.
#[test]
fn a_symlink_or_special_file_at_the_anchor_is_one_not_there_yet() {
    for kind in [UnwatchableKind::Symlink, UnwatchableKind::Special] {
        let mut harness = Harness::new(["/foo/"]);
        harness.want(request("guard", "/foo/bar", NO_EVENTS));
        // `/` lists `foo`: the descent's look at `/foo` in flight.
        harness.read("guard");
        let found = if kind == UnwatchableKind::Symlink {
            harness.disk_mut().symlink("/foo/bar");
            harness.read("guard")
        } else {
            let special = ProbeOutcome::SegmentObserved { kind: Some(EntryKind::Special) };
            harness.answer("guard", special)
        };

        let [Diagnostic::PendingPathUnwatchable { segment, kind: said, .. }] =
            found.diagnostics.as_slice()
        else {
            panic!("{kind:?}: its line alone: {:?}", found.diagnostics)
        };
        assert_eq!((segment.as_str(), *said), ("bar", kind));
        let held = WatchState::Pending {
            awaits: "bar".into(),
            under: path("/foo"),
            unwatchable: Some(kind),
        };
        assert_eq!(harness.watch("guard").state(harness.now()), held, "{kind:?}");
        assert!(!harness.watch("guard").is_probing(), "{kind:?}: until the prefix's next change");
        assert_eq!(harness.watcher().watched("/foo/bar"), None, "{kind:?}: no watch at the name");

        if kind == UnwatchableKind::Symlink {
            harness.disk_mut().remove("/foo/bar");
        }
        harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.read("guard");
        let emptied =
            WatchState::Pending { awaits: "bar".into(), under: path("/foo"), unwatchable: None };
        assert_eq!(harness.watch("guard").state(harness.now()), emptied, "{kind:?}");

        harness.disk_mut().create("/foo/bar");
        harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.read("guard");
        let WatchState::Verifying { burst, .. } = harness.watch("guard").state(harness.now())
        else {
            panic!("{kind:?}: its Seed reads: {:?}", harness.watch("guard").state(harness.now()))
        };
        let appeared = WindowAccount {
            quiet_ms: 0,
            opened_by: WindowTrigger::Event,
            opened_path: Some(path("/foo/bar")),
        };
        assert_eq!(burst.opened, Some(appeared), "{kind:?}: the file's appearance, at the anchor");
    }
}

/// A symbolic link another watch lists is no anchor and no prefix: an attach at one, or through one,
/// descends from the listing's directory and asks for no watch, and its look names what holds the
/// anchor's own name and waits in silence on one met short of it.
#[test]
fn an_attach_at_or_through_a_listed_symlink_descends_from_its_parent() {
    let mut harness = Harness::new(["/w/"]);
    harness.disk_mut().symlink("/w/l");
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");

    for (anchor, said) in [("/w/l", Some(UnwatchableKind::Symlink)), ("/w/l/x", None)] {
        let asked = harness.watcher().asks().len();
        harness.want(request(anchor, anchor, NO_EVENTS));
        assert_eq!(harness.watcher().asks().len(), asked, "{anchor}: no watch asked");

        let look = harness.read(anchor);

        let named = look.diagnostics.iter().find_map(|line| match line {
            Diagnostic::PendingPathUnwatchable { kind, .. } => Some(*kind),
            _ => None,
        });
        assert_eq!(named, said, "{anchor}");
        let waiting =
            WatchState::Pending { awaits: "l".into(), under: path("/w"), unwatchable: said };
        assert_eq!(harness.watch(anchor).state(harness.now()), waiting, "{anchor}");
    }
}

/// A regular file another watch lists is a prefix: an attach through one descends from the file,
/// and asks a watch there where the listing, hearing structure alone, holds none. Its look finds
/// nothing below the file: the descent climbs to the listing's directory, said, lets the file's watch
/// go, and waits for the file's name.
#[test]
fn an_attach_through_a_listed_file_descends_from_the_file_and_rewinds() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w", ClassSet::STRUCTURE));
    harness.read("w");
    let asked = harness.watcher().asks().len();

    harness.want(request("x", "/w/f/y", NO_EVENTS));
    assert_eq!(harness.watcher().asks()[asked..], ["/w/f"], "a watch asked at the file");
    let on_the_file =
        WatchState::Pending { awaits: "y".into(), under: path("/w/f"), unwatchable: None };
    assert_eq!(harness.watch("x").state(harness.now()), on_the_file);

    let climbed = harness.read("x");
    assert!(
        climbed
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. })),
        "the climb is said: {:?}",
        climbed.diagnostics,
    );
    harness.read("x");

    let waiting = WatchState::Pending { awaits: "f".into(), under: path("/w"), unwatchable: None };
    assert_eq!(harness.watch("x").state(harness.now()), waiting);
    assert!(!harness.watch("x").is_probing(), "until the directory's next change");
    assert_eq!(harness.watcher().watched("/w/f"), None, "the file's watch let go");
}

/// The removal of a waiting descent's prefix, heard there, rewinds it in that step, as its look's
/// finding nothing would a read later: the look in flight at the prefix gives way to one at its
/// parent, the climb said, and the absence is recorded, so the anchor found later is an appearance.
#[test]
fn a_removal_at_a_waiting_descents_prefix_rewinds_it_in_that_step() {
    let mut harness = Harness::new(["/foo/"]);
    harness.want(request("guard", "/foo/bar", NO_EVENTS));
    // `/` lists `foo`: the descent's look at `/foo` in flight.
    harness.read("guard");
    let at_foo = harness.request("guard").correlation();

    harness.disk_mut().remove("/foo");
    let removed = harness.inject("/foo", FsEvent::Gone(Departure::Removed));

    let rewound = WatchState::Pending { awaits: "foo".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), rewound);
    let look = harness.request("guard");
    assert!(
        matches!(look, ProbeRequest::Descent { target_path, segment, .. }
            if target_path.as_ref() == Path::new("/") && segment == "foo"),
        "one look, at the parent: {look:?}",
    );
    assert_ne!(look.correlation(), at_foo, "the look at foo superseded");
    assert!(
        removed
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. })),
        "the climb is said: {:?}",
        removed.diagnostics,
    );

    harness.disk_mut().create("/foo/");
    harness.disk_mut().create("/foo/bar/");
    harness.read("guard");
    harness.read("guard");
    let WatchState::Verifying { burst, .. } = harness.watch("guard").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("guard").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the departure is the absence: the anchor's arrival opens it");
}

/// A descent asks for its prefix's watch beside its look there, in one step. Where the prefix holds
/// nothing by then, the look that found it answered as the disk stood before, the step takes in what
/// the watch's answer does before its look leaves: the descent rewinds, and the look the step hands
/// on is the parent's.
#[test]
fn a_descent_whose_prefix_holds_nothing_looks_from_its_parent() {
    let mut harness = Harness::new(["/w/"]);
    harness.want(request("a", "/w/a", DEFAULT_EVENTS));
    // The descent's look at `/`, answered with `w` there, as it stood before its removal.
    let found = harness.disk().probe(harness.request("a"));
    harness.disk_mut().remove("/w");

    harness.answer("a", found);

    let rewound = WatchState::Pending { awaits: "w".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("a").state(harness.now()), rewound);
    let look = harness.request("a");
    assert!(
        matches!(look, ProbeRequest::Descent { target_path, segment, .. }
            if target_path.as_ref() == Path::new("/") && segment == "w"),
        "one look, at the parent: {look:?}",
    );
}

/// A change at a descent's prefix while its look is in flight is owed a look of its own, repaid once
/// even where the look in flight fails; a look that fails with no change behind it owes none, so a
/// prefix that keeps failing is not looked at in a loop.
#[test]
fn descent_failed_with_latched_signal_reprobes_exactly_once() {
    let denied = ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    let mut harness = Harness::new(["/foo/"]);
    harness.want(request("guard", "/foo/bar", NO_EVENTS));
    // `/` lists `foo`: the descent's look at `/foo` in flight.
    harness.read("guard");
    let first = harness.request("guard").correlation();
    harness.disk_mut().create("/foo/other");
    harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));

    harness.answer("guard", denied.clone());
    assert_ne!(harness.request("guard").correlation(), first, "the change's look follows");
    harness.answer("guard", denied);

    assert!(!harness.watch("guard").is_probing(), "a failed look with no change behind it");
    let waiting =
        WatchState::Pending { awaits: "bar".into(), under: path("/foo"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), waiting);
}

/// A change at a descent's prefix while the look in flight finds the next directory is repaid by
/// the look the descent sends there, which follows the change: no further look is sent, and the
/// descent waits where that look finds the next name absent.
#[test]
fn descent_advance_with_latched_signal_does_not_spuriously_reprobe() {
    let mut harness = Harness::new(["/foo/bar/"]);
    harness.want(request("guard", "/foo/bar/baz", NO_EVENTS));
    // `/` lists `foo`: the descent's look at `/foo` in flight.
    harness.read("guard");
    harness.disk_mut().create("/foo/other");
    harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("guard");
    assert!(harness.watch("guard").is_probing(), "its look at /foo/bar");

    harness.read("guard");

    assert!(!harness.watch("guard").is_probing(), "the change was repaid by that look");
    let waiting =
        WatchState::Pending { awaits: "baz".into(), under: path("/foo/bar"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), waiting);
}
