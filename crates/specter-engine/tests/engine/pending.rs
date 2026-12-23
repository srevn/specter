//! A watch whose anchor is not there yet: it looks down its path from `/` in the step that sends
//! it, stands on the directory where the path stops — a name no watch is put on, a file mid-path or
//! a link, is one not there yet — and looks again at each change there. A line tells where it comes
//! to rest and where its wait lifts, never a look; and the Seed its anchor's arrival opens runs where
//! a look saw its path incomplete first, and pins where every look found its name at once.

use super::{lifted, path, request, said};
use specter_core::{
    ClassSet, Departure, DescentWitness, Diagnostic, DiagnosticTag, EffectOutcome, EntryKind,
    FsEvent, LookOutcome, ProbeFailure, ProbeOutcome, StateAccount, StateLabel, UnwatchableKind,
    WatchOutcome, WindowAccount, WindowOrigin, WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, PRESSURE, watches};
use specter_engine::{Input, ReactionAccount};

/// A file that appears after its watch attached is witnessed: the attach's look found it absent,
/// and the look its parent's change sends finds it, so the Seed born there owes its appearance a
/// run, which its second read runs. The watch then runs as any does: a write to its file runs again.
#[test]
fn pending_path_witnessed_appearance_fires() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    let waiting = StateAccount::Pending {
        awaits: "app.log".into(),
        under: path("/watch"),
        unwatchable: None,
    };
    assert_eq!(harness.watch("pending").state(harness.now()), waiting);

    harness.disk_mut().create("/watch/app.log");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert!(found.effects.is_empty(), "finding the anchor runs nothing");
    assert_eq!(lifted(&found), Some((StateLabel::Pending, DescentWitness::Appeared)));
    let first = harness.read("pending");
    assert!(first.effects.is_empty(), "a read over no view reopens the window");
    harness.conclude("pending");

    harness.end_run("pending", EffectOutcome::Ok);
    assert_eq!(harness.watch("pending").label(), StateLabel::Idle);
    harness.disk_mut().write("/watch/app.log", 1);
    harness.inject("/watch/app.log", FsEvent::Changed(ClassSet::CONTENT));
    let written = harness.conclude("pending");
    assert_eq!(written.effects.len(), 1, "a write to its file runs again");
}

/// The deadline falls while a witnessed appearance's Seed takes its read at its birth: that read is
/// a closing read, so its answer is the burst's last, and the run it forces inside the window the
/// appearance opened is the appearance's — forced by an event, at the anchor.
#[test]
fn an_appearance_forced_on_its_first_read_runs_as_its_event() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let first_read = harness.request("pending").correlation;

    harness.advance(MAX_SETTLE);
    assert_eq!(harness.request("pending").correlation, first_read, "the read in flight is kept");
    let out = harness.read("pending");

    let [effect] = &out.effects[..] else {
        panic!("its answer is the burst's last: {:?}", out.effects)
    };
    assert!(effect.forced, "the deadline cut the appearance's window short");
    let fired = out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { forced, .. } => Some(forced),
        _ => None,
    });
    let anchor = Some(path("/watch/app.log"));
    assert_eq!(fired, Some(&Some(WindowOrigin { by: WindowTrigger::Event, path: anchor })));
}

/// An attach over a path that is there finds its anchor before it ever rested: it says no line of
/// its path, takes one look a name and one watch on its anchor and on its directory, the anchor's
/// first, and its Seed, told nothing, pins.
#[test]
fn an_attach_over_a_path_that_is_there_pins_and_says_no_line() {
    let mut harness = Harness::new(["/watch/a/b/"]);

    let attached = harness.attach(request("there", "/watch/a/b", DEFAULT_EVENTS));

    assert_eq!(said(&attached), [""; 0], "{:?}", attached.diagnostics);
    assert_eq!(harness.watcher().looks(), ["/watch", "/watch/a", "/watch/a/b"]);
    assert_eq!(harness.watcher().asks(), ["/watch/a/b", "/watch/a"]);
    let seeded = harness.read("there");
    assert!(seeded.effects.is_empty(), "the cold Seed pins");
    let ReactionAccount::Spawn { history, .. } = harness.watch("there").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 0);
}

/// A prefix removed with no note of it is found by the next look, which starts at `/`: the watch
/// comes to stand where its path now stops, letting the gone directory's watch go, and the path made
/// again is an appearance, whose Seed runs.
#[test]
fn a_prefix_gone_unheard_is_found_by_the_next_look_and_its_return_runs() {
    let mut harness = Harness::new(["/watch/a/"]);
    harness.attach(request("vanish", "/watch/a/b", DEFAULT_EVENTS));
    assert_eq!(harness.watcher().held(), ["/watch/a"]);

    harness.disk_mut().remove("/watch/a");
    let climbed = harness.step(Input::SensorOverflow);

    assert_eq!(said(&climbed), ["pending_path_awaiting_segment"], "its new rest, and no climb");
    let waiting =
        StateAccount::Pending { awaits: "a".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("vanish").state(harness.now()), waiting);
    assert_eq!(harness.watcher().held(), ["/watch"], "where it stood is let go");

    harness.disk_mut().create("/watch/a/");
    harness.disk_mut().create("/watch/a/b");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert!(found.effects.is_empty(), "finding the anchor runs nothing");
    harness.read("vanish");
    let fired = harness.conclude("vanish");
    assert_eq!(fired.effects.len(), 1, "the path made again runs");
}

/// A lookup the path refuses, under a directory the daemon may not search, stops the watch there:
/// it says so once, with the failure, on the line before its park, which names no refused watch. It
/// reads `parked`, resuming at the directory the lookup stopped in, and a change there looks again
/// and says nothing.
#[test]
fn a_refused_lookup_parks_and_is_said_once() {
    let denied = ProbeFailure::Denied { errno: 13 };
    let mut harness = Harness::new(["/var/private/"]);
    harness.watcher_mut().deny("/var/private/x", denied);

    let attached = harness.attach(request("watch", "/var/private/x", NO_EVENTS));

    let (watch, prefix) = (harness.watch("watch").reference(), path("/var/private"));
    let lines = [
        Diagnostic::PendingPathLookFailed {
            watch: watch.clone(),
            prefix: prefix.clone(),
            failure: denied,
        },
        Diagnostic::WatchParked { watch, prefix: Some(prefix), refusal: None },
    ];
    assert!(attached.diagnostics.ends_with(&lines), "{:?}", attached.diagnostics);
    let parked = StateAccount::Parked { resumes_at: Some(path("/var/private")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);

    for made in 0..10 {
        harness.disk_mut().create(&format!("/var/private/f{made}"));
        let beside = harness.inject("/var/private", FsEvent::Changed(ClassSet::STRUCTURE));
        assert_eq!(said(&beside), [""; 0], "the same refusal: {:?}", beside.diagnostics);
    }
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
}

/// A wait is said once, where the watch comes to rest, a first wait among them; a change at its
/// prefix looks down its path again at once, with no settle, and one that finds the same thing says
/// nothing.
#[test]
fn a_wait_is_said_once_and_a_change_at_its_prefix_looks_again() {
    let mut harness = Harness::new(["/var/"]);

    let attached = harness.attach(request("watch", "/var/missing", NO_EVENTS));

    assert_eq!(said(&attached), ["pending_path_awaiting_segment"]);
    assert!(!harness.watch("watch").is_probing(), "no read is in flight for it");
    let looked = harness.watcher().looks().len();

    harness.disk_mut().create("/var/other");
    let beside = harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().looks()[looked..], ["/var", "/var/missing"], "from `/`");
    assert_eq!(said(&beside), [""; 0], "{:?}", beside.diagnostics);
    assert!(
        !beside.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventNoConsumer { .. })),
        "the note sent a watch down, its consumer: {:?}",
        beside.diagnostics,
    );
}

/// Watches that wait in one directory share its watch, and a change there sends each of them down
/// its path in one batch of looks: a name they share is looked at once.
#[test]
fn a_change_at_a_prefix_sends_each_watch_waiting_there_down_with_one_look_a_name() {
    let mut harness = Harness::new(["/w/"]);
    for name in ["a", "b", "c"] {
        harness.attach(request(name, &format!("/w/x/{name}"), NO_EVENTS));
    }
    assert_eq!(harness.watcher().asks(), ["/w"], "asked for once");
    let looked = harness.watcher().looks().len();

    harness.disk_mut().create("/w/other");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().looks()[looked..], ["/w", "/w/x"], "one look a name");
    let waiting =
        StateAccount::Pending { awaits: "x".into(), under: path("/w"), unwatchable: None };
    for name in ["a", "b", "c"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }
}

/// One change at a directory reaches every watch waiting at it in one step: the watch waiting under
/// it for a name looks again and waits on, the watch parked to resume at it finds its anchor and
/// says its wait lifted, and a watch of another tree stays at rest.
#[test]
fn a_change_reaches_each_watch_waiting_at_its_directory_in_one_step() {
    let mut harness = Harness::new(["/root/bar/", "/elsewhere/"]);
    harness.attach(request("watch-a", "/root/foo", NO_EVENTS));
    harness.attach(request("watch-b", "/root/bar", DEFAULT_EVENTS));
    harness.read("watch-b");
    harness.disk_mut().create("/root/bar/x");
    harness.inject("/root/bar", FsEvent::Changed(ClassSet::STRUCTURE));
    // The look the listing's change owes cannot read the anchor.
    harness.advance_to_read("watch-b");
    let denied = ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    harness.answer("watch-b", denied);
    let parked = StateAccount::Parked { resumes_at: Some(path("/root")) };
    assert_eq!(harness.watch("watch-b").state(harness.now()), parked);
    harness.attach(request("watch-c", "/elsewhere", NO_EVENTS));
    harness.read("watch-c");

    harness.disk_mut().create("/root/new");
    let changed = harness.inject("/root", FsEvent::Changed(ClassSet::STRUCTURE));

    let waiting =
        StateAccount::Pending { awaits: "foo".into(), under: path("/root"), unwatchable: None };
    assert_eq!(harness.watch("watch-a").state(harness.now()), waiting);
    assert_eq!(lifted(&changed), Some((StateLabel::Parked, DescentWitness::Unobserved)));
    assert_eq!(harness.watch("watch-b").label(), StateLabel::Verifying, "found, and read again");
    let other = harness.watch("watch-c");
    assert_eq!(other.label(), StateLabel::Idle, "a watch of another tree stays at rest");
    assert!(!other.is_probing());
}

/// A path cannot run through a file: a name that is no directory, and not the anchor's, is one not
/// there yet. The watch waits in the file's directory, its path seen incomplete, and once a directory
/// takes the name one look finds the rest of its path whole: the anchor's appearance.
#[test]
fn a_middle_name_made_as_a_file_holds_the_watch_in_its_directory() {
    let mut harness = Harness::new(["/foo/mid"]);
    harness.attach(request("guard", "/foo/mid/bar", NO_EVENTS));

    let waiting =
        StateAccount::Pending { awaits: "mid".into(), under: path("/foo"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), waiting, "it waits at its prefix");

    harness.disk_mut().remove("/foo/mid");
    harness.disk_mut().create("/foo/mid/");
    harness.disk_mut().create("/foo/mid/bar/");
    harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));

    let StateAccount::Verifying { burst, .. } = harness.watch("guard").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("guard").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the path seen incomplete, the anchor's arrival opens it");
    assert_eq!(harness.watcher().held(), ["/foo/mid", "/foo/mid/bar"], "its stand moved once");
}

/// A watch holds only what a watch is put on: a symbolic link or a special file at its anchor's name
/// is one not there yet. It says what holds the name, once however often its directory changes, and
/// waits there with no watch at the name; a name found empty is said as any wait is, and a regular
/// file that then takes it is an appearance.
#[test]
fn a_symlink_or_special_file_at_the_anchor_is_one_not_there_yet() {
    for kind in [UnwatchableKind::Symlink, UnwatchableKind::Special] {
        let mut harness = Harness::new(["/foo/"]);
        match kind {
            UnwatchableKind::Symlink => harness.disk_mut().symlink("/foo/bar"),
            UnwatchableKind::Special => harness.disk_mut().fifo("/foo/bar"),
        }

        let found = harness.attach(request("guard", "/foo/bar", NO_EVENTS));

        let [Diagnostic::PendingPathUnwatchable { segment, kind: named, .. }] = found
            .diagnostics
            .iter()
            .filter(|line| line.tag() != DiagnosticTag::WatchAttached)
            .collect::<Vec<_>>()[..]
        else {
            panic!("{kind:?}: its line alone: {:?}", found.diagnostics)
        };
        assert_eq!((segment.as_str(), *named), ("bar", kind));
        let held = StateAccount::Pending {
            awaits: "bar".into(),
            under: path("/foo"),
            unwatchable: Some(kind),
        };
        assert_eq!(harness.watch("guard").state(harness.now()), held, "{kind:?}");
        assert_eq!(harness.watcher().watched("/foo/bar"), None, "{kind:?}: no watch at the name");
        for made in 0..10 {
            harness.disk_mut().create(&format!("/foo/f{made}"));
            let beside = harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
            assert_eq!(said(&beside), [""; 0], "{kind:?}: {:?}", beside.diagnostics);
        }

        harness.disk_mut().remove("/foo/bar");
        let emptied = harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
        assert_eq!(said(&emptied), ["pending_path_awaiting_segment"], "{kind:?}");
        let waiting =
            StateAccount::Pending { awaits: "bar".into(), under: path("/foo"), unwatchable: None };
        assert_eq!(harness.watch("guard").state(harness.now()), waiting, "{kind:?}");

        harness.disk_mut().create("/foo/bar");
        harness.inject("/foo", FsEvent::Changed(ClassSet::STRUCTURE));
        let StateAccount::Verifying { burst, .. } = harness.watch("guard").state(harness.now())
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

/// A symbolic link is no anchor and no directory of a path: an attach at one, or through one, looks
/// down from `/` and waits in the link's directory, whose watch another watch holds bound, so it
/// asks for none and rests on its first look; it names what holds its anchor's own name.
#[test]
fn an_attach_at_or_through_a_symlink_waits_in_its_directory_and_asks_no_watch() {
    let mut harness = Harness::new(["/w/"]);
    harness.disk_mut().symlink("/w/l");
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");

    for (anchor, named) in [("/w/l", Some(UnwatchableKind::Symlink)), ("/w/l/x", None)] {
        let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());

        let attached = harness.attach(request(anchor, anchor, NO_EVENTS));

        assert_eq!(harness.watcher().asks().len(), asked, "{anchor}: no watch asked");
        assert_eq!(harness.watcher().looks()[looked..], ["/w", "/w/l"], "{anchor}: one descent");
        let kind = attached.diagnostics.iter().find_map(|line| match line {
            Diagnostic::PendingPathUnwatchable { kind, .. } => Some(*kind),
            _ => None,
        });
        assert_eq!(kind, named, "{anchor}");
        let waiting =
            StateAccount::Pending { awaits: "l".into(), under: path("/w"), unwatchable: named };
        assert_eq!(harness.watch(anchor).state(harness.now()), waiting, "{anchor}");
    }
}

/// A regular file another watch lists is looked at as any name is: an attach through one waits in
/// the file's directory for the file's name, and asks no watch at the file.
#[test]
fn an_attach_through_a_listed_file_waits_in_the_files_directory() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w", ClassSet::STRUCTURE));
    harness.read("w");
    let asked = harness.watcher().asks().len();

    let attached = harness.attach(request("x", "/w/f/y", NO_EVENTS));

    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked");
    assert_eq!(said(&attached), ["pending_path_awaiting_segment"]);
    let waiting =
        StateAccount::Pending { awaits: "f".into(), under: path("/w"), unwatchable: None };
    assert_eq!(harness.watch("x").state(harness.now()), waiting);
    assert_eq!(harness.watcher().watched("/w/f"), None, "no watch at the file");
}

/// The removal of the directory a watch waits in, heard there, sends it down its path in that step:
/// it comes to stand where its path now stops, its path seen incomplete, so the anchor found later
/// is an appearance.
#[test]
fn a_removal_of_the_directory_a_watch_waits_in_moves_it_in_that_step() {
    let mut harness = Harness::new(["/foo/"]);
    harness.attach(request("guard", "/foo/bar", NO_EVENTS));
    let looked = harness.watcher().looks().len();

    harness.disk_mut().remove("/foo");
    let removed = harness.inject("/foo", FsEvent::Gone(Departure::Removed));

    let moved = StateAccount::Pending { awaits: "foo".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("guard").state(harness.now()), moved);
    assert_eq!(said(&removed), ["pending_path_awaiting_segment"], "its new rest, and no climb");
    assert_eq!(
        harness.watcher().looks()[looked..],
        ["/foo", "/foo"],
        "before `/`'s bind and after"
    );
    assert_eq!(harness.watcher().held(), ["/"]);

    harness.disk_mut().create("/foo/");
    harness.disk_mut().create("/foo/bar/");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    let StateAccount::Verifying { burst, .. } = harness.watch("guard").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("guard").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the departure is the absence: the anchor's arrival opens it");
}

/// A directory gone between the look that found it and the bind of the stand there is no stand: the
/// ask finds nothing, the watch looks again, and comes to wait where its path now stops.
#[test]
fn a_directory_gone_between_its_look_and_its_bind_is_waited_for_above() {
    let mut harness = Harness::new([]);
    // The first look at `/w` answers as the disk stood before `/w` was removed.
    harness.watcher_mut().find_next("/w", LookOutcome::Found(EntryKind::Dir));

    harness.attach(request("a", "/w/a", DEFAULT_EVENTS));

    assert_eq!(harness.watcher().asks(), ["/w", "/"], "the stand that found nothing, then above");
    let waiting = StateAccount::Pending { awaits: "w".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("a").state(harness.now()), waiting);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// A waiting watch whose stand is asked for again and finds nothing there takes that for where its
/// path stops: `outer`, detached, narrows the watch on `/g/p` to the listing `waits` hears, and the
/// bind finds nothing at the name, as a bind can where a look found it. `waits` climbs to `/g`, and
/// the look that follows its bind there finds `/g/p` again.
#[test]
fn a_waiting_watch_whose_stand_asked_again_finds_nothing_climbs() {
    let mut harness = Harness::new(["/g/p/"]);
    harness.attach(request("waits", "/g/p/x", NO_EVENTS));
    harness.attach(request("outer", "/g/p", ClassSet::METADATA));
    harness.read("outer");
    let asked = harness.watcher().asks().len();
    harness.watcher_mut().answer_next("/g/p", WatchOutcome::Vanished);

    harness.detach("outer");

    assert_eq!(harness.watcher().asks()[asked..], ["/g/p", "/g", "/g/p"]);
    let waiting =
        StateAccount::Pending { awaits: "x".into(), under: path("/g/p"), unwatchable: None };
    assert_eq!(harness.watch("waits").state(harness.now()), waiting);
}

/// A bind that finds another object at its name than the one it registered, the name renamed over
/// as the ask is put, finds nothing there, and the watch that asked rests on it: standing on the
/// directory above, which another watch holds bound, it says it waits for the name. The rename's
/// note at that directory sends it down its path, and it finds its anchor, said as its wait lifted.
#[test]
fn an_anchor_renamed_over_as_it_binds_is_awaited_until_the_rename_is_heard() {
    let mut harness = Harness::new(["/w/a", "/w/v"]);
    harness.attach(request("v", "/w/v", NO_EVENTS));
    harness.disk_mut().replace("/w/a");
    harness.watcher_mut().answer_next("/w/a", WatchOutcome::Vanished);

    let rests = harness.attach(request("a", "/w/a", NO_EVENTS));
    assert_eq!(said(&rests), ["pending_path_awaiting_segment"]);

    let heard = harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(said(&heard), ["pending_path_materialized"]);
    assert_eq!(lifted(&heard), Some((StateLabel::Pending, DescentWitness::Appeared)));
}

/// Two watches that come to one directory in one step share its one bind, and a name made as that
/// bind is put is found by the look each takes after it: neither is left waiting for a name that is
/// there, and each saw its path incomplete, so its anchor appeared.
#[test]
fn a_name_made_as_a_directory_is_bound_is_found_by_the_look_after() {
    let mut harness = Harness::new(["/w/x/a", "/w/x/b"]);
    // The first look at `/w/x` answers as the disk stood before `x` was made.
    harness.watcher_mut().find_next("/w/x", LookOutcome::Vanished);
    let wanted = ["a", "b"].map(|name| request(name, &format!("/w/x/{name}"), ClassSet::CONTENT));

    let attached = harness.step(watches(wanted));

    assert_eq!(said(&attached), [""; 0], "neither came to rest: {:?}", attached.diagnostics);
    let asks = harness.watcher().asks();
    assert_eq!(asks.iter().filter(|asked| asked.as_os_str() == "/w").count(), 1, "{asks:?}");
    for name in ["a", "b"] {
        let StateAccount::Verifying { burst, .. } = harness.watch(name).state(harness.now()) else {
            panic!("{name} holds its anchor: {:?}", harness.watch(name).state(harness.now()))
        };
        assert!(burst.opened.is_some(), "{name}: its path seen incomplete, its anchor appeared");
    }
    assert_eq!(harness.watcher().held(), ["/w/x", "/w/x/a", "/w/x/b"], "`/w` let go");
}

/// A watch that comes to wait in a directory another watch holds for other classes widens that watch,
/// which the kernel keeps: the answer is news to the claim that awaited it, so its stand moves there
/// and the look it rests on follows the widening.
#[test]
fn a_stand_on_a_directory_watched_for_other_classes_awaits_its_widening() {
    let mut harness = Harness::new(["/q/"]);
    harness.attach(request("q", "/q", ClassSet::CONTENT));
    harness.read("q");
    let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());

    harness.attach(request("deep", "/q/r/s", NO_EVENTS));

    assert_eq!(harness.watcher().asks()[asked..], ["/q"], "widened to its listing");
    assert_eq!(harness.watcher().watched("/q"), Some(ClassSet::CONTENT | ClassSet::STRUCTURE));
    let twice = ["/q", "/q/r"].repeat(2);
    assert_eq!(harness.watcher().looks()[looked..], twice, "before the answer and after");
    let waiting =
        StateAccount::Pending { awaits: "r".into(), under: path("/q"), unwatchable: None };
    assert_eq!(harness.watch("deep").state(harness.now()), waiting);
}

/// A directory placed anew puts an absence in doubt, and no refusal: `/q`, swapped with no note of
/// it, is bound anew by the ask of a watch attached there. The one that waits there for a name looks
/// down its path again and finds it; the one a refusal of `/q/r` stopped is told nothing, and `/q/r`
/// is not asked again.
#[test]
fn a_directory_placed_anew_sends_down_a_watch_waiting_there_and_no_refused_one() {
    let mut harness = Harness::new(["/q/r/"]);
    harness.watcher_mut().refuse("/q/r", PRESSURE);
    harness.attach(request("waits", "/q/x", NO_EVENTS));
    harness.attach(request("refused", "/q/r/s", NO_EVENTS));
    let (waits, refused) = (harness.watch("waits"), harness.watch("refused"));
    assert_eq!((waits.label(), refused.label()), (StateLabel::Pending, StateLabel::Parked));
    harness.disk_mut().rename("/q", "/old");
    for made in ["/q/", "/q/r/", "/q/x"] {
        harness.disk_mut().create(made);
    }
    let asked = harness.watcher().asks().len();

    let placed = harness.attach(request("outer", "/q", NO_EVENTS));

    assert_eq!(harness.watcher().asks()[asked..], ["/q", "/", "/q/x"]);
    assert_eq!(lifted(&placed), Some((StateLabel::Pending, DescentWitness::Appeared)));
    assert_eq!(harness.watch("refused").label(), StateLabel::Parked);
}

/// A directory's watch, kept, is no news to a watch that waits there, which was told all it heard
/// since it came to stand. `/q/r` refuses its watch and then takes one, which nothing says, and a
/// watch attached at `/q` has `/q` asked for again, the directory it was on still: `refused` rests
/// on, and `/q/r` is not asked again.
#[test]
fn a_directory_kept_tells_a_watch_waiting_there_nothing() {
    let mut harness = Harness::new(["/q/r/"]);
    harness.watcher_mut().refuse("/q/r", PRESSURE);
    harness.attach(request("refused", "/q/r/s", NO_EVENTS));
    harness.watcher_mut().accept("/q/r");
    let asked = harness.watcher().asks().len();

    harness.attach(request("outer", "/q", NO_EVENTS));

    assert_eq!(harness.watcher().asks()[asked..], ["/q", "/"], "`outer`'s anchor and its stand");
    assert_eq!(harness.watch("refused").label(), StateLabel::Parked);
}

/// A name placed anew sends down each watch anchored there that waits elsewhere: `/q/x`, made with
/// no note of it, is bound by a second watch attached there, and the watch that waits in `/q` for
/// it finds its anchor and holds it.
#[test]
fn a_name_placed_anew_sends_down_a_watch_waiting_for_it() {
    let mut harness = Harness::new(["/q/"]);
    harness.attach(request("waits", "/q/x", NO_EVENTS));
    harness.disk_mut().create("/q/x");

    let placed = harness.attach(request("second", "/q/x", NO_EVENTS));

    assert_eq!(lifted(&placed), Some((StateLabel::Pending, DescentWitness::Appeared)));
    assert_eq!(harness.watch("waits").label(), StateLabel::Verifying);
}

/// A watch sent down its path again while its anchor's answer is out looks once: `waits` rests on
/// `/p/d/n` not there, standing on `/p/d`, and `parked` at `/p/d` rests on its read's refusal,
/// standing on `/p`. `/p/d` is renamed away and made again holding `n`, and the note of its listing
/// sends both down, in one batch: `waits` claims its anchor, and `parked` claims `/p/d`, whose watch
/// is placed anew on the new directory before `waits`' anchor answers. The placement sends `waits`
/// down again, its anchor's answer holds it, and the next batch passes it by. It rests on `/p/d`
/// being asked before `/p/d/n`, the order their slots were made in.
#[test]
fn a_watch_whose_stand_is_placed_anew_as_it_finds_its_anchor_looks_once() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.attach(request("waits", "/p/d/n", NO_EVENTS));
    harness.attach(request("parked", "/p/d", NO_EVENTS));
    harness.answer("parked", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    assert_eq!(harness.watch("parked").label(), StateLabel::Parked);
    harness.disk_mut().rename("/p/d", "/old");
    for made in ["/p/d/", "/p/d/n"] {
        harness.disk_mut().create(made);
    }
    let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());

    harness.inject("/p/d", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().looks()[looked..], ["/p", "/p/d", "/p/d/n"], "one look a name");
    assert_eq!(harness.watcher().asks()[asked..], ["/p/d", "/p/d/n"]);
    assert_eq!(harness.watch("waits").label(), StateLabel::Verifying);
}

/// A watch stopped below the directory it stands on rests there at once, whoever's ask is out for
/// that directory: `parked`, denied its read of `/p`, and `waits`, which stands there for `/p/x`,
/// are sent down by one change, a link made at that name. `parked` claims its anchor first, so `/p`
/// is asked for as `waits` is stopped, and the answer, kept, is news to `parked` alone.
#[test]
fn a_watch_rests_where_it_stands_as_another_asks_there() {
    let mut harness = Harness::new(["/p/"]);
    harness.attach(request("parked", "/p", NO_EVENTS));
    harness.attach(request("waits", "/p/x", NO_EVENTS));
    harness.answer("parked", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    harness.disk_mut().symlink("/p/x");
    let asked = harness.watcher().asks().len();

    let linked = harness.inject("/p", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().asks()[asked..], ["/p"], "`parked`'s, for its anchor");
    assert_eq!(said(&linked), ["pending_path_unwatchable", "pending_path_materialized"]);
    let rests = StateAccount::Pending {
        awaits: "x".into(),
        under: path("/p"),
        unwatchable: Some(UnwatchableKind::Symlink),
    };
    assert_eq!(harness.watch("waits").state(harness.now()), rests);
}

/// An anchor whose watch another watch's claim holds bound is held at its own claim's answer: the
/// ask, kept, tells the watch that holds it nothing, its first read still the one in flight.
#[test]
fn an_anchor_whose_watch_stands_is_held_at_its_own_answer() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("first", "/src", ClassSet::CONTENT));
    let first = harness.request("first").correlation;
    let asked = harness.watcher().asks().len();

    harness.attach(request("second", "/src", ClassSet::CONTENT));

    assert_eq!(harness.watcher().asks()[asked..], ["/src"]);
    assert_eq!(harness.watch("second").label(), StateLabel::Verifying, "held, its Seed reading");
    assert_eq!(harness.request("first").correlation, first, "its first read is the one in flight");
}

/// A watch that waited says its wait lifted wherever it stood since, and the departure of the
/// directory it stands on is its path seen incomplete, whatever it rests on: the anchor it then finds
/// appeared. Here a watch a denied read stopped, which has seen nothing of its path, stands on a
/// directory swapped for one that holds its anchor, so the note that sends it down its path is its
/// own stand's departure.
#[test]
fn a_wait_lifted_by_a_swapped_directory_is_said_and_its_anchor_appeared() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.attach(request("d", "/p/d", ClassSet::CONTENT));
    harness.answer("d", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    assert_eq!(harness.watch("d").label(), StateLabel::Parked);

    harness.disk_mut().rename("/p", "/old");
    harness.disk_mut().create("/p/");
    harness.disk_mut().create("/p/d/");
    let swapped = harness.inject("/p", FsEvent::Gone(Departure::Renamed));

    assert_eq!(lifted(&swapped), Some((StateLabel::Parked, DescentWitness::Appeared)));
    assert_eq!(harness.watch("d").label(), StateLabel::Verifying);
}

/// A watch that waited says its wait lifted where it finds its anchor in the step its stand moves:
/// the name it waited for is made, its stand moves into it, and the rest of its path is made before
/// the look that follows that bind.
#[test]
fn a_wait_lifted_in_the_step_its_stand_moves_is_said() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(request("c", "/a/b/c", ClassSet::CONTENT));
    harness.disk_mut().create("/a/b/");
    harness.disk_mut().create("/a/b/c");
    // The first look at `c` answers as the disk stood before `c` was made.
    harness.watcher_mut().find_next("/a/b/c", LookOutcome::Vanished);

    let made = harness.inject("/a", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(lifted(&made), Some((StateLabel::Pending, DescentWitness::Appeared)));
    assert_eq!(harness.watch("c").label(), StateLabel::Verifying);
}

/// A watch that comes back to the rest it left says nothing: the directory it waits in is removed
/// and made again before it looks, the name it waits for still missing, so it stands on the new
/// directory waiting for the same name.
#[test]
fn a_watch_that_comes_back_to_its_rest_says_nothing() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(request("b", "/a/b", NO_EVENTS));
    let asked = harness.watcher().asks().len();

    harness.disk_mut().remove("/a");
    harness.disk_mut().create("/a/");
    let replaced = harness.inject("/a", FsEvent::Gone(Departure::Removed));

    assert_eq!(said(&replaced), [""; 0], "{:?}", replaced.diagnostics);
    assert_eq!(harness.watcher().asks()[asked..], ["/a"], "the new directory, bound");
    let waiting =
        StateAccount::Pending { awaits: "b".into(), under: path("/a"), unwatchable: None };
    assert_eq!(harness.watch("b").state(harness.now()), waiting);
}
