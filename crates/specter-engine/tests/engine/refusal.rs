//! A watch the kernel refuses: the slot's line said where the refusal is news, each claim a watch
//! stood on purged with a line of its own, the watch stopped at the slot and standing on the
//! directory above, where one without its anchor rests on the refusal, and a view's claim kept; and
//! which of a step's asks a kernel that holds few watches refuses.

use super::{detached, lifted, path, reads_in_ms, request, said};
use compact_str::CompactString;
use specter_core::testkit::Disk;
use specter_core::{
    ClaimKind, ClassSet, DescentWitness, DetachReason, Diagnostic, LossyPath, ProbeFailure,
    ProbeOutcome, StateAccount, StateLabel, WatchFailure, WatchId, WatchOutcome, WatchRefusal,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, SETTLE, anchor_request, watches,
};
use specter_engine::{Input, StepOutput, TreeSnapshot};
use std::path::Path;

/// The watches whose `claim` the refusal of `refused` purges, as `out` says them after it, each at
/// the path it says the refusal at.
fn purges(out: &StepOutput, claim: ClaimKind, refused: &str) -> Vec<WatchId> {
    let refused = path(refused);
    out.diagnostics
        .iter()
        .skip_while(
            |line| !matches!(line, Diagnostic::KernelWatchRefused { path, .. } if *path == refused),
        )
        .filter_map(|line| match line {
            Diagnostic::WatchClaimPurged { watch, claim: kind, path, .. }
                if *kind == claim && *path == refused =>
            {
                Some(watch.id)
            }
            _ => None,
        })
        .collect()
}

/// Each path `out` says the kernel refused a watch at, in the order it says them.
fn refusals(out: &StepOutput) -> Vec<LossyPath> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::KernelWatchRefused { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

/// A held anchor whose watch is refused is lost to the refusal: its claim, said purged, and each
/// its view held go, which lets their watches go, and the watch rests on the refusal standing on
/// its anchor's directory, where it stood. Its detach then reaps it, letting that stand go.
#[test]
fn a_held_anchor_refused_its_watch_rests_on_its_directory() {
    let mut harness = Harness::new(["/src/b"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    let build = harness.watch("build").reference();
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/b"]);

    // An overflow reseeds the watch, and its anchor's watch, asked for again, is refused.
    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.overflow();

    assert_eq!(said(&overflow), ["kernel_watch_refused", "watch_claim_purged", "watch_parked"]);
    assert_eq!(purges(&overflow, ClaimKind::Anchor, "/src"), [build.id]);
    let parked = StateAccount::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("build").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"], "the anchor's watch let go, and its view's");
    let detach = harness.detach("build");
    assert_eq!(detached(&detach), [(build, DetachReason::Removed, None)]);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A watch whose hold was put in doubt takes no look once a refusal has ended that hold. `/p` is
/// another directory as an overflow asks for it again, so the watch is to look down its path; and
/// its anchor's watch, asked for next, is refused. A look would find the anchor there, claim it and
/// read it, in the step it was refused in.
#[test]
fn a_hold_a_refusal_ended_is_in_doubt_no_more() {
    let mut harness = Harness::new(["/p/w/"]);
    harness.attach(anchor_request("w", "/p/w"));
    harness.read("w");
    harness.disk_mut().rename("/p", "/q");
    for made in ["/p/", "/p/w/"] {
        harness.disk_mut().create(made);
    }
    harness.refuse_next("/p/w", PRESSURE);

    harness.overflow();

    let parked = StateAccount::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("w").state(harness.now()), parked);
}

/// A watch parked by a refusal, its one file written or removed meanwhile, holds its anchor again
/// at a change beside it, and runs on the difference once its tree has been quiet for a `settle`:
/// since its first read where that shows the file, seen for the first time, and since it held its
/// anchor where the emptied directory shows nothing.
#[test]
fn a_watch_back_from_a_refusal_waits_for_quiet_over_an_emptied_directory_too() {
    let write: fn(&mut Disk) = |disk| disk.write("/p/d/f", 1);
    let remove: fn(&mut Disk) = |disk| disk.remove("/p/d/f");
    for (edit, rest) in [(write, 100), (remove, 50)] {
        let mut harness = Harness::new(["/p/d/f"]);
        harness.attach(request("d", "/p/d", DEFAULT_EVENTS));
        harness.read("d");
        harness.refuse_next("/p/d", PRESSURE);
        harness.overflow();
        assert_eq!(harness.watch("d").label(), StateLabel::Parked, "fixture: refused at rest");
        edit(harness.disk_mut());
        harness.edit(|disk| disk.create("/p/beside"));
        // Its first read takes half a settle.
        harness.advance(SETTLE / 2);

        let first = harness.read("d");

        assert!(first.effects.is_empty(), "{:?}", first.diagnostics);
        assert_eq!(reads_in_ms(&harness, "d"), rest);
        let fired = harness.conclude("d");
        assert_eq!(fired.effects.len(), 1, "{:?}", fired.diagnostics);
    }
}

/// A watch whose first read gave up, and whose anchor is then refused its watch, owes nothing of
/// the anchor it lost: back, it starts from what it finds, its first read its baseline, asking for
/// no quiet first. Here the refusal meets it at rest, another watch's wider claim asking.
#[test]
fn a_watch_that_never_read_starts_from_what_it_finds_back_from_a_refusal() {
    let mut harness = Harness::new(["/p/d/f"]);
    harness.attach(request("d", "/p/d", DEFAULT_EVENTS));
    harness.advance(MAX_SETTLE);
    harness.answer("d", ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }));
    assert_eq!(harness.watch("d").label(), StateLabel::Idle, "fixture: its first read gave up");
    harness.refuse_next("/p/d", PRESSURE);
    harness.attach(request("wider", "/p/d", DEFAULT_EVENTS | ClassSet::METADATA));
    assert_eq!(harness.watch("d").label(), StateLabel::Parked, "fixture: refused at rest");
    harness.edit(|disk| disk.create("/p/beside"));

    harness.read("d");

    assert_eq!(harness.watch("d").label(), StateLabel::Idle);
}

/// One refusal at an anchor two watches hold purges each one's claim, a line each, and both rest on
/// it; the anchor's removal, heard at its directory, sends each down its path, and either detaches
/// alone.
#[test]
fn anchor_claim_purged_for_two_watches_each_no_panic() {
    let mut harness = Harness::new(["/src/"]);
    for name in ["P", "Q"] {
        harness.attach(request(name, "/src", ClassSet::CONTENT));
        harness.read(name);
    }
    let (p, q) = (harness.watch("P").reference(), harness.watch("Q").reference());

    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.overflow();
    assert_eq!(purges(&overflow, ClaimKind::Anchor, "/src"), [p.id, q.id], "one purge a watch");
    assert_eq!(harness.watcher().watched("/src"), None, "the anchor's watch let go");

    harness.edit(|disk| disk.remove("/src"));
    let waiting = StateAccount::Pending {
        awaits: CompactString::const_new("src"),
        under: LossyPath::from(Path::new("/")),
        unwatchable: None,
    };
    for name in ["P", "Q"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }

    let detach = harness.detach("P");
    assert_eq!(detached(&detach), [(p, DetachReason::Removed, None)]);
    assert_eq!(harness.watch("Q").state(harness.now()), waiting, "Q waits on");
}

/// A watch whose anchor's directory refuses its watch holds its anchor all the same, and stands on
/// the directory above: no claim it stood on is purged, and it rests on nothing. At its anchor's
/// loss it asks for that directory again and rests on its refusal where it stands, which its own
/// line says: the slot's, said at the attach, is not said again.
#[test]
fn a_watch_whose_directory_refuses_holds_its_anchor_and_stands_above() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.watcher_mut().refuse("/var", PRESSURE);

    let attached = harness.attach(request("watch", "/var/log", ClassSet::CONTENT));

    assert_eq!(said(&attached), ["kernel_watch_refused"]);
    assert_eq!(harness.watcher().held(), ["/", "/var/log"]);
    harness.read("watch");
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);

    let lost = harness.edit(|disk| disk.remove("/var/log"));

    assert_eq!(said(&lost), ["watch_parked"]);
    let line = Diagnostic::WatchParked {
        watch: harness.watch("watch").reference(),
        prefix: Some(path("/")),
        refusal: Some(WatchRefusal { path: path("/var"), failure: PRESSURE }),
    };
    assert!(lost.diagnostics.contains(&line), "{:?}", lost.diagnostics);
    let parked = StateAccount::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// A file held under a directory that refuses its watch, replaced by a save, is held anew in the
/// step its departure is heard, the file alone asked for: the watch keeps where it stands, above
/// that directory, whose refusal, said at the attach, it does not meet again at each save.
#[test]
fn a_held_file_saved_under_a_refusing_directory_does_not_meet_the_refusal_again() {
    let mut harness = Harness::new(["/var/log/app.log"]);
    harness.watcher_mut().refuse("/var/log", PRESSURE);
    let attached = harness.attach(request("app", "/var/log/app.log", ClassSet::CONTENT));
    assert_eq!(refusals(&attached), [path("/var/log")], "said at its attach");
    harness.read("app");

    let asked = harness.watcher().asks().len();
    let saved = harness.edit(|disk| disk.replace("/var/log/app.log"));

    assert_eq!(harness.watcher().asks()[asked..], ["/var/log/app.log"], "asked for");
    assert_eq!(said(&saved), [""; 0], "{:?}", saved.diagnostics);
    assert_eq!(harness.watch("app").label(), StateLabel::Verifying, "the new file held, and read");
}

/// A waiting watch whose directory refuses its watch, asked for again at an overflow, stands on the
/// directory above: the claim it stood on is purged, said, the look that follows the bind above asks
/// for the refusing directory once more, and the watch rests on that refusal, resuming at a change
/// of the directory above. That is where the refusing directory's replacement is heard: one that
/// holds the anchor lifts the wait.
#[test]
fn a_waiting_watch_whose_directory_refuses_stands_above_and_hears_it_replaced() {
    let mut harness = Harness::new(["/foo/"]);
    harness.attach(request("watch", "/foo/bar", ClassSet::CONTENT));
    let watch = harness.watch("watch").id();
    assert_eq!(harness.watcher().held(), ["/foo"]);

    harness.watcher_mut().refuse("/foo", PRESSURE);
    let overflow = harness.overflow();

    assert_eq!(said(&overflow), ["kernel_watch_refused", "watch_claim_purged", "watch_parked"]);
    assert_eq!(purges(&overflow, ClaimKind::Prefix, "/foo"), [watch]);
    let parked = StateAccount::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"]);

    harness.watcher_mut().accept("/foo");
    let replaced = harness.edit(|disk| {
        disk.rename("/foo", "/old");
        disk.create("/foo/");
        disk.create("/foo/bar");
    });

    assert_eq!(lifted(&replaced), Some((StateLabel::Parked, DescentWitness::Appeared)));
    assert_eq!(harness.watcher().held(), ["/foo", "/foo/bar"]);
}

/// Watches that come to wait in one directory in one step are told its one refusal: the directory
/// is asked for once, the one above bound, and the looks that follow that bind ask once more, the
/// slot's refusal said once and each watch's rest once. No claim is purged: none stood.
#[test]
fn watches_refused_one_directory_in_one_step_are_told_one_refusal() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().refuse("/w", PRESSURE);
    let wanted = ["a", "b", "c"].map(|name| anchor_request(name, &format!("/w/{name}")));

    let attached = harness.step(watches(wanted));

    assert_eq!(harness.watcher().asks(), ["/w", "/", "/w"]);
    assert_eq!(
        said(&attached),
        ["kernel_watch_refused", "watch_parked", "watch_parked", "watch_parked"]
    );
    let parked = StateAccount::Parked { resumes_at: Some(path("/")) };
    for name in ["a", "b", "c"] {
        assert_eq!(harness.watch(name).state(harness.now()), parked, "{name}");
    }
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// A watch that comes to rest on a refusal another watch rests on already says it on its own line,
/// where and why: the slot's is not said again.
#[test]
fn a_watch_that_comes_to_rest_on_a_refusal_already_said_parks_with_its_reason() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", PRESSURE);
    harness.attach(anchor_request("a", "/p/d/a"));
    let parked = StateAccount::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("a").state(harness.now()), parked, "a rests on the refusal");

    let attached = harness.attach(anchor_request("b", "/p/d/b"));

    assert_eq!(said(&attached), ["watch_parked"]);
    let line = Diagnostic::WatchParked {
        watch: harness.watch("b").reference(),
        prefix: Some(path("/p")),
        refusal: Some(WatchRefusal { path: path("/p/d"), failure: PRESSURE }),
    };
    assert!(attached.diagnostics.contains(&line), "{:?}", attached.diagnostics);
    assert_eq!(harness.watch("b").state(harness.now()), parked, "b rests beside a");
}

/// A watch whose stand would move into a directory that refuses keeps where it stood: its claim there
/// stands until the new one's answer, so the refusal leaves it resting on a directory it never
/// stopped hearing, and nothing is asked for twice.
#[test]
fn a_watch_whose_next_directory_refuses_keeps_where_it_stood() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(anchor_request("c", "/a/b/c"));
    harness.watcher_mut().refuse("/a/b", PRESSURE);
    let asked = harness.watcher().asks().len();

    let made = harness.edit(|disk| disk.create("/a/b/"));

    assert_eq!(harness.watcher().asks()[asked..], ["/a/b"], "asked for once");
    assert_eq!(said(&made), ["kernel_watch_refused", "watch_parked"]);
    let parked = StateAccount::Parked { resumes_at: Some(path("/a")) };
    assert_eq!(harness.watch("c").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/a"]);
}

/// A watch refused every directory up to `/` stands nowhere: each refusal is said, and it rests on
/// the last, deaf to its path until an overflow, its anchor bound anew for another watch, or a look
/// an operator asks for.
#[test]
fn a_watch_refused_every_directory_up_to_the_root_stands_nowhere() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().refuse("/w", PRESSURE);
    harness.watcher_mut().refuse("/", PRESSURE);

    let attached = harness.attach(anchor_request("a", "/w/a"));

    assert_eq!(harness.watcher().asks(), ["/w", "/"]);
    assert_eq!(said(&attached), ["kernel_watch_refused", "kernel_watch_refused", "watch_parked"]);
    assert_eq!(harness.watch("a").state(harness.now()), StateAccount::Parked { resumes_at: None });
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());

    for opened in ["/w", "/"] {
        harness.watcher_mut().accept(opened);
    }
    harness.disk_mut().create("/w/a");
    harness.step(Input::LookAgain);
    assert_eq!(harness.watcher().held(), ["/w", "/w/a"]);
}

/// A watch waiting under two directories of its path that both refuse rests where the upper one stops
/// it, told each refusal once: each change there asks for both again, and says nothing.
#[test]
fn a_watch_waiting_under_two_directories_that_refuse_is_told_each_once() {
    let mut harness = Harness::new(["/home/user/private/"]);
    harness.watcher_mut().refuse("/home/user", PRESSURE);
    harness.watcher_mut().refuse("/home/user/private", PRESSURE);
    let attached = harness.attach(request("notes", "/home/user/private/notes", ClassSet::CONTENT));
    let both = ["/home/user/private", "/home/user"];
    assert_eq!(refusals(&attached), both.map(path));
    let parked = StateAccount::Parked { resumes_at: Some(path("/home")) };
    assert_eq!(harness.watch("notes").state(harness.now()), parked);

    let asked = harness.watcher().asks().len();
    let made = harness.edit(|disk| disk.create("/home/other"));

    assert_eq!(harness.watcher().asks()[asked..], both, "asked for again");
    assert_eq!(said(&made), [""; 0], "{:?}", made.diagnostics);
    assert_eq!(harness.watch("notes").state(harness.now()), parked, "it rests as it was");
}

/// An anchor that is there and refuses its watch is never held: no Seed is born for the refusal to
/// cancel, and the watch rests on it standing on the directory above. The slot's line is said as
/// the watch first meets the refusal, and neither where the look that follows its stand's bind asks
/// again nor at any change beside the anchor, each of which asks once.
#[test]
fn an_anchor_that_refuses_its_watch_is_said_at_its_start_and_never_after() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", WatchFailure::Unwatchable { errno: 13 });

    let attached = harness.attach(request("d", "/p/d", ClassSet::CONTENT));

    assert_eq!(harness.watcher().asks(), ["/p/d", "/p", "/p/d"]);
    assert_eq!(said(&attached), ["kernel_watch_refused", "watch_parked"]);
    assert!(attached.probe_ops.is_empty(), "no read sent or cancelled");
    let parked = StateAccount::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("d").state(harness.now()), parked);

    for made in 0..10 {
        let asked = harness.watcher().asks().len();
        let beside = harness.edit(|disk| disk.create(&format!("/p/f{made}")));
        assert_eq!(harness.watcher().asks()[asked..], ["/p/d"], "asked for once");
        assert_eq!(said(&beside), [""; 0], "the same refusal: {:?}", beside.diagnostics);
    }
}

/// A refusal at the slot a watch rests on is said where it is for another failure, news to the slot
/// and none to the watch, which rests on the slot's refusal, whatever the sensor said of it.
#[test]
fn a_refusal_of_another_failure_where_a_watch_rests_is_said() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", WatchFailure::Unwatchable { errno: 13 });
    harness.attach(request("d", "/p/d", ClassSet::CONTENT));
    let parked = StateAccount::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("d").state(harness.now()), parked, "d rests on the refusal");

    harness.watcher_mut().refuse("/p/d", PRESSURE);
    let asked = harness.watcher().asks().len();
    let beside = harness.edit(|disk| disk.create("/p/f"));

    assert_eq!(harness.watcher().asks()[asked..], ["/p/d"], "asked for again");
    assert_eq!(said(&beside), ["kernel_watch_refused"]);
    let line = Diagnostic::KernelWatchRefused { path: path("/p/d"), failure: PRESSURE };
    assert!(beside.diagnostics.contains(&line), "{:?}", beside.diagnostics);
    assert_eq!(harness.watch("d").state(harness.now()), parked, "it rests as it was");
}

/// A refusal at a slot is said again after another answer there: one that found nothing at the name,
/// and one that bound it.
#[test]
fn a_refusal_after_another_answer_at_its_slot_is_told_again() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", PRESSURE);
    harness.attach(request("d", "/p/d", ClassSet::CONTENT));

    harness.watcher_mut().answer_next("/p/d", WatchOutcome::Vanished);
    let absent = harness.edit(|disk| disk.create("/p/e"));
    assert_eq!(said(&absent), ["pending_path_awaiting_segment"]);
    let refused = harness.edit(|disk| disk.create("/p/f"));
    assert_eq!(said(&refused), ["kernel_watch_refused", "watch_parked"], "after the absence");

    harness.watcher_mut().accept("/p/d");
    let bound = harness.edit(|disk| disk.create("/p/g"));
    assert_eq!(said(&bound), ["pending_path_materialized"]);
    harness.read("d");
    harness.watcher_mut().refuse("/p/d", PRESSURE);
    let overflow = harness.overflow();
    let purged = ["kernel_watch_refused", "watch_claim_purged", "watch_parked"];
    assert_eq!(said(&overflow), purged, "after the bind");
}

/// A path seen missing, and refused its watch as it appears, is an appearance once it is held: a
/// refusal takes nothing of what the watch had seen of its path, and it runs on all it finds there.
#[test]
fn a_path_seen_missing_and_refused_as_it_appears_runs_once_it_is_held() {
    let mut harness = Harness::new(["/p/"]);
    harness.attach(request("f", "/p/f", ClassSet::CONTENT));
    harness.refuse_next("/p/f", PRESSURE);
    harness.edit(|disk| disk.create("/p/f"));
    assert_eq!(harness.watch("f").label(), StateLabel::Parked, "fixture: refused");

    harness.edit(|disk| disk.create("/p/beside"));

    let fired = harness.conclude("f");
    assert_eq!(fired.effects.len(), 1, "{:?}", fired.diagnostics);
}

/// A refusal of a name a look found empty since, for the failure the slot was last refused with, is
/// no news to the slot, which no answer reached in between: the watch that waited for the name parks
/// on it and says why.
#[test]
fn a_refusal_of_a_name_a_look_found_empty_is_said_by_the_park_alone() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", PRESSURE);
    harness.attach(request("d", "/p/d", ClassSet::CONTENT));
    let gone = harness.edit(|disk| disk.remove("/p/d"));
    assert_eq!(said(&gone), ["pending_path_awaiting_segment"]);

    let made = harness.edit(|disk| disk.create("/p/d/"));

    assert_eq!(said(&made), ["watch_parked"]);
}

/// A refusal unbinds its slot and keeps a view's claim on it: the anchor's purge asks no narrowed
/// union of the refused watch, the outer watch's entry stays claimed, so no let-go reaches the
/// kernel, and the next claim to arrive asks. Its bind lifts the refusal, which sends the watch the
/// refusal stopped down its path, to hold its anchor by an ask of its own.
#[test]
fn a_refusal_unbinds_its_slot_and_keeps_a_views_claim() {
    let mut harness = Harness::new(["/p/w/"]);
    harness.attach(request("inner", "/p/w", ClassSet::CONTENT));
    harness.read("inner");
    harness.attach(request("outer", "/p", ClassSet::STRUCTURE));
    let inner = harness.watch("inner").id();

    // The outer watch's first read claims `w`, widening its watch: the kernel refuses the widening.
    harness.refuse_next("/p/w", PRESSURE);
    let asked = harness.watcher().asks().len();
    let read = harness.read("outer");

    assert_eq!(purges(&read, ClaimKind::Anchor, "/p/w"), [inner], "the anchor's purge");
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked, "from rest");
    assert_eq!(harness.watcher().asks()[asked..], ["/p/w"], "the refused ask, and no narrowing");
    assert_eq!(harness.watcher().watched("/p/w"), Some(ClassSet::CONTENT), "no let-go");
    let asked = harness.watcher().asks().len();
    harness.attach(request("late", "/p/w", ClassSet::STRUCTURE));
    assert_eq!(harness.watcher().asks()[asked..], ["/p/w", "/p/w"], "late's claim, then inner's");
    assert_eq!(harness.watch("inner").label(), StateLabel::Verifying, "its Seed reads the anchor");
}

/// A view's claim on a slot refused before it is no news to the slot: the read that makes the claim
/// asks and says nothing, and so does each change beside the slot that asks again.
#[test]
fn a_views_claim_on_a_slot_refused_before_it_is_told_nothing() {
    let mut harness = Harness::new(["/p/f"]);
    harness.watcher_mut().refuse("/p/f", PRESSURE);
    harness.attach(request("inner", "/p/f", ClassSet::CONTENT));
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked, "inner rests on the refusal");
    harness.attach(request("outer", "/p", DEFAULT_EVENTS));
    let asked = harness.watcher().asks().len();

    let read = harness.read("outer");
    let made = harness.edit(|disk| disk.create("/p/g"));

    assert_eq!(harness.watcher().asks()[asked..], ["/p/f", "/p/f"], "asked for by each");
    for out in [read, made] {
        assert_eq!(said(&out), [""; 0], "{:?}", out.diagnostics);
    }
}

/// A view a refused widening left on its slot is compared where another claim's ask binds the slot,
/// its registration kept: read before that bind, it is told of the entry made since, which no watch
/// heard, and its next read shows it. The watch that rested on the refusal holds its anchor again.
#[test]
fn a_view_a_refused_widening_strands_is_compared_where_another_claim_binds_its_slot() {
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(request("P", "/watch/src", ClassSet::CONTENT));
    harness.read("P");
    harness.attach(request("outer", "/watch", DEFAULT_EVENTS));
    harness.refuse_next("/watch/src", PRESSURE);
    harness.read("outer");
    assert_eq!(harness.watch("P").label(), StateLabel::Parked, "the widening refused");
    harness.disk_mut().create("/watch/src/x");
    let shows_x = |harness: &Harness| {
        let Some(TreeSnapshot::Dir(view)) = harness.watch("outer").view() else {
            panic!("a listing: {:?}", harness.watch("outer").view())
        };
        view.find_covered_dir("src").expect("src read").entries().contains_key("x")
    };

    let attached = harness.attach(request("B", "/watch/src", ClassSet::CONTENT));

    let line = Diagnostic::BoundNotAsRead {
        watch: harness.watch("outer").reference(),
        path: path("/watch/src"),
    };
    assert!(attached.diagnostics.contains(&line), "{:?}", attached.diagnostics);
    assert!(!shows_x(&harness), "outer's view of src, read before x");
    harness.conclude("outer");
    assert!(shows_x(&harness), "its next read shows x");
    assert_eq!(lifted(&attached), Some((StateLabel::Parked, DescentWitness::Unobserved)));
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "P's Seed reads its anchor");
}

/// A refusal of a name whose object left and came back is said again, for the registration the
/// refusal left standing says that the object left: the watch that waits for the name, sent there
/// by the listing that held it, rests on the refusal, told why.
#[test]
fn a_refusal_of_a_name_whose_object_left_and_came_back_is_told_again() {
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(request("P", "/watch/src", ClassSet::CONTENT));
    harness.read("P");
    harness.attach(request("outer", "/watch", DEFAULT_EVENTS));
    harness.refuse_next("/watch/src", PRESSURE);
    let read = harness.read("outer");
    assert_eq!(refusals(&read), [path("/watch/src")], "the widening refused");
    let gone = harness.edit(|disk| disk.remove("/watch/src"));
    assert_eq!(said(&gone), ["pending_path_awaiting_segment"]);
    harness.watcher_mut().refuse("/watch/src", PRESSURE);

    let made = harness.edit(|disk| disk.create("/watch/src/"));

    assert_eq!(said(&made), ["kernel_watch_refused", "watch_parked"]);
}

/// An entry whose widened watch was refused leaves its name, heard through the registration the
/// refusal left standing, and is back as the object it was at the read that follows: the commit that
/// still shows it asks for its watch, once, and the entry is bound for what its claim hears.
#[test]
fn a_refused_entry_that_leaves_and_returns_as_itself_is_asked_for_again() {
    let mut harness = Harness::new(["/p/w/"]);
    harness.attach(request("inner", "/p/w", ClassSet::CONTENT));
    harness.read("inner");
    harness.attach(request("outer", "/p", ClassSet::STRUCTURE));
    harness.refuse_next("/p/w", PRESSURE);
    harness.read("outer");
    harness.detach("inner");
    harness.edit(|disk| disk.rename("/p/w", "/p/away"));
    harness.disk_mut().rename("/p/away", "/p/w");
    let asked = harness.watcher().asks().len();

    harness.conclude("outer");

    assert_eq!(harness.watcher().asks()[asked..], ["/p/w"]);
    let watched = harness.watcher().watched("/p/w");
    assert_eq!(watched, Some(ClassSet::STRUCTURE), "outer's, where the refusal left inner's");
}

/// An outer watch's first read widens what an inner watch's anchor and one of its files are watched
/// for, in one step; the kernel refuses the anchor's. Its answer parks the inner watch, which lets
/// its claim on the file go before the file's turn: the file is asked for once, for the union the
/// Tree holds then, what the outer watch hears of a file alone. It is the outer's own ask still, so
/// what that watch read of the file before it is compared: here the file was written since.
#[test]
fn a_slot_narrowed_before_its_turn_is_asked_once_for_the_union_left() {
    let mut harness = Harness::new(["/p/w/f"]);
    harness.attach(request("inner", "/p/w", DEFAULT_EVENTS));
    harness.read("inner");
    harness.attach(request("outer", "/p", ClassSet::STRUCTURE | ClassSet::METADATA));
    harness.refuse_next("/p/w", PRESSURE);
    let read = harness.disk().probe(harness.request("outer"));
    harness.disk_mut().write("/p/w/f", 1);
    let asked = harness.watcher().asks().len();

    let answered = harness.answer("outer", read);

    assert_eq!(harness.watcher().asks()[asked..], ["/p/w", "/p/w/f"]);
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked);
    assert_eq!(harness.watcher().watched("/p/w/f"), Some(ClassSet::METADATA));
    let line = Diagnostic::BoundNotAsRead {
        watch: harness.watch("outer").reference(),
        path: path("/p/w/f"),
    };
    assert!(answered.diagnostics.contains(&line), "{:?}", answered.diagnostics);
}

/// Where a kernel holds fewer watches than a first read asks for, the files go without: each
/// directory the read lists takes its watch before any of them, `a`, listed ahead of both, included.
#[test]
fn a_reads_directories_take_their_watches_before_its_files() {
    let mut harness = Harness::new(["/w/a", "/w/b/c", "/w/d/"]);
    harness.disk_mut().limit_watches(4);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));

    let read = harness.read("w");

    assert_eq!(harness.watcher().held(), ["/", "/w", "/w/b", "/w/d"]);
    assert_eq!(refusals(&read), ["/w/a", "/w/b/c"].map(path));
}

/// What a step lets go of leaves its place to what the step asks for: a directory renamed, where
/// the kernel holds all the watches it may, is heard on. The file removed with it holds no watch,
/// and is there for the slot it leaves: the directory's new one takes that number, under its old
/// one's, so by their numbers its watch would be asked for while the old one stands.
#[test]
fn a_renamed_directory_takes_the_place_its_old_slot_leaves() {
    let mut harness = Harness::new(["/w/a", "/w/d/"]);
    harness.disk_mut().limit_watches(3);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    assert_eq!(harness.watcher().held(), ["/", "/w", "/w/d"], "fixture: `a` goes without");
    harness.edit(|disk| {
        disk.remove("/w/a");
        disk.rename("/w/d", "/w/e");
    });

    harness.conclude("w");

    assert_eq!(harness.watcher().held(), ["/", "/w", "/w/e"]);
}
