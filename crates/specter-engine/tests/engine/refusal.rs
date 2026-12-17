//! A watch the kernel refuses: the slot's line said where the refusal is news, each claim a watch
//! stood on purged with a line of its own, the watch stopped at the slot and standing on the
//! directory above, where one without its anchor rests on the refusal, and a view's claim kept.

use super::{lifted, path, request, said};
use compact_str::CompactString;
use specter_core::{
    ClaimKind, ClassSet, Departure, DescentWitness, Diagnostic, FsEvent, LossyPath, ProfileId,
    ReapTrigger, StateLabel, SubAttachRequest, WatchFailure, WatchState,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request, watches,
};
use specter_engine::{Input, StepOutput};
use std::path::Path;
use std::time::Duration;

/// The Profiles whose `claim` the refusal `out` steps purges, each at the slot the sensor refused.
fn purges(out: &StepOutput, claim: ClaimKind) -> Vec<ProfileId> {
    let refused = out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchOpRejected { resource, .. } => Some(*resource),
        _ => None,
    });
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::ProfileClaimPurged { profile, claim: kind, resource, .. }
                if *kind == claim && Some(*resource) == refused =>
            {
                Some(*profile)
            }
            _ => None,
        })
        .collect()
}

/// A held anchor whose watch is refused is lost to the refusal: its claim, said purged, and each
/// its view held go, which lets their watches go, and the watch rests on the refusal standing on
/// its anchor's directory, where it stood. Its detach then reaps it, letting that stand go.
#[test]
fn a_held_anchor_refused_its_watch_rests_on_its_directory() {
    let mut harness = Harness::new(["/src/b/"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    let profile = harness.watch("build").profile();
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/b"]);

    // An overflow reseeds the watch, and its anchor's watch, asked for again, is refused.
    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(said(&overflow), ["watch_op_rejected", "profile_claim_purged", "profile_parked"]);
    assert_eq!(purges(&overflow, ClaimKind::Anchor), [profile]);
    let parked = WatchState::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("build").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"], "the anchor's watch let go, and its view's");
    let detach = harness.detach("build");
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// One refusal at an anchor two watches hold purges each one's claim, a line each, and both rest on
/// it; the anchor's removal, heard at its directory, sends each down its path, and either detaches
/// alone.
#[test]
fn anchor_claim_purged_for_two_profiles_each_no_panic() {
    let mut harness = Harness::new(["/src/"]);
    // Q's bound gives it a Profile of its own on the same anchor.
    for (name, max_settle) in [("P", MAX_SETTLE), ("Q", MAX_SETTLE + Duration::from_secs(1))] {
        harness.attach(SubAttachRequest {
            events: ClassSet::CONTENT,
            max_settle,
            ..anchor_request(name, "/src")
        });
        harness.read(name);
    }
    let (p, q) = (harness.watch("P").profile(), harness.watch("Q").profile());

    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);
    assert_eq!(purges(&overflow, ClaimKind::Anchor), [p, q], "one purge a watch");
    assert_eq!(harness.watcher().watched("/src"), None, "the anchor's watch let go");

    harness.disk_mut().remove("/src");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    let waiting = WatchState::Pending {
        awaits: CompactString::const_new("src"),
        under: LossyPath::from(Path::new("/")),
        unwatchable: None,
    };
    for name in ["P", "Q"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }

    let detach = harness.detach("P");
    let reaped = Diagnostic::ProfileReaped { profile: p, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert_eq!(harness.watch("Q").state(harness.now()), waiting, "Q waits on");
}

/// A watch whose anchor's directory refuses its watch holds its anchor all the same, and stands on
/// the directory above: no claim it stood on is purged, and it rests on nothing. At its anchor's
/// loss it asks for that directory again, and rests on its refusal where it stands.
#[test]
fn a_watch_whose_directory_refuses_holds_its_anchor_and_stands_above() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.watcher_mut().refuse("/var", PRESSURE);

    let attached = harness.attach(request("watch", "/var/log", ClassSet::CONTENT));

    assert_eq!(said(&attached), ["watch_op_rejected"]);
    assert_eq!(harness.watcher().held(), ["/", "/var/log"]);
    harness.read("watch");
    assert_eq!(harness.watch("watch").label(), StateLabel::Idle);

    harness.disk_mut().remove("/var/log");
    let lost = harness.inject("/var/log", FsEvent::Gone(Departure::Removed));

    assert_eq!(said(&lost), ["watch_op_rejected", "profile_parked"]);
    let parked = WatchState::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"]);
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
    let profile = harness.watch("watch").profile();
    assert_eq!(harness.watcher().held(), ["/foo"]);

    harness.watcher_mut().refuse("/foo", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(
        said(&overflow),
        ["watch_op_rejected", "profile_claim_purged", "watch_op_rejected", "profile_parked"]
    );
    assert_eq!(purges(&overflow, ClaimKind::Prefix), [profile]);
    let parked = WatchState::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/"]);

    harness.disk_mut().rename("/foo", "/old");
    harness.disk_mut().create("/foo/");
    harness.disk_mut().create("/foo/bar");
    harness.watcher_mut().accept("/foo");
    let replaced = harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(lifted(&replaced), Some((StateLabel::Parked, DescentWitness::Appeared)));
    assert_eq!(harness.watcher().held(), ["/foo", "/foo/bar"]);
}

/// Watches that come to wait in one directory in one step are told its one refusal: the directory
/// is asked for once, the one above bound, and the looks that follow that bind ask once more, so
/// the slot's refusal is said twice and each watch's rest once. No claim is purged: none stood.
#[test]
fn watches_refused_one_directory_in_one_step_are_told_one_refusal() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().refuse("/w", PRESSURE);
    let wanted = ["a", "b", "c"].map(|name| anchor_request(name, &format!("/w/{name}")));

    let attached = harness.step(watches(wanted));

    assert_eq!(harness.watcher().asks(), ["/w", "/", "/w"]);
    let rests = ["profile_parked"; 3];
    assert_eq!(said(&attached), [&["watch_op_rejected"; 2][..], &rests[..]].concat());
    let parked = WatchState::Parked { resumes_at: Some(path("/")) };
    for name in ["a", "b", "c"] {
        assert_eq!(harness.watch(name).state(harness.now()), parked, "{name}");
    }
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// A watch whose stand would move into a directory that refuses keeps where it stood: its claim there
/// stands until the new one's answer, so the refusal leaves it resting on a directory it never
/// stopped hearing, and nothing is asked for twice.
#[test]
fn a_watch_whose_next_directory_refuses_keeps_where_it_stood() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(anchor_request("c", "/a/b/c"));
    harness.disk_mut().create("/a/b/");
    harness.watcher_mut().refuse("/a/b", PRESSURE);
    let asked = harness.watcher().asks().len();

    let made = harness.inject("/a", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().asks()[asked..], ["/a/b"], "asked for once");
    assert_eq!(said(&made), ["watch_op_rejected", "profile_parked"]);
    let parked = WatchState::Parked { resumes_at: Some(path("/a")) };
    assert_eq!(harness.watch("c").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/a"]);
}

/// A watch refused every directory up to `/` stands nowhere: each refusal is said, and it rests on
/// the last, deaf to its path until an overflow, its anchor's watch placed anew, or a reload that
/// replaces it.
#[test]
fn a_watch_refused_every_directory_up_to_the_root_stands_nowhere() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().refuse("/w", PRESSURE);
    harness.watcher_mut().refuse("/", PRESSURE);

    let attached = harness.attach(anchor_request("a", "/w/a"));

    assert_eq!(harness.watcher().asks(), ["/w", "/"]);
    assert_eq!(said(&attached), ["watch_op_rejected", "watch_op_rejected", "profile_parked"]);
    assert_eq!(harness.watch("a").state(harness.now()), WatchState::Parked { resumes_at: None });
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// An anchor that is there and refuses its watch is never held: no Seed is born for the refusal to
/// cancel, and the watch rests on it standing on the directory above. The slot's line is said as
/// the watch first meets the refusal and once more where the look that follows its stand's bind asks
/// again; each change beside the anchor then asks once and says nothing.
#[test]
fn an_anchor_that_refuses_its_watch_is_said_at_its_start_and_never_after() {
    let mut harness = Harness::new(["/p/d/"]);
    harness.watcher_mut().refuse("/p/d", WatchFailure::Unwatchable { errno: 13 });

    let attached = harness.attach(request("d", "/p/d", ClassSet::CONTENT));

    assert_eq!(harness.watcher().asks(), ["/p/d", "/p", "/p/d"]);
    assert_eq!(said(&attached), ["watch_op_rejected", "watch_op_rejected", "profile_parked"]);
    assert!(attached.probe_ops().is_empty(), "no read sent or cancelled");
    let parked = WatchState::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("d").state(harness.now()), parked);

    for made in 0..10 {
        harness.disk_mut().create(&format!("/p/f{made}"));
        let asked = harness.watcher().asks().len();
        let beside = harness.inject("/p", FsEvent::Changed(ClassSet::STRUCTURE));
        assert_eq!(harness.watcher().asks()[asked..], ["/p/d"], "asked for once");
        assert_eq!(said(&beside), [""; 0], "the same refusal: {:?}", beside.diagnostics);
    }
}

/// A Profile reaped inside a step's round lets go of the stand it awaited. Its last watch gone
/// mid-burst, an overflow's asks find its directory refusing, so it claims the one above, and then
/// its anchor refusing, whose discard ends its burst and reaps it before that claim is answered.
#[test]
fn a_profile_reaped_while_it_awaits_a_stand_lets_it_go() {
    let mut harness = Harness::new(["/x/", "/y/", "/z/", "/g/p/a/"]);
    for name in ["x", "y", "z"] {
        harness.attach(anchor_request(name, &format!("/{name}")));
        harness.read(name);
    }
    // Freed in this order, their slots are taken again by `/g`, `/g/p` and `/g/p/a` so that `p`'s
    // number is the least and `g`'s the greatest: the anchor's turn comes before `g`'s.
    for name in ["y", "x", "z"] {
        harness.detach(name);
    }
    harness.attach(request("a", "/g/p/a", DEFAULT_EVENTS));
    let profile = harness.watch("a").profile();
    // Its Seed reads: the burst runs on with no watch, to be reaped at its end.
    harness.detach("a");
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    harness.watcher_mut().refuse("/g/p/a", PRESSURE);
    let asked = harness.watcher().asks().len();

    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(harness.watcher().asks()[asked..], ["/g/p", "/g/p/a"], "`g` awaited, never asked");
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert!(overflow.diagnostics.contains(&reaped), "{:?}", overflow.diagnostics);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A refusal unbinds its slot and keeps a view's claim on it: the anchor's purge asks no narrowed
/// union of the refused watch, the outer watch's entry stays claimed, so no let-go reaches the
/// kernel, and the next claim to arrive asks.
#[test]
fn a_refusal_unbinds_its_slot_and_keeps_a_views_claim() {
    let mut harness = Harness::new(["/p/w/"]);
    harness.attach(request("inner", "/p/w", ClassSet::CONTENT));
    harness.read("inner");
    harness.attach(request("outer", "/p", ClassSet::STRUCTURE));
    let inner = harness.watch("inner").profile();

    // The outer watch's first read claims `w`, widening its watch: the kernel refuses the widening.
    harness.refuse_next("/p/w", PRESSURE);
    let asked = harness.watcher().asks().len();
    let read = harness.read("outer");

    assert_eq!(purges(&read, ClaimKind::Anchor), [inner], "the anchor's purge");
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked, "from rest");
    assert_eq!(harness.watcher().asks()[asked..], ["/p/w"], "the refused ask, and no narrowing");
    assert_eq!(harness.watcher().watched("/p/w"), Some(ClassSet::CONTENT), "no let-go");
    harness.attach(request("late", "/p/w", ClassSet::STRUCTURE));
    assert_eq!(harness.watcher().asks().last(), Some(&Path::new("/p/w")), "the next claim asks");
}

/// An outer watch's first read widens what an inner watch's anchor and one of its files are watched
/// for, in one step; the kernel refuses the anchor's. Its answer parks the inner watch, which lets
/// its claim on the file go before the file's turn: the file is asked for once, for the union the
/// Tree holds then, what the outer watch asks alone.
#[test]
fn a_slot_narrowed_before_its_turn_is_asked_once_for_the_union_left() {
    let outer_mask = ClassSet::STRUCTURE | ClassSet::METADATA;
    let mut harness = Harness::new(["/p/w/f"]);
    harness.attach(request("inner", "/p/w", DEFAULT_EVENTS));
    harness.read("inner");
    harness.attach(request("outer", "/p", outer_mask));
    harness.refuse_next("/p/w", PRESSURE);
    let asked = harness.watcher().asks().len();

    harness.read("outer");

    assert_eq!(harness.watcher().asks()[asked..], ["/p/w", "/p/w/f"]);
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked);
    assert_eq!(harness.watcher().watched("/p/w/f"), Some(outer_mask));
}
