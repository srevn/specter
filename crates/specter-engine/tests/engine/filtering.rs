//! A watch's mask and the kernel watches its claims hold: what each mask watches and hears, the
//! departure no mask filters, and each watch let go with the last claim on it — at a detach, a loss
//! or a read.

use super::{chains, path};
use specter_core::{
    ClassSet, Departure, Diagnostic, EffectCompletion, EffectOutcome, FsEvent, ProbeFailure,
    ProbeOutcome, ProbeRequest, ReapTrigger, StateLabel, SubAttachAnchor, SubAttachRequest,
    SubtreeScan, WatchState,
};
use specter_engine::Input;
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, SETTLE, anchor_request, probe_response,
};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing `events`.
fn request(name: &str, anchor: &str, events: ClassSet) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events, ..anchor_request(name, anchor) }
}

/// `build` on `/src`, which holds `subdir` and `a`, hearing content alone: a write at `a` heard,
/// its burst's closing read sent, and the watch detached with that read in flight. Hands back the
/// harness and the read, kept before the detach: no name finds it after.
fn detached_mid_read() -> (Harness, ProbeRequest) {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("build");
    let read = harness.request("build").clone();
    harness.step(Input::DetachSub(harness.watch("build").id()));
    (harness, read)
}

/// A mask that hears a file's content watches each file its first read lists, under the mask, beside
/// the anchor and its parent.
#[test]
fn default_subtree_root_watches_each_file() {
    let mut harness = Harness::new(["/src/file.txt"]);
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    harness.read("build");

    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/file.txt"]);
    assert_eq!(harness.watcher().watched("/src/file.txt"), Some(DEFAULT_EVENTS));
}

/// A mask that hears listings alone watches no file: the anchor and its parent are all it holds.
#[test]
fn structure_only_subtree_watches_no_file() {
    let mut harness = Harness::new(["/src/file.txt"]);
    harness.attach(request("ls-only", "/src", ClassSet::STRUCTURE));
    harness.read("ls-only");

    assert_eq!(harness.watcher().held(), ["/", "/src"]);
}

/// Two watches on one anchor whose masks differ have a Profile each, and the anchor's watch, asked
/// for again as the second arrives, registers both masks.
#[test]
fn two_subs_different_masks_fork_separate_profiles() {
    let mut harness = Harness::new(["/build/"]);
    harness.attach(request("make", "/build", ClassSet::CONTENT));
    assert_eq!(harness.watcher().watched("/build"), Some(ClassSet::CONTENT));
    let asked = harness.watcher().asks().len();

    harness.attach(request("audit", "/build", ClassSet::METADATA));

    assert_ne!(harness.watch("make").profile(), harness.watch("audit").profile());
    assert_eq!(harness.watcher().asks()[asked..], ["/build"], "the widening's ask");
    assert_eq!(harness.watcher().watched("/build"), Some(ClassSet::CONTENT | ClassSet::METADATA));
}

/// Two watches on one file, of a `content` and a `metadata` mask, share its watch, which registers
/// both: a chmod at the anchor drives only the watch whose mask holds `metadata`, and the other drops
/// it — at the anchor as below it (`two_profiles_on_a_shared_slot_each_hear_their_own_classes`).
#[test]
fn chmod_only_drives_metadata_profile_not_content_profile() {
    let mut harness = Harness::new(["/build.log"]);
    for (name, events) in [("make", ClassSet::CONTENT), ("audit", ClassSet::METADATA)] {
        harness.attach(request(name, "/build.log", events));
        harness.read(name);
    }
    let make = harness.watch("make").profile();

    let chmod = harness.inject("/build.log", FsEvent::Changed(ClassSet::METADATA));

    assert!(
        chmod.diagnostics.iter().any(
            |line| matches!(line, Diagnostic::EventClassDropped { profile, .. } if *profile == make)
        ),
        "the content watch drops the chmod at its own anchor: {:?}",
        chmod.diagnostics,
    );
    assert_eq!(harness.watch("make").label(), StateLabel::Idle);
    assert_eq!(harness.watch("audit").label(), StateLabel::Batching, "the metadata watch's burst");
}

/// A watch whose anchor is not there yet waits under the deepest directory of its path the disk
/// holds, watching that directory for its listing alone, whatever its own mask, and moves down a
/// directory as each appears.
#[test]
fn descent_prefix_is_watched_for_structure_only() {
    let mut harness = Harness::new([]);
    harness.attach(request("watch", "/tmp/build/leaf", ClassSet::CONTENT));
    let at_root = WatchState::Pending { awaits: "tmp".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), at_root);
    assert_eq!(harness.watcher().watched("/"), Some(ClassSet::STRUCTURE));

    harness.disk_mut().create("/tmp/");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("watch");
    harness.read("watch");

    let at_tmp =
        WatchState::Pending { awaits: "build".into(), under: path("/tmp"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), at_tmp);
    assert_eq!(harness.watcher().held(), ["/tmp"]);
    assert_eq!(harness.watcher().watched("/tmp"), Some(ClassSet::STRUCTURE));
}

/// An anchor's departure passes a mask that does not hear it: a `content` watch of a directory loses
/// its anchor to its removal all the same. The anchor's watch is let go with each its view held,
/// the view goes and the baseline stays, and the watch looks for its anchor under the parent, whose
/// watch it keeps.
#[test]
fn anchor_departure_bypasses_filter_for_narrow_mask() {
    let mut harness = Harness::new(["/p/watched-dir/subdir/"]);
    harness.attach(request("watch", "/p/watched-dir", ClassSet::CONTENT));
    harness.read("watch");
    let found = harness.watch("watch").baseline().clone();
    assert_eq!(harness.watcher().held(), ["/p", "/p/watched-dir", "/p/watched-dir/subdir"]);

    harness.disk_mut().remove("/p/watched-dir");
    let removed = harness.inject("/p/watched-dir", FsEvent::Gone(Departure::Removed));

    assert!(
        !removed
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::EventClassDropped { .. })),
        "the departure passes the filter: {:?}",
        removed.diagnostics,
    );
    let watch = harness.watch("watch");
    let looking =
        WatchState::Pending { awaits: "watched-dir".into(), under: path("/p"), unwatchable: None };
    assert_eq!(watch.state(harness.now()), looking);
    assert!(watch.view().is_none(), "the view goes with the anchor");
    assert_eq!(watch.baseline(), &found, "the baseline stays across the loss");
    assert_eq!(harness.watcher().held(), ["/p"]);
}

/// Two watches on one directory, of a `content` and a `metadata` mask, share each file's watch, which
/// registers both. A change in both classes drives both watches; a change in one drives only the
/// watch whose mask holds it, and the other drops it.
#[test]
fn two_profiles_on_a_shared_slot_each_hear_their_own_classes() {
    let heard = |event: FsEvent| {
        let mut harness = Harness::new(["/src/f"]);
        let names = ["content", "metadata"];
        for (name, events) in names.into_iter().zip([ClassSet::CONTENT, ClassSet::METADATA]) {
            harness.attach(request(name, "/src", events));
            harness.read(name);
        }
        let out = harness.inject("/src/f", event);
        names.map(|name| {
            let profile = harness.watch(name).profile();
            let dropped = out.diagnostics.iter().any(|line| {
                matches!(line, Diagnostic::EventClassDropped { profile: p, .. } if *p == profile)
            });
            let driven = harness.watch(name).label() != StateLabel::Idle;
            assert_ne!(dropped, driven, "{name} neither drops nor drives {event:?}");
            driven
        })
    };
    assert_eq!(heard(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA)), [true, true]);
    assert_eq!(heard(FsEvent::Changed(ClassSet::METADATA)), [false, true]);
    assert_eq!(heard(FsEvent::Changed(ClassSet::CONTENT)), [true, false]);
}

/// A file's departure is its content's: a watch whose mask hears listings alone drops a departure
/// heard at a file in its tree — here through a watch anchored at the file — and rests as it was.
#[test]
fn a_files_departure_drops_where_its_mask_hears_no_content() {
    let mut harness = Harness::new(["/src/f.txt"]);
    for (name, anchor, events) in
        [("ls", "/src", ClassSet::STRUCTURE), ("file", "/src/f.txt", ClassSet::CONTENT)]
    {
        harness.attach(request(name, anchor, events));
        harness.read(name);
    }
    let ls = harness.watch("ls").profile();
    harness.disk_mut().remove("/src/f.txt");

    let gone = harness.inject("/src/f.txt", FsEvent::Gone(Departure::Removed));

    assert!(
        gone.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventClassDropped { profile, event: FsEvent::Gone(Departure::Removed), .. }
                if *profile == ls
        )),
        "the listing watch drops the file's departure: {:?}",
        gone.diagnostics,
    );
    assert_eq!(harness.watch("ls").label(), StateLabel::Idle);
}

/// A directory a watch's scan lists but does not descend into is held by its identity alone, so a
/// change in its listing moves nothing that watch proves: where another watch, anchored there, hears
/// the change, it opens that watch's burst, and the first drops it.
#[test]
fn boundary_dir_structure_drops_for_outer_profile_via_inner_watch() {
    let mut harness = Harness::new(["/x/sub/"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(SubAttachRequest { scan: one_level, ..request("outer", "/x", DEFAULT_EVENTS) });
    harness.read("outer");
    harness.attach(request("inner", "/x/sub", DEFAULT_EVENTS));
    harness.read("inner");
    let outer = harness.watch("outer").profile();

    harness.disk_mut().create("/x/sub/new");
    let made = harness.inject("/x/sub", FsEvent::Changed(ClassSet::STRUCTURE));

    assert!(
        made.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventOutsideProofObject { profile, .. } if *profile == outer,
        )),
        "the outer watch drops the change: {:?}",
        made.diagnostics,
    );
    assert_eq!(harness.watch("outer").label(), StateLabel::Idle);
    assert_eq!(harness.watch("inner").label(), StateLabel::Batching, "the inner watch's burst");
}

/// A directory a watch's scan lists but does not descend into holds no watch of the watch's: the
/// listing's watch, which reports its coming and going, is all the scan needs, where a file beside
/// it, which the scan reads, is watched under the mask.
#[test]
fn boundary_dir_holds_no_watch() {
    let mut harness = Harness::new(["/x/sub/", "/x/f"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(SubAttachRequest { scan: one_level, ..request("w", "/x", DEFAULT_EVENTS) });
    harness.read("w");

    assert_eq!(harness.watcher().held(), ["/", "/x", "/x/f"]);
}

/// A Seed whose read finds its anchor gone loses it: the anchor's watch is let go, and the watch
/// looks for its anchor under the parent, whose watch it keeps. An entry made there while a look is
/// in flight is owed a look of its own after it, and the watch's detach then reaps it and lets the
/// parent go.
#[test]
fn seed_vanished_then_recovery_then_detach_lets_every_watch_go() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(request("watch", "/p/a", ClassSet::CONTENT));
    harness.disk_mut().remove("/p/a");

    harness.read("watch");

    let looking = WatchState::Pending { awaits: "a".into(), under: path("/p"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), looking);
    assert!(harness.watch("watch").is_probing(), "it looks under the parent at once");
    assert_eq!(harness.watcher().held(), ["/p"]);

    harness.disk_mut().create("/p/b");
    harness.inject("/p", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("watch");
    assert_eq!(harness.watch("watch").state(harness.now()), looking);
    assert!(harness.watch("watch").is_probing(), "the entry's own look follows the one it missed");
    let profile = harness.watch("watch").profile();
    let detach = harness.step(Input::DetachSub(harness.watch("watch").id()));

    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A Seed whose read cannot read its anchor loses it and parks: the anchor's watch is let go, and
/// the parent's, kept, resumes the watch.
#[test]
fn seed_failed_releases_anchor_watch() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(request("watch", "/p/a", ClassSet::CONTENT));

    harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    let parked = WatchState::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/p"]);
}

/// A burst whose last watch detached while its read is in flight ends at that read, as any burst
/// does: a read that finds the anchor gone ends it, and its Profile is reaped, letting go of every
/// watch it held — its anchor's, its parent's and each its view held.
#[test]
fn standard_vanished_after_detach_reaps_and_lets_every_watch_go() {
    let (mut harness, read) = detached_mid_read();
    harness.disk_mut().remove("/src");

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));

    let reaped =
        Diagnostic::ProfileReaped { profile: read.owner(), via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
    assert_eq!(harness.engine().active_profile_count(), 0);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A burst whose last watch detached while its read is in flight ends at a read that could not read
/// its anchor, and its Profile is reaped, letting go of every watch it held.
#[test]
fn standard_failed_after_detach_reaps_and_lets_every_watch_go() {
    let (mut harness, read) = detached_mid_read();

    let outcome = ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    let end = harness.step(probe_response(&read, outcome));

    let reaped =
        Diagnostic::ProfileReaped { profile: read.owner(), via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
    assert_eq!(harness.engine().active_profile_count(), 0);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A burst whose last watch detached while it rests runs on past its window's close, by the settle
/// the watch left it, and ends at its anchor's removal: its Profile is reaped, letting go of every
/// watch it held.
#[test]
fn anchor_removed_after_detach_reaps_and_lets_every_watch_go() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    let profile = harness.watch("build").profile();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::DetachSub(harness.watch("build").id()));
    harness.advance(SETTLE);
    harness.disk_mut().remove("/src");

    let removed = harness.inject("/src", FsEvent::Gone(Departure::Removed));

    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert!(removed.diagnostics.contains(&reaped), "{:?}", removed.diagnostics);
    assert_eq!(harness.engine().active_profile_count(), 0);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// Two watches on one anchor whose `max_settle` differs have a Profile each, both reading when the
/// anchor's removal is heard: the first, detached while it rested, is reaped at it, and the second
/// looks for its anchor under `/`. The anchor's watch is let go with each the views held, and `/`
/// stays watched for the second.
#[test]
fn anchor_removed_reaps_the_detached_profile_and_the_other_descends() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    for (name, max_settle) in [("P", MAX_SETTLE), ("Q", MAX_SETTLE + Duration::from_secs(1))] {
        harness.attach(SubAttachRequest { max_settle, ..request(name, "/src", ClassSet::CONTENT) });
        harness.read(name);
    }
    let p = harness.watch("P").profile();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::DetachSub(harness.watch("P").id()));
    harness.advance_to_read("Q");
    harness.disk_mut().remove("/src");

    let removed = harness.inject("/src", FsEvent::Gone(Departure::Removed));

    let reaped = Diagnostic::ProfileReaped { profile: p, via: ReapTrigger::DeferredFromBurst };
    assert!(removed.diagnostics.contains(&reaped), "{:?}", removed.diagnostics);
    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("Q").state(harness.now()), looking);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// A watch at rest that detaches is reaped at once, letting go of every watch it held: its anchor's,
/// its parent's, and each its view held, a directory's and a file's alike.
#[test]
fn idle_detach_reaps_and_lets_every_watch_go() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a.rs"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a.rs", "/src/subdir"]);
    let profile = harness.watch("build").profile();

    let detach = harness.step(Input::DetachSub(harness.watch("build").id()));

    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// The read after a run that finds its anchor gone loses it: each watch its view held is let go with
/// the anchor's, and the watch looks for its anchor under `/`. A mask that hears no listing reads
/// the whole tree after every run, whatever the run left.
#[test]
fn rebase_vanished_lets_its_views_watches_go() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a.rs"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    let fired = harness.conclude("build");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(harness.watch("build").label(), StateLabel::Rebasing, "the read after the run");
    harness.disk_mut().remove("/src");

    harness.read("build");

    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("build").state(harness.now()), looking);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// Two watches on one anchor whose `max_settle` differs have a Profile each, whose claims share each
/// watch of the tree. The first, detached while both read, is reaped where its read finds the anchor
/// gone, and leaves each watch held for the second, asked for nothing again; the second's own read,
/// which finds the anchor gone too, lets each of the tree's go.
#[test]
fn one_profiles_reap_leaves_the_other_its_watches() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    for (name, max_settle) in [("P", MAX_SETTLE), ("Q", MAX_SETTLE + Duration::from_secs(1))] {
        harness.attach(SubAttachRequest { max_settle, ..request(name, "/src", ClassSet::CONTENT) });
        harness.read(name);
    }
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("P");
    let read = harness.request("P").clone();
    harness.step(Input::DetachSub(harness.watch("P").id()));
    harness.disk_mut().remove("/src");
    let asked = harness.watcher().asks().len();

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));

    let reaped =
        Diagnostic::ProfileReaped { profile: read.owner(), via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a", "/src/subdir"], "Q's, each");
    assert_eq!(harness.watcher().asks().len(), asked, "and asked for nothing again");

    harness.read("Q");
    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("Q").state(harness.now()), looking);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// Two watches of one directory, of a `content` and a `metadata` mask, share the watch of a directory
/// in it. Removed, and read before its departure is heard, it is let go claim by claim: the content
/// watch's read, which finds it gone, gives back its own claim alone, so the watch is asked for again
/// under the other's mask, and that bind, finding nothing, tells the metadata watch, whose look reads
/// the listing that held it, its own name holding nothing to read, and whose read then lets it go.
#[test]
fn shared_dir_removed_unheard_is_let_go_claim_by_claim() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    for (name, events) in [("content", ClassSet::CONTENT), ("metadata", ClassSet::METADATA)] {
        harness.attach(request(name, "/src", events));
        harness.read(name);
    }
    let metadata = harness.watch("metadata").profile();
    harness.disk_mut().remove("/src/subdir");
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("content");
    let asked = harness.watcher().asks().len();

    let released = harness.read("content");

    assert_eq!(harness.watcher().asks()[asked..], ["/src/subdir"], "the narrowed union's ask");
    assert!(
        released.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::BoundNotAsRead { profile, .. } if *profile == metadata,
        )),
        "the bind that finds nothing tells the metadata watch: {:?}",
        released.diagnostics,
    );
    assert_ne!(harness.watch("metadata").label(), StateLabel::Idle, "whose burst opens on it");
    harness.advance_to_read("metadata");
    assert_eq!(chains(&harness, "metadata"), [Path::new("/src")], "read at the listing it left");
    harness.conclude("metadata");
    assert_eq!(harness.watcher().watched("/src/subdir"), None, "and whose read lets it go");
}

/// A watched directory's departure, heard at its own watch, is read at the listing that held it, as
/// a bind's finding is: the event alone, with no word from that listing's watch, roots the look
/// there.
#[test]
fn a_watched_directorys_departure_is_read_at_its_listing() {
    let mut harness = Harness::new(["/w/d/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().remove("/w/d");

    harness.inject("/w/d", FsEvent::Gone(Departure::Removed));
    harness.advance(Duration::ZERO);

    assert_eq!(chains(&harness, "w"), [Path::new("/w")]);
}

/// A directory's departure, heard at its own watch, unbinds it before what waits there acts: the
/// descent waiting at it climbs off and gives back its claim, asking no narrowed watch of a name
/// that holds nothing, and the watch is let go with the last claim on it, the anchor's that left.
#[test]
fn a_departed_directory_is_asked_for_no_narrowed_watch() {
    let mut harness = Harness::new(["/q/"]);
    harness.attach(request("q", "/q", ClassSet::CONTENT));
    harness.read("q");
    harness.attach(request("deep", "/q/r/s", NO_EVENTS));
    let widened = ClassSet::CONTENT | ClassSet::STRUCTURE;
    assert_eq!(harness.watcher().watched("/q"), Some(widened), "the descent hears its listing");
    harness.disk_mut().remove("/q");
    let asked = harness.watcher().asks().len();

    harness.inject("/q", FsEvent::Gone(Departure::Removed));

    assert!(harness.watcher().asks()[asked..].is_empty(), "{:?}", harness.watcher().asks());
    assert_eq!(harness.watcher().held(), ["/"], "q's watch let go");
}
