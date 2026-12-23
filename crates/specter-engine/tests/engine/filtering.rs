//! A watch's mask and the kernel watches its claims hold: what each mask watches and hears, the
//! departure no mask filters, and each watch let go with the last claim on it — at a detach, a loss
//! or a read.

use super::{chains, detached, path, request};
use specter_core::{
    ClassSet, Departure, DetachReason, Diagnostic, EffectOutcome, FsEvent, ProbeFailure,
    ProbeOutcome, StateAccount, StateLabel, SubtreeScan, WatchRequest,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, NO_EVENTS};
use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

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

/// A mask that hears listings alone watches no file, and lets each directory go past the files beside
/// it, which hold no watch to let go: one a read finds gone, then one the view lists to its detach.
#[test]
fn a_structure_only_mask_watches_no_file_and_lets_each_directory_go_past_them() {
    let mut harness = Harness::new(["/src/a/", "/src/b", "/src/c", "/src/d/"]);
    harness.attach(request("ls-only", "/src", ClassSet::STRUCTURE));
    harness.read("ls-only");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a", "/src/d"]);

    for gone in ["/src/a", "/src/b"] {
        harness.disk_mut().remove(gone);
    }
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("ls-only");
    harness.read("ls-only");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/d"]);

    harness.detach("ls-only");
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// Two watches on one anchor whose masks differ: the anchor's watch, asked for again as the second
/// arrives, registers both masks.
#[test]
fn two_watches_of_two_masks_register_their_union() {
    let mut harness = Harness::new(["/build/"]);
    harness.attach(request("make", "/build", ClassSet::CONTENT));
    assert_eq!(harness.watcher().watched("/build"), Some(ClassSet::CONTENT));
    let asked = harness.watcher().asks().len();

    harness.attach(request("audit", "/build", ClassSet::METADATA));

    assert_eq!(harness.watcher().asks()[asked..], ["/build"], "the widening's ask");
    assert_eq!(harness.watcher().watched("/build"), Some(ClassSet::CONTENT | ClassSet::METADATA));
}

/// Two watches on one file, of a `content` and a `metadata` mask, share its watch, which registers
/// both: a chmod at the anchor drives only the watch whose mask holds `metadata`, and the other drops
/// it — at the anchor as below it (`two_watches_on_a_shared_slot_each_hear_their_own_classes`).
#[test]
fn chmod_only_drives_metadata_watch_not_content_watch() {
    let mut harness = Harness::new(["/build.log"]);
    for (name, events) in [("make", ClassSet::CONTENT), ("audit", ClassSet::METADATA)] {
        harness.attach(request(name, "/build.log", events));
        harness.read(name);
    }
    let make = harness.watch("make").id();

    let chmod = harness.inject("/build.log", FsEvent::Changed(ClassSet::METADATA));

    assert!(
        chmod.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventClassDropped { watch, .. } if watch.id == make
        )),
        "the content watch drops the chmod at its own anchor: {:?}",
        chmod.diagnostics,
    );
    assert_eq!(harness.watch("make").label(), StateLabel::Idle);
    assert_eq!(harness.watch("audit").label(), StateLabel::Batching, "the metadata watch's burst");
}

/// A watch whose anchor is not there yet waits in the deepest directory of its path the disk holds,
/// watching that directory for its listing alone, whatever its own mask, and moves down a directory
/// as each appears.
#[test]
fn a_waiting_watchs_prefix_is_watched_for_structure_only() {
    let mut harness = Harness::new([]);
    harness.attach(request("watch", "/tmp/build/leaf", ClassSet::CONTENT));
    let at_root =
        StateAccount::Pending { awaits: "tmp".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), at_root);
    assert_eq!(harness.watcher().watched("/"), Some(ClassSet::STRUCTURE));

    harness.disk_mut().create("/tmp/");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));

    let at_tmp =
        StateAccount::Pending { awaits: "build".into(), under: path("/tmp"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), at_tmp);
    assert_eq!(harness.watcher().held(), ["/tmp"]);
    assert_eq!(harness.watcher().watched("/tmp"), Some(ClassSet::STRUCTURE));
}

/// An anchor's departure passes a mask that does not hear it: a `content` watch of a directory loses
/// its anchor to its removal all the same. The anchor's watch is let go with each its view held,
/// the view goes and the baseline stays, and the watch waits for its anchor in its directory, whose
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
    let waiting = StateAccount::Pending {
        awaits: "watched-dir".into(),
        under: path("/p"),
        unwatchable: None,
    };
    assert_eq!(watch.state(harness.now()), waiting);
    assert!(watch.view().is_none(), "the view goes with the anchor");
    assert_eq!(watch.baseline(), &found, "the baseline stays across the loss");
    assert_eq!(harness.watcher().held(), ["/p"]);
}

/// Two watches on one directory, of a `content` and a `metadata` mask, share each file's watch, which
/// registers both. A change in both classes drives both watches; a change in one drives only the
/// watch whose mask holds it, and the other drops it.
#[test]
fn two_watches_on_a_shared_slot_each_hear_their_own_classes() {
    let heard = |event: FsEvent| {
        let mut harness = Harness::new(["/src/f"]);
        let names = ["content", "metadata"];
        for (name, events) in names.into_iter().zip([ClassSet::CONTENT, ClassSet::METADATA]) {
            harness.attach(request(name, "/src", events));
            harness.read(name);
        }
        let out = harness.inject("/src/f", event);
        names.map(|name| {
            let watch = harness.watch(name).id();
            let dropped = out.diagnostics.iter().any(|line| {
                matches!(line, Diagnostic::EventClassDropped { watch: p, .. } if p.id == watch)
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
    let ls = harness.watch("ls").id();
    harness.disk_mut().remove("/src/f.txt");

    let gone = harness.inject("/src/f.txt", FsEvent::Gone(Departure::Removed));

    assert!(
        gone.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventClassDropped {
                watch,
                path: entry,
                event: FsEvent::Gone(Departure::Removed),
            } if watch.id == ls && *entry == path("/src/f.txt")
        )),
        "the listing watch drops the file's departure: {:?}",
        gone.diagnostics,
    );
    assert_eq!(harness.watch("ls").label(), StateLabel::Idle);
}

/// A departure is of the object the slot's watch was placed on: a directory's is a listing's though
/// a read has listed a link at its name since, so a watch whose mask hears listings alone hears it
/// — here through a watch anchored at the directory, whose watch the old directory still holds.
#[test]
fn a_directorys_departure_is_heard_after_a_link_takes_its_name() {
    let mut harness = Harness::new(["/x/sub/"]);
    harness.attach(request("sub", "/x/sub", DEFAULT_EVENTS));
    harness.read("sub");
    harness.disk_mut().remove("/x/sub");
    harness.disk_mut().symlink("/x/sub");
    harness.attach(request("ls", "/x", ClassSet::STRUCTURE));
    harness.read("ls");

    let gone = harness.inject("/x/sub", FsEvent::Gone(Departure::Removed));

    assert_eq!(harness.watch("ls").label(), StateLabel::Batching, "{:?}", gone.diagnostics);
}

/// A directory a watch's scan lists but does not descend into is held by its identity alone, so a
/// change in its listing moves nothing that watch proves: where another watch, anchored there, hears
/// the change, it opens that watch's burst, and the first drops it.
#[test]
fn boundary_dir_structure_drops_for_outer_watch_via_inner_watch() {
    let mut harness = Harness::new(["/x/sub/"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/x", DEFAULT_EVENTS) });
    harness.read("outer");
    harness.attach(request("inner", "/x/sub", DEFAULT_EVENTS));
    harness.read("inner");
    let outer = harness.watch("outer").id();

    harness.disk_mut().create("/x/sub/new");
    let made = harness.inject("/x/sub", FsEvent::Changed(ClassSet::STRUCTURE));

    assert!(
        made.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventOutsideProofObject { watch, path: entry, .. }
                if watch.id == outer && *entry == path("/x/sub"),
        )),
        "the outer watch drops the change: {:?}",
        made.diagnostics,
    );
    assert_eq!(harness.watch("outer").label(), StateLabel::Idle);
    assert_eq!(harness.watch("inner").label(), StateLabel::Batching, "the inner watch's burst");
}

/// `boundary_dir_structure_drops_for_outer_watch_via_inner_watch`, the outer watch's mask hearing
/// no listing: it is the mask that drops the change, for the shape is asked after it.
#[test]
fn a_boundary_dirs_change_drops_by_the_mask_before_the_shape() {
    let mut harness = Harness::new(["/x/sub/"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/x", ClassSet::CONTENT) });
    harness.read("outer");
    harness.attach(request("inner", "/x/sub", DEFAULT_EVENTS));
    harness.read("inner");

    harness.disk_mut().create("/x/sub/new");
    let made = harness.inject("/x/sub", FsEvent::Changed(ClassSet::STRUCTURE)).diagnostics;

    assert!(matches!(made[..], [Diagnostic::EventClassDropped { .. }]), "{made:?}");
}

/// While its command runs a watch says one line of each event: absorbed, where the watch is told
/// it, and dropped, and no more, where its mask holds none of the event's classes or the change is
/// in a boundary. Each drop is heard here by another watch's claim on the slot.
#[test]
fn what_is_dropped_under_a_run_is_not_said_absorbed() {
    let mut harness = Harness::new(["/x/sub/", "/x/f"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/x", DEFAULT_EVENTS) });
    harness.attach(request("mode", "/x/f", ClassSet::METADATA));
    harness.attach(request("inner", "/x/sub", DEFAULT_EVENTS));
    for name in ["outer", "mode", "inner"] {
        harness.read(name);
    }
    harness.disk_mut().write("/x/f", 1);
    harness.inject("/x/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.conclude("outer");

    for (at, classes, tag) in [
        ("/x", ClassSet::STRUCTURE, "event_absorbed_by_run"),
        ("/x/f", ClassSet::METADATA, "event_class_dropped"),
        ("/x/sub", ClassSet::STRUCTURE, "event_outside_proof_object"),
    ] {
        let said = harness.inject(at, FsEvent::Changed(classes)).diagnostics;
        assert_eq!(said.iter().map(|line| line.tag().as_str()).collect::<Vec<_>>(), [tag]);
    }
}

/// A directory a watch's scan lists but does not descend into holds no watch of the watch's: the
/// listing's watch, which reports its coming and going, is all the scan needs, where a file beside
/// it, which the scan reads, is watched under the mask.
#[test]
fn boundary_dir_holds_no_watch() {
    let mut harness = Harness::new(["/x/sub/", "/x/f"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("w", "/x", DEFAULT_EVENTS) });
    harness.read("w");

    assert_eq!(harness.watcher().held(), ["/", "/x", "/x/f"]);
}

/// A Seed whose read finds its anchor gone loses it: the anchor's watch is let go, and the watch
/// waits for its anchor in its directory, whose watch it keeps. Its detach while it waits reaps it
/// at once and lets that directory go.
#[test]
fn seed_vanished_then_detach_lets_every_watch_go() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(request("watch", "/p/a", ClassSet::CONTENT));
    harness.disk_mut().remove("/p/a");

    harness.read("watch");

    let waiting =
        StateAccount::Pending { awaits: "a".into(), under: path("/p"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), waiting);
    assert_eq!(harness.watcher().held(), ["/p"]);
    let watch = harness.watch("watch").reference();
    let detach = harness.detach("watch");

    assert_eq!(detached(&detach), [(watch, DetachReason::Removed, None)]);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// A Seed whose read cannot read its anchor loses it and parks: the anchor's watch is let go, and
/// the parent's, kept, resumes the watch.
#[test]
fn seed_failed_releases_anchor_watch() {
    let mut harness = Harness::new(["/p/a/"]);
    harness.attach(request("watch", "/p/a", ClassSet::CONTENT));

    harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    let parked = StateAccount::Parked { resumes_at: Some(path("/p")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);
    assert_eq!(harness.watcher().held(), ["/p"]);
}

/// A watch at rest that detaches is reaped at once, letting go of every watch it held: its anchor's,
/// its parent's, and each its view held, a directory's and a file's alike.
#[test]
fn idle_detach_reaps_and_lets_every_watch_go() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a.rs"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a.rs", "/src/subdir"]);
    let build = harness.watch("build").reference();

    let detach = harness.detach("build");

    assert_eq!(detached(&detach), [(build, DetachReason::Removed, None)]);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// The read after a run that finds its anchor gone loses it: each watch its view held is let go with
/// the anchor's, and the watch waits for its anchor under `/`. A mask that hears no listing reads
/// the whole tree after every run, whatever the run left.
#[test]
fn rebase_vanished_lets_its_views_watches_go() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a.rs"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.conclude("build");
    harness.end_run("build", EffectOutcome::Ok);
    assert_eq!(harness.watch("build").label(), StateLabel::Rebasing, "the read after the run");
    harness.disk_mut().remove("/src");

    harness.read("build");

    let waiting =
        StateAccount::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("build").state(harness.now()), waiting);
    assert_eq!(harness.watcher().held(), ["/"]);
}

/// Two watches on one anchor, whose claims share each watch of the tree. The first, detached while
/// both read, is reaped at its removal, and leaves each watch held for the second, asked for nothing
/// again; the second's own read, which finds the anchor gone, lets each of the tree's go.
#[test]
fn one_watchs_reap_leaves_the_other_its_watches() {
    let mut harness = Harness::new(["/src/subdir/", "/src/a"]);
    for name in ["P", "Q"] {
        harness.attach(request(name, "/src", ClassSet::CONTENT));
        harness.read(name);
    }
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("P");
    let p = harness.watch("P").reference();
    let asked = harness.watcher().asks().len();

    let removal = harness.detach("P");

    assert_eq!(detached(&removal), [(p, DetachReason::Removed, None)]);
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a", "/src/subdir"], "Q's, each");
    assert_eq!(harness.watcher().asks().len(), asked, "and asked for nothing again");

    harness.disk_mut().remove("/src");
    harness.read("Q");
    let waiting =
        StateAccount::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("Q").state(harness.now()), waiting);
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
    let metadata = harness.watch("metadata").id();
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
            Diagnostic::BoundNotAsRead { watch, .. } if watch.id == metadata,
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

/// An event at an entry is all its watch is told of it: neither a change there nor a departure puts
/// its hold in doubt, so it takes no look down its path, and no line says that a bind found the entry
/// otherwise than read.
#[test]
fn an_event_at_an_entry_is_all_its_watch_is_told() {
    let mut harness = Harness::new(["/w/d/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    let looked = harness.watcher().looks().len();

    harness.disk_mut().create("/w/d/x");
    let changed = harness.inject("/w/d", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.disk_mut().remove("/w/d");
    let gone = harness.inject("/w/d", FsEvent::Gone(Departure::Removed));

    for said in [changed.diagnostics, gone.diagnostics] {
        assert!(said.is_empty(), "{said:?}");
    }
    assert_eq!(harness.watcher().looks().len(), looked, "no look down its path");
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "the events opened its burst");
}

/// A directory's departure, heard at its own watch, unbinds it before what waits there acts: the
/// watch waiting in it gives back its claim, asking no narrowed watch of a name that holds nothing,
/// and the directory's watch is let go with the last claim on it, the anchor's that left.
#[test]
fn a_departed_directory_is_asked_for_no_narrowed_watch() {
    let mut harness = Harness::new(["/q/"]);
    harness.attach(request("q", "/q", ClassSet::CONTENT));
    harness.read("q");
    harness.attach(request("deep", "/q/r/s", NO_EVENTS));
    let widened = ClassSet::CONTENT | ClassSet::STRUCTURE;
    assert_eq!(
        harness.watcher().watched("/q"),
        Some(widened),
        "the waiting watch hears its listing"
    );
    harness.disk_mut().remove("/q");
    let asked = harness.watcher().asks().len();

    harness.inject("/q", FsEvent::Gone(Departure::Removed));

    assert!(harness.watcher().asks()[asked..].is_empty(), "{:?}", harness.watcher().asks());
    assert_eq!(harness.watcher().held(), ["/"], "q's watch let go");
}
