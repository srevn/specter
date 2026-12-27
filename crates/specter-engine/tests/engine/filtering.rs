//! A watch's mask and the kernel watches its claims hold: what each mask watches and hears, by the
//! watch's own claims whoever watches beside it, the departure no mask filters, and each watch let
//! go with the last claim on it — at a detach, a loss or a read.

use super::{chains, detached, path, request};
use specter_core::testkit::{Disk, proven};
use specter_core::{
    ChildEntry, ClassSet, DetachReason, Diagnostic, DirChild, DirMetadata, DirSnapshot,
    EffectOutcome, FsEvent, FsIdentity, ProbeFailure, ProbeOutcome, StateAccount, StateLabel,
    SubtreeScan, WatchRequest, WatcherEvent,
};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, NO_EVENTS};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

/// A mask that hears a file's content watches each file its first read lists, for that alone, all
/// of the mask a file can say, beside the anchor and its parent.
#[test]
fn default_subtree_root_watches_each_file() {
    let mut harness = Harness::new(["/src/file.txt"]);
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    harness.read("build");

    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/file.txt"]);
    assert_eq!(harness.watcher().watched("/src/file.txt"), Some(ClassSet::CONTENT));
}

/// A mask that hears listings alone watches no file, and lets each directory go past the files beside
/// it, which hold no watch to let go: one a read finds gone, then one the view lists to its detach.
#[test]
fn a_structure_only_mask_watches_no_file_and_lets_each_directory_go_past_them() {
    let mut harness = Harness::new(["/src/a/", "/src/b", "/src/c", "/src/d/"]);
    harness.attach(request("ls-only", "/src", ClassSet::STRUCTURE));
    harness.read("ls-only");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a", "/src/d"]);

    harness.edit(|disk| {
        for gone in ["/src/a", "/src/b"] {
            disk.remove(gone);
        }
    });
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
/// both: a chmod at the anchor drives only the watch whose mask holds `metadata`, as below it
/// (`two_watches_on_a_shared_slot_each_hear_their_own_classes`).
#[test]
fn chmod_only_drives_metadata_watch_not_content_watch() {
    let mut harness = Harness::new(["/build.log"]);
    for (name, events) in [("make", ClassSet::CONTENT), ("audit", ClassSet::METADATA)] {
        harness.attach(request(name, "/build.log", events));
        harness.read(name);
    }

    harness.edit(|disk| disk.chmod("/build.log"));

    assert_eq!(harness.watch("make").label(), StateLabel::Idle, "the content watch rests");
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

    harness.edit(|disk| disk.create("/tmp/"));

    let at_tmp =
        StateAccount::Pending { awaits: "build".into(), under: path("/tmp"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), at_tmp);
    assert_eq!(harness.watcher().held(), ["/tmp"]);
    assert_eq!(harness.watcher().watched("/tmp"), Some(ClassSet::STRUCTURE));
}

/// An anchor's departure passes a mask that does not hear it: a `metadata` watch of a directory loses
/// its anchor to its removal all the same. The anchor's watch is let go with each its view held,
/// the view goes and the baseline stays, and the watch waits for its anchor in its directory, whose
/// watch it keeps.
#[test]
fn anchor_departure_bypasses_filter_for_narrow_mask() {
    let mut harness = Harness::new(["/p/watched-dir/file"]);
    harness.attach(request("watch", "/p/watched-dir", ClassSet::METADATA));
    harness.read("watch");
    let found = harness.watch("watch").baseline().clone();
    assert_eq!(harness.watcher().held(), ["/p", "/p/watched-dir", "/p/watched-dir/file"]);

    harness.edit(|disk| disk.remove("/p/watched-dir"));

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
/// watch whose mask holds it.
#[test]
fn two_watches_on_a_shared_slot_each_hear_their_own_classes() {
    let heard = |edit: fn(&mut Disk)| {
        let mut harness = Harness::new(["/src/f"]);
        let names = ["content", "metadata"];
        for (name, events) in names.into_iter().zip([ClassSet::CONTENT, ClassSet::METADATA]) {
            harness.attach(request(name, "/src", events));
            harness.read(name);
        }
        harness.edit(edit);
        names.map(|name| harness.watch(name).label() != StateLabel::Idle)
    };
    let both = heard(|disk| {
        disk.write("/src/f", 1);
        disk.chmod("/src/f");
    });
    assert_eq!(both, [true, true]);
    assert_eq!(heard(|disk| disk.chmod("/src/f")), [false, true]);
    assert_eq!(heard(|disk| disk.write("/src/f", 1)), [true, false]);
}

/// A file's going is none of its attributes': a `metadata` watch hears nothing of one it watches
/// removed, or replaced by an atomic save. One that hears listings too is told by the listing that
/// held the file, and by nothing the file's own watch says.
#[test]
fn a_files_going_is_no_word_to_a_metadata_mask() {
    let edits: [fn(&mut Disk); 2] = [|disk| disk.remove("/s/f"), |disk| disk.replace("/s/f")];
    for edit in edits {
        let mut harness = Harness::new(["/s/f"]);
        let names = ["modes", "both"];
        let masks = [ClassSet::METADATA, ClassSet::STRUCTURE | ClassSet::METADATA];
        for (name, events) in names.into_iter().zip(masks) {
            harness.attach(request(name, "/s", events));
            harness.read(name);
        }
        edit(harness.disk_mut());
        let events = harness.watcher_mut().drain().into_iter();
        let (going, listing): (Vec<_>, Vec<_>) = events
            .partition(|event| matches!(event, WatcherEvent::Fs { event: FsEvent::Gone(_), .. }));
        let mut told = |events| {
            harness.step(Input::WatcherEvents(events));
            names.map(|name| harness.watch(name).label())
        };

        assert_eq!(told(going), [StateLabel::Idle; 2]);
        assert_eq!(told(listing), [StateLabel::Idle, StateLabel::Batching]);
    }
}

/// A watch hears the files it has found, whoever watches beside it: under a `content` mask, which
/// hears no listing, a write to a file made since its read wakes the watch beside it that found the
/// file, and not it. It finds the file at the next read something it does hear asks for, and hears
/// it from then on.
#[test]
fn a_file_another_watch_has_found_is_heard_by_a_watch_once_it_finds_it() {
    let mut harness = Harness::new(["/src/a"]);
    for (name, events) in [("quiet", ClassSet::CONTENT), ("loud", DEFAULT_EVENTS)] {
        harness.attach(request(name, "/src", events));
        harness.read(name);
    }
    harness.edit(|disk| disk.create("/src/new"));
    harness.conclude("loud");
    harness.end_run("loud", EffectOutcome::Ok);

    harness.edit(|disk| disk.write("/src/new", 1));
    assert_eq!(harness.watch("loud").label(), StateLabel::Batching);
    assert_eq!(harness.watch("quiet").label(), StateLabel::Idle, "it has not found `new`");

    harness.edit(|disk| disk.write("/src/a", 1));
    harness.conclude("quiet");
    harness.end_run("quiet", EffectOutcome::Ok);
    harness.read("quiet");
    harness.edit(|disk| disk.write("/src/new", 2));
    assert_eq!(harness.watch("quiet").label(), StateLabel::Batching, "found, and heard");
}

/// An entry a watch lists and claims nothing on tells it nothing where another watch, on that entry,
/// has the kernel say it: a file's going, under a mask that hears listings alone; and a change inside
/// a directory its scan does not read into. What it is to know of either, the listing that holds
/// the entry says.
#[test]
fn an_entry_watched_for_another_alone_tells_a_watch_nothing() {
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let listing = request("w", "/x", ClassSet::STRUCTURE);
    let bounded = WatchRequest { scan: one_level, ..request("w", "/x", DEFAULT_EVENTS) };
    let remove: fn(&mut Disk) = |disk| disk.remove("/x/f");
    let create: fn(&mut Disk) = |disk| disk.create("/x/sub/new");
    for (w, entry, edit) in [(listing, "/x/f", remove), (bounded, "/x/sub", create)] {
        let mut harness = Harness::new(["/x/sub/", "/x/f"]);
        for watch in [w, request("beside", entry, DEFAULT_EVENTS)] {
            let name = watch.name.clone();
            harness.attach(watch);
            harness.read(&name);
        }
        edit(harness.disk_mut());
        // The entry's own word, which comes before its listing's.
        let word = harness.watcher_mut().drain()[0];

        harness.step(Input::WatcherEvents(vec![word]));

        assert_ne!(harness.watch("beside").label(), StateLabel::Idle, "{entry}: told");
        assert_eq!(harness.watch("w").label(), StateLabel::Idle, "{entry}");
    }
}

/// A volume mounted in a watch's tree is listed, and not read into: what a watch in the volume hears,
/// at its top as below it, is no word to the watch outside, though its scan takes the path, or a
/// writer there would hold its run back until its deadline. The mount point's departure is one.
#[test]
fn a_volume_mounted_in_its_tree_tells_a_watch_that_it_left_and_nothing_else() {
    for inside in ["/w/mnt", "/w/mnt/x"] {
        let mut harness = Harness::new(["/w/mnt/x/"]);
        harness.attach(request("inner", inside, DEFAULT_EVENTS));
        harness.read("inner");
        harness.attach(request("outer", "/w", DEFAULT_EVENTS));
        // The stated disk is one device, so the listing says that a volume begins at `mnt`: it is
        // of a directory on another device than `mnt`'s.
        let mnt = harness
            .watcher()
            .bound()
            .find_map(|(_, path, stat)| (path == Path::new("/w/mnt")).then(|| stat.fs_id()))
            .expect("the inner leans on it");
        let outside = DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(2, 1));
        let mount = ChildEntry::Dir(DirChild::Uncovered(mnt));
        let listing = DirSnapshot::new(outside, [("mnt".into(), mount)].into());
        harness.answer("outer", proven(Arc::new(listing)));

        harness.edit(|disk| disk.create(&format!("{inside}/made")));
        assert_eq!(harness.watch("inner").label(), StateLabel::Batching, "{inside}");
        assert_eq!(harness.watch("outer").label(), StateLabel::Idle, "{inside}");

        harness.disk_mut().remove("/w/mnt");
        let drained = harness.watcher_mut().drain();
        let (_listing, departures) = drained.split_last().expect("`/w`'s listing, told last");
        harness.step(Input::WatcherEvents(departures.to_vec()));
        assert_eq!(harness.watch("outer").label(), StateLabel::Batching, "{inside}");
    }
}

/// While its command runs a watch says absorbed what it hears of an event, and no more: the write
/// alone of a file written and given another mode, where it asked for no attributes; and nothing of
/// a mode's change by itself, or of a change inside a directory its scan does not read into. Another
/// watch's claim on the entry has the kernel say each.
#[test]
fn a_watch_says_absorbed_what_it_hears_of_an_event_and_no_more() {
    let mut harness = Harness::new(["/x/sub/", "/x/f"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/x", DEFAULT_EVENTS) });
    harness.attach(request("mode", "/x/f", ClassSet::METADATA));
    harness.attach(request("inner", "/x/sub", DEFAULT_EVENTS));
    for name in ["outer", "mode", "inner"] {
        harness.read(name);
    }
    harness.edit(|disk| disk.write("/x/f", 1));
    harness.conclude("outer");
    let outer = harness.watch("outer").reference();

    let mut said = |edit: fn(&mut Disk)| harness.edit(edit).diagnostics.to_vec();
    let both = said(|disk| {
        disk.write("/x/f", 2);
        disk.chmod("/x/f");
    });
    let event = FsEvent::Changed(ClassSet::CONTENT);
    assert_eq!(both, [Diagnostic::EventAbsorbedByRun { watch: outer, path: path("/x/f"), event }]);
    assert_eq!(said(|disk| disk.chmod("/x/f")), []);
    assert_eq!(said(|disk| disk.create("/x/sub/made")), []);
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
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    harness.read("build");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a.rs", "/src/subdir"]);
    let build = harness.watch("build").reference();

    let detach = harness.detach("build");

    assert_eq!(detached(&detach), [(build, DetachReason::Removed, None)]);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// The read after a run that finds its anchor gone loses it: each watch its view held is let go with
/// the anchor's, one in a directory it holds none on too, and the watch waits for its anchor under
/// `/`. A mask that hears no listing reads the whole tree after every run, whatever the run left.
#[test]
fn rebase_vanished_lets_its_views_watches_go() {
    let mut harness = Harness::new(["/src/subdir/b.rs", "/src/a.rs"]);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    harness.edit(|disk| disk.write("/src/a.rs", 1));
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
        harness.attach(request(name, "/src", DEFAULT_EVENTS));
        harness.read(name);
    }
    harness.edit(|disk| disk.write("/src/a", 1));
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

/// Two watches of one directory, of a `content` and a `metadata` mask, share the watch of a file in
/// it. Removed, and read before its departure is heard, it is let go claim by claim: the content
/// watch's read, which finds it gone, gives back its own claim alone, so the watch is asked for again
/// under the other's mask, and that bind, finding nothing, tells the metadata watch, whose look reads
/// the listing that held it, its own name holding nothing to read, and whose read then lets it go.
#[test]
fn a_shared_file_removed_unheard_is_let_go_claim_by_claim() {
    let mut harness = Harness::new(["/src/gone", "/src/a"]);
    for (name, events) in [("content", ClassSet::CONTENT), ("metadata", ClassSet::METADATA)] {
        harness.attach(request(name, "/src", events));
        harness.read(name);
    }
    let metadata = harness.watch("metadata").id();
    harness.edit(|disk| disk.write("/src/a", 1));
    harness.advance_to_read("content");
    harness.disk_mut().remove("/src/gone");
    let asked = harness.watcher().asks().len();

    let released = harness.read("content");

    assert_eq!(harness.watcher().asks()[asked..], ["/src/gone"], "the narrowed union's ask");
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
    assert_eq!(harness.watcher().watched("/src/gone"), None, "and whose read lets it go");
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
    let [departure, _] = harness.watcher_mut().drain()[..] else {
        panic!("the directory's, then its listing's")
    };

    harness.step(Input::WatcherEvents(vec![departure]));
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

    let changed = harness.edit(|disk| disk.create("/w/d/x"));
    let gone = harness.edit(|disk| disk.remove("/w/d"));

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
    let asked = harness.watcher().asks().len();

    harness.edit(|disk| disk.remove("/q"));

    assert!(harness.watcher().asks()[asked..].is_empty(), "{:?}", harness.watcher().asks());
    assert_eq!(harness.watcher().held(), ["/"], "q's watch let go");
}
