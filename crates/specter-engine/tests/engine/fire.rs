//! A watch's run, over a stated disk: the burst that concludes on a view that differs from its
//! baseline runs the watch's program, waits for each command to end, and reads after the run what
//! it left; one that concludes on its baseline runs nothing.

use super::{chains, detached, path, reads_whole, said, unreadable};
use specter_core::testkit::{single_exec_program, true_program};
use specter_core::{
    ArgPart, ArgTemplate, ClassSet, Departure, DetachReason, Diagnostic, DiagnosticTag,
    EffectCompletion, EffectOutcome, EffectScope, EffectTarget, EntryPath, Failures, FsEvent,
    GlobPattern, LookOutcome, Placeholder, ProbeFailure, ProbeOutcome, ProbeRead, Rename,
    ResourceKind, Sample, ScopeAccount, SpawnSpec, StateAccount, StateLabel, SubtreeScan,
    Termination, WatchParameters, WatchRequest, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request, probe_response,
};
use specter_engine::{Baseline, Input, ProbeOp, ReactionAccount, RunEnd, StepOutput, TreeSnapshot};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// The fixtures' watch `name` on `anchor`, running its program once for each file a change holds.
fn per_file_request(name: &str, anchor: &str) -> WatchRequest {
    let request = request(name, anchor);
    let spawn = SpawnSpec::new(true_program(), EffectScope::PerStableFile);
    WatchRequest { parameters: WatchParameters { spawn, ..request.parameters }, ..request }
}

/// `test` on `/src`, its burst concluded on `a.rs`, made under it, and its run in flight.
fn running() -> Harness {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("test", "/src"));
    harness.read("test");
    harness.edit(|disk| disk.create("/src/a.rs"));
    harness.conclude("test");
    harness
}

/// [`running`]'s run, its command having made the directory `locked`: the read after the run in
/// flight, reading the listing the command wrote.
fn rebasing() -> Harness {
    let mut harness = running();
    harness.edit(|disk| disk.create("/src/locked/"));
    harness.end_run("test", EffectOutcome::Ok);
    harness
}

/// How `name`'s own last run ended, and when.
fn last_run(harness: &Harness, name: &str) -> Option<(Instant, RunEnd)> {
    match harness.watch(name).reaction() {
        ReactionAccount::Spawn { history, .. } => history.last_run,
        other @ ReactionAccount::Mint { .. } => panic!("{name} runs its program: {other:?}"),
    }
}

/// Whether `fired` runs one command, on the file `relative` names under its anchor.
fn runs_file(fired: &StepOutput, relative: &str) -> bool {
    matches!(&fired.effects[..], [effect] if effect.file().is_some_and(|f| f.as_str() == relative))
}

/// A run whose command writes nothing a watch hears ends with its last command, sending no read after
/// it, and leaves its view the baseline: a later event over the same tree concludes on it.
#[test]
fn fire_cycle_terminates_in_one_run_for_idempotent_command() {
    let mut harness = running();
    let awaiting = StateAccount::Awaiting { commands: NonZeroU32::MIN, ended: 0 };
    assert_eq!(harness.watch("test").state(harness.now()), awaiting);

    harness.end_run("test", EffectOutcome::Ok);
    let test = harness.watch("test");
    assert!(!test.is_probing(), "the run left nothing to read");
    assert_eq!(test.label(), StateLabel::Idle);
    let view = test.view().expect("read");
    assert_eq!(test.baseline(), &Baseline::Snapshot(view), "the run's view is its baseline");

    harness.edit(|disk| {
        disk.create("/src/passing");
        disk.remove("/src/passing");
    });
    let again = harness.conclude("test");
    assert!(again.effects.is_empty(), "a view equal to its baseline runs nothing");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle);
}

/// A burst that concludes on a view that differs from its baseline runs its watch's program once
/// over its subtree, unforced: the Effect names the watch, its program and the anchor it runs in, a
/// directory, and carries what its scan leaves out, and no diff its program does not name.
#[test]
fn a_run_carries_its_watch_its_program_and_its_anchor() {
    let mut harness = Harness::new(["/src/"]);
    let left_out = GlobPattern::compile("*.o").expect("a glob");
    let scan = SubtreeScan::builder().exclude(left_out.clone()).build();
    harness.attach(WatchRequest { scan, ..request("test", "/src") });
    harness.read("test");
    harness.edit(|disk| disk.create("/src/a.rs"));

    let fired = harness.conclude("test");

    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    let ReactionAccount::Spawn { parameters, .. } = harness.watch("test").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(&*effect.watch_name, "test");
    assert!(Arc::ptr_eq(&effect.program, parameters.spawn.program()), "the watch's program");
    assert!(!effect.forced, "its window closed short of its deadline");
    assert!(matches!(effect.target, EffectTarget::Subtree { .. }), "{:?}", effect.target);
    assert_eq!((&*effect.anchor_path, effect.anchor_kind), (Path::new("/src"), ResourceKind::Dir));
    assert_eq!(effect.exclude[..], [left_out], "what its scan leaves out");
    assert!(effect.diff().is_none(), "its program names no diff");
}

/// A run whose program names the diff is handed it: what its view holds that its baseline does not,
/// each entry by its place under the anchor.
#[test]
fn a_run_whose_program_names_the_diff_is_handed_it() {
    let mut harness = Harness::new(["/src/"]);
    let request = request("fmt", "/src");
    let program = single_exec_program(
        [ArgTemplate::new([ArgPart::literal("fmt"), ArgPart::Placeholder(Placeholder::Created)])],
        Duration::MAX,
    );
    let spawn = SpawnSpec::new(program, EffectScope::SubtreeRoot);
    harness.attach(WatchRequest {
        parameters: WatchParameters { spawn, ..request.parameters },
        ..request
    });
    harness.read("fmt");
    harness.edit(|disk| disk.create("/src/new.rs"));

    let fired = harness.conclude("fmt");

    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    let diff = effect.diff().expect("its program names the diff");
    let created: Vec<&str> = diff.created.iter().map(|entry| entry.relative.as_str()).collect();
    assert_eq!(created, ["new.rs"]);
}

/// A file anchor's burst reads the file itself: its closing read stats the file, its view stays the
/// file's, and its run's Effect is anchored at the file, its command running over the file itself.
#[test]
fn a_file_anchors_burst_reads_and_runs_on_the_file() {
    let mut harness = Harness::new(["/parentdir/main.rs"]);
    harness.attach(request("build", "/parentdir/main.rs"));
    harness.read("build");
    harness.edit(|disk| disk.write("/parentdir/main.rs", 1));
    harness.advance_to_read("build");
    let file = Path::new("/parentdir/main.rs");
    let request = harness.request("build");
    assert!(matches!(request.read, ProbeRead::AnchorFile), "a file's stat: {request:?}");
    assert_eq!(*request.anchor_path, *file, "of the file itself");

    let fired = harness.read("build");

    assert!(matches!(harness.watch("build").view(), Some(TreeSnapshot::File(_))), "a file's view");
    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    assert_eq!((&*effect.anchor_path, effect.anchor_kind), (file, ResourceKind::File));
    assert_eq!(effect.target_path(), file, "over the file itself");
}

/// A change heard under the tree while its command runs is the run's: said absorbed, it sends no
/// read and leaves the run as it was, and the read after the run takes its entry's chain.
#[test]
fn fire_cycle_absorbs_descendant_event_during_awaiting() {
    let mut harness = running();
    let watch = harness.watch("test").id();
    let awaiting = harness.watch("test").state(harness.now());

    let written = harness.edit(|disk| disk.write("/src/a.rs", 1));
    assert!(
        written.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventAbsorbedByRun { watch: reference, path: entry, event }
                if reference.id == watch
                    && *entry == path("/src/a.rs")
                    && *event == FsEvent::Changed(ClassSet::CONTENT)
        )),
        "the run absorbs the write: {:?}",
        written.diagnostics,
    );
    assert!(!harness.watch("test").is_probing(), "an absorbed change sends no read");
    assert_eq!(harness.watch("test").state(harness.now()), awaiting, "the run as it was");

    harness.end_run("test", EffectOutcome::Ok);
    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the read after the run");
}

/// A run that absorbed nothing and left nothing owed still reads after it what no kernel watch speaks
/// for: a file whose watch the kernel refused, its chain alone, and none of another watch's, where
/// a run whose every entry is watched sends no read
/// (`fire_cycle_terminates_in_one_run_for_idempotent_command`).
#[test]
fn a_run_over_an_entry_no_watch_speaks_for_reads_it_after_the_run() {
    let mut harness = Harness::new(["/src/", "/beside/b.rs"]);
    harness.attach(request("beside", "/beside"));
    harness.refuse_next("/beside/b.rs", PRESSURE);
    harness.read("beside");
    harness.attach(request("test", "/src"));
    harness.read("test");
    harness.edit(|disk| disk.create("/src/a.rs"));
    // The look's commit asks for `a.rs`'s watch, which the kernel refuses.
    harness.refuse_next("/src/a.rs", PRESSURE);
    harness.conclude("test");
    assert_eq!(harness.watcher().watched("/src/a.rs"), None, "no watch speaks for a.rs");

    harness.end_run("test", EffectOutcome::Ok);

    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the read after the run");
}

/// A change said while the read after the run is in flight, the command having ended, is no write
/// of the command's: the burst that read restarts is told it, its window opening where and when the
/// change was said, and rests for its closing read, which reads that change alone. The anchor's watch
/// stands across the restart, asked for nothing again.
#[test]
fn a_change_said_as_the_read_after_a_run_is_out_restarts_a_burst() {
    let ms = Duration::from_millis;
    let mut harness = running();
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    harness.end_run("test", EffectOutcome::Ok);
    assert_eq!(harness.watch("test").state(harness.now()), StateAccount::Rebasing { read_ms: 0 });

    harness.advance(ms(2));
    let said = harness.edit(|disk| disk.write("/src/a.rs", 2));
    assert!(
        !said.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventAbsorbedByRun { .. })),
        "a change after the command's end is not the run's",
    );
    let asked = harness.watcher().asks().len();

    harness.advance(ms(3));
    harness.read("test");
    let StateAccount::Batching { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("the read restarts the burst: {:?}", harness.watch("test").state(harness.now()))
    };
    let opened = WindowAccount {
        quiet_ms: 3,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/src/a.rs")),
    };
    assert_eq!(burst.opened, Some(opened), "opened where and when the change was said");
    assert!(burst.deadline_in_ms > 0, "its deadline armed");
    assert!(!harness.watch("test").is_probing(), "it rests for its closing read");
    assert_eq!(harness.watcher().asks().len(), asked, "the anchor's watch asked for nothing again");
    assert_eq!(harness.watcher().watched("/src"), Some(DEFAULT_EVENTS), "and stands");

    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the closing read");
}

/// An entry gone past the command's end is the next run's, its own departure all that is heard of
/// it as yet: the read after the run lists it no more, and leaves it in the baseline, so the burst
/// that read restarts runs on its going.
#[test]
fn an_entry_gone_while_the_read_after_the_run_is_in_flight_is_run_on() {
    let mut harness = rebasing();
    harness.disk_mut().remove("/src/a.rs");
    let [departure, _] = harness.watcher_mut().drain()[..] else {
        panic!("the file's, then its directory's")
    };
    harness.step(Input::WatcherEvents(vec![departure]));

    harness.read("test");
    let next = harness.conclude("test");

    assert_eq!(next.effects.len(), 1, "{:?}", next.diagnostics);
}

/// A run that left nothing to read restarts at its last completion where what it leaves names
/// anything, with no read: here what the fire's own bind found, `a.rs` written past the read that
/// ran it, whose watch the run's commit asked for again where an overflow had lost word of it. The
/// burst it restarts rests, its window opened at the completion by no one entry, and its closing
/// read reads what was named.
#[test]
fn a_quiet_run_restarts_at_its_completion_on_what_its_own_bind_found() {
    let mut harness = Harness::new(["/src/a.rs"]);
    harness.attach(request("test", "/src"));
    harness.read("test");
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    harness.advance_to_read("test");
    // The overflow sends the closing read again, whole, and leaves `a.rs`'s watch, which views claim
    // alone, to the commit that still shows it.
    harness.overflow();
    let read = harness.disk().probe(harness.request("test"));
    harness.disk_mut().write("/src/a.rs", 2);
    harness.answer("test", read);

    harness.end_run("test", EffectOutcome::Ok);

    assert!(!harness.watch("test").is_probing(), "what was named is the restart's to read");
    let StateAccount::Batching { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("a burst restarts: {:?}", harness.watch("test").state(harness.now()))
    };
    let opened = WindowAccount { quiet_ms: 0, opened_by: WindowTrigger::Event, opened_path: None };
    assert_eq!(burst.opened, Some(opened), "opened at the completion, by no one entry");
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the closing read");
}

/// What another watch's bind finds against the run's view is the run's: another object under a name
/// the run's view holds, bound by another watch as its first read claims it. While the command runs
/// it is absorbed, read after the run at the listing that held it; while that read is in flight it
/// is the run's still, and restarts no burst.
#[test]
fn what_another_watchs_bind_finds_past_the_fire_is_the_runs() {
    let mut harness = running();
    harness.disk_mut().replace("/src/a.rs");
    harness.attach(request("other", "/src"));
    harness.read("other");

    harness.end_run("test", EffectOutcome::Ok);
    assert_eq!(chains(&harness, "test"), [Path::new("/src")], "the read after the run");

    harness.disk_mut().replace("/src/a.rs");
    harness.attach(request("third", "/src"));
    harness.read("third");
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "no burst restarts");
}

/// What such a bind finds in the step of an event, once the run is over, is the next burst's, though
/// the watch is not told the event: under a mask that hears no listing, a directory made at the name
/// of a file its command removed is told to the watch that waits below it alone, whose ask then finds
/// it. The read after the run met no such directory, and the watch runs on it.
#[test]
fn what_an_event_has_another_watch_bind_past_the_run_is_run_on() {
    let mut harness = Harness::new(["/w/a", "/w/b"]);
    harness.attach(WatchRequest { events: ClassSet::CONTENT, ..request("test", "/w") });
    harness.read("test");
    harness.attach(request("below", "/w/b/f"));
    harness.edit(|disk| disk.write("/w/a", 1));
    harness.conclude("test");
    harness.edit(|disk| disk.remove("/w/b"));
    harness.end_run("test", EffectOutcome::Ok);
    let read = harness.disk().probe(harness.request("test"));

    harness.edit(|disk| disk.create("/w/b/"));
    harness.answer("test", read);

    let next = harness.conclude("test");
    assert_eq!(next.effects.len(), 1, "{:?}", next.diagnostics);
}

/// A file removed once the run is over, whose name another watch's ask finds empty before the kernel
/// says the file left: the ask's finding is the run's, for no event led to it, and the kernel's word
/// after it the next burst's, said of a slot that has departed already.
#[test]
fn a_departure_an_ask_found_first_past_the_run_is_run_on() {
    let mut harness = rebasing();
    harness.attach(WatchRequest { events: ClassSet::METADATA, ..request("mode", "/src") });
    harness.read("mode");
    harness.disk_mut().remove("/src/a.rs");
    let asked = harness.watcher().asks().len();
    harness.detach("mode");
    let asks = harness.watcher().asks()[asked..].to_vec();
    assert!(asks.contains(&Path::new("/src/a.rs")), "the narrowed union's ask: {asks:?}");
    let [departure, _] = harness.watcher_mut().drain()[..] else {
        panic!("the file's, then its directory's")
    };

    harness.step(Input::WatcherEvents(vec![departure]));
    harness.read("test");

    let next = harness.conclude("test");
    assert_eq!(next.effects.len(), 1, "{:?}", next.diagnostics);
}

/// A command moves its own directory off its name, makes another there and removes the one it moved.
/// The kernel says that one's second going, by the watch that went with it, once the command has
/// ended: it left the name before, so it says nothing of what the name holds, which is the read's
/// after the run to say. Looked for at that word, the directory the command made would be held anew,
/// and the command run on its own work.
#[test]
fn an_object_that_left_the_anchors_name_says_nothing_of_it_as_it_goes_again() {
    let mut harness = running();
    harness.edit(|disk| disk.rename("/src", "/old"));
    for made in ["/src/", "/src/out"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().remove("/old");
    harness.end_run("test", EffectOutcome::Ok);
    let looked = harness.watcher().looks().len();

    harness.drain();

    assert_eq!(harness.watcher().looks().len(), looked, "no look down its path");
    assert_eq!(harness.watch("test").label(), StateLabel::Rebasing, "the read after the run");
    let read = harness.read("test");
    assert!(read.effects.is_empty(), "{:?}", read.diagnostics);
    // `a.rs` went with the directory that was moved, a change of its own.
    let next = harness.conclude("test");
    assert!(next.effects.is_empty(), "{:?}", next.diagnostics);
}

/// Another directory at the anchor's name, which another watch's ask finds as the read after the
/// run is in flight and no event led to, is whose that read says. Where it too met the new one the
/// run may have made it, and the watch rests on what was read: held anew, it would run its command
/// on that command's own work. Where it met the last one, another took the name since the run was
/// over: the watch holds that one once the read has answered, and runs on it.
#[test]
fn an_anchor_another_watch_finds_replaced_past_the_run_is_whose_the_read_after_it_says() {
    for read_before in [false, true] {
        let mut harness = rebasing();
        let last = harness.disk().probe(harness.request("test"));
        harness.disk_mut().rename("/src", "/old");
        harness.disk_mut().create("/src/");
        let rebase = harness.request("test").correlation;

        harness.attach(request("other", "/src"));

        assert_eq!(harness.request("test").correlation, rebase, "the read after the run is kept");
        if read_before {
            harness.answer("test", last);
            assert_eq!(harness.watch("test").label(), StateLabel::Verifying, "held anew");
            let next = harness.conclude("test");
            assert_eq!(next.effects.len(), 1, "{:?}", next.diagnostics);
        } else {
            harness.read("test");
            let rested = harness.watch("test");
            assert_eq!(rested.label(), StateLabel::Idle);
            let view = rested.view().expect("read");
            assert_eq!(rested.baseline(), &Baseline::Snapshot(view), "folded");
        }
    }
}

/// An event once the run is over that leads to another anchor makes it the next burst's, wherever
/// the kernel says it: at the directory the watch stands on, or two names above the anchor to an
/// outer watch alone, whose asks are then all the inner one is told. It is held in that step and
/// run on.
#[test]
fn an_anchor_an_event_finds_replaced_past_the_run_is_run_on() {
    for left in ["/a/b", "/a"] {
        let mut harness = Harness::new(["/a/b/w/"]);
        for (name, anchor) in [("test", "/a/b/w"), ("outer", "/a")] {
            harness.attach(request(name, anchor));
            harness.read(name);
        }
        harness.edit(|disk| disk.create("/a/b/w/a.rs"));
        harness.conclude("test");
        harness.edit(|disk| disk.create("/a/b/w/out"));
        harness.end_run("test", EffectOutcome::Ok);
        assert_eq!(harness.watch("test").label(), StateLabel::Rebasing, "fixture");

        harness.edit(|disk| {
            disk.rename(left, "/old");
            for made in ["/a/", "/a/b/", "/a/b/w/"] {
                if made.trim_end_matches('/').starts_with(left) {
                    disk.create(made);
                }
            }
        });

        assert_eq!(harness.watch("test").label(), StateLabel::Verifying, "{left}: held anew");
        let again = harness.conclude("test");
        assert_eq!(again.effects.len(), 1, "{left}: {:?}", again.diagnostics);
    }
}

/// The anchor's removal while its command runs is the run's: the burst waits for its run, whose
/// completion sends the read after it, and that read, finding nothing at the anchor, loses it: the
/// watch waits for it under `/`, and keeps the baseline the run's end left.
#[test]
fn fire_cycle_anchor_gone_while_its_command_runs_is_lost_at_its_rebase() {
    let mut harness = running();
    let watch = harness.watch("test").id();
    let view = harness.watch("test").view().expect("read");

    let departed = harness.edit(|disk| disk.remove("/src"));
    assert!(
        departed.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventAbsorbedByRun { watch: reference, path: entry, event }
                if reference.id == watch
                    && *entry == path("/src")
                    && *event == FsEvent::Gone(Departure::Removed)
        )),
        "the departure is the run's: {:?}",
        departed.diagnostics,
    );
    assert_eq!(harness.watch("test").label(), StateLabel::Awaiting);

    harness.end_run("test", EffectOutcome::Ok);
    harness.read("test");
    let lost = harness.watch("test");
    let waiting =
        StateAccount::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(lost.state(harness.now()), waiting);
    assert_eq!(lost.baseline(), &Baseline::Snapshot(view), "the run's view, kept across the loss");
}

/// An anchor replaced while its command runs is the run's, and is watched from the step the last
/// one left in. Once the read after the run has answered, its watch is asked for again: where that
/// read took the directory the name holds the watch rests, the directory above asked for too, for
/// the read found another than the last; and where it lacked a resource the watch holds that
/// directory anew, and reads it at once.
#[test]
fn an_anchor_its_command_replaced_is_watched_at_once_and_held_anew_where_no_read_took_it() {
    let read: fn(&mut Harness) = |harness| {
        harness.read("test");
    };
    let lack: fn(&mut Harness) = |harness| {
        harness.answer("test", ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }));
    };
    for (answer, asks, after) in
        [(read, &["/", "/src"][..], StateLabel::Idle), (lack, &["/src"], StateLabel::Verifying)]
    {
        let mut harness = running();
        let asked = harness.watcher().asks().len();
        harness.edit(|disk| {
            disk.rename("/src", "/old");
            disk.create("/src/");
        });
        assert_eq!(harness.watcher().asks()[asked..], ["/src"], "as the last one leaves");
        assert_eq!(harness.watch("test").label(), StateLabel::Awaiting);
        harness.end_run("test", EffectOutcome::Ok);
        let asked = harness.watcher().asks().len();

        answer(&mut harness);

        assert_eq!(harness.watcher().asks()[asked..], *asks, "once its read has answered");
        assert_eq!(harness.watch("test").label(), after);
    }
}

/// A command that puts a directory at the name of the file its watch is on: the read after the run,
/// a file's stat, finds no file, and the watch holds the directory, on which its anchor's watch has
/// stood since the command made it, and reads it whole at once.
#[test]
fn a_directory_its_command_put_at_its_files_name_is_held_as_one_after_the_run() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("test", "/w/f"));
    harness.read("test");
    harness.edit(|disk| disk.write("/w/f", 1));
    harness.conclude("test");
    harness.edit(|disk| {
        disk.remove("/w/f");
        disk.create("/w/f/");
    });
    harness.end_run("test", EffectOutcome::Ok);

    let read = harness.read("test");

    let vanished = Diagnostic::ProbeVanished { watch: harness.watch("test").reference() };
    assert_eq!(read.diagnostics[..], [vanished]);
    assert!(reads_whole(&harness, "test"), "{:?}", harness.request("test"));
}

/// A look down a watch's path denied while its command runs is the run's, and says nothing of what
/// the name holds: `/p` swapped for a directory of its own `w`, the watch keeps its anchor, and once
/// the read after the run has answered asks for its watch again, which stood on the `w` that left,
/// after that of the `/p` it stands on.
#[test]
fn a_look_denied_while_the_command_runs_is_taken_again_at_the_runs_end() {
    let mut harness = Harness::new(["/p/w/a"]);
    harness.attach(request("test", "/p/w"));
    harness.read("test");
    harness.edit(|disk| disk.write("/p/w/a", 1));
    harness.conclude("test");
    let denied = LookOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    harness.watcher_mut().find_next("/p/w", denied);
    let swapped = harness.edit(|disk| {
        disk.rename("/p", "/old");
        for made in ["/p/", "/p/w/"] {
            disk.create(made);
        }
    });
    assert_eq!(said(&swapped), [""; 0], "{:?}", swapped.diagnostics);
    assert_eq!(harness.watch("test").label(), StateLabel::Awaiting, "it keeps its anchor");
    harness.end_run("test", EffectOutcome::Ok);
    let asked = harness.watcher().asks().len();

    let read = harness.read("test");

    assert_eq!(harness.watcher().asks()[asked..], ["/p", "/p/w"]);
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "{:?}", read.diagnostics);
}

/// The anchor's removal while the read after its run is in flight cancels that read and loses the
/// anchor at once: the watch waits for it under `/`, and the cancelled read's late answer is stale.
#[test]
fn fire_cycle_anchor_loss_during_rebasing_cancels_probe() {
    let mut harness = running();
    // The command writes `a.rs`, so its completion sends the read after it.
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    harness.end_run("test", EffectOutcome::Ok);
    let rebase = harness.request("test").clone();

    harness.edit(|disk| disk.remove("/src"));
    let waiting =
        StateAccount::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("test").state(harness.now()), waiting);

    let stale = harness.step(probe_response(&rebase, harness.disk().probe(&rebase)));
    let line =
        Diagnostic::StaleProbeResponse { owner: rebase.owner, correlation: rebase.correlation };
    assert!(stale.diagnostics.contains(&line), "{:?}", stale.diagnostics);
    assert_eq!(harness.watch("test").state(harness.now()), waiting);
}

/// The anchor replaced while the read after its run is in flight is no write of the command's: the
/// watch holds the one that took its name in that step, and reads it whole in place of that read,
/// whose late answer is stale. It runs on what the new one holds since the run's input.
#[test]
fn an_anchor_replaced_while_the_read_after_its_run_is_in_flight_is_held_and_run_on() {
    let mut harness = rebasing();
    let rebase = harness.request("test").clone();

    harness.edit(|disk| {
        disk.rename("/src", "/old");
        disk.create("/src/");
    });

    let StateAccount::Verifying { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("it reads: {:?}", harness.watch("test").state(harness.now()))
    };
    let opened = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/src")),
    };
    assert_eq!(burst.opened, Some(opened));
    let stale = harness.step(probe_response(&rebase, harness.disk().probe(&rebase)));
    let line =
        Diagnostic::StaleProbeResponse { owner: rebase.owner, correlation: rebase.correlation };
    assert_eq!(stale.diagnostics[..], [line]);
    let again = harness.conclude("test");
    assert_eq!(again.effects.len(), 1, "a.rs gone with the last one: {:?}", again.diagnostics);
}

/// An overflow while the command runs is the run's: the run absorbs the whole subtree, so the read
/// after it reads the whole subtree, and the burst ends on that read, nothing more owed.
#[test]
fn an_overflow_while_the_command_runs_is_the_runs() {
    let mut harness = running();
    let awaiting = harness.watch("test").state(harness.now());

    harness.overflow();

    assert_eq!(harness.watch("test").state(harness.now()), awaiting, "the run as it was");
    harness.end_run("test", EffectOutcome::Ok);
    assert!(reads_whole(&harness, "test"), "the read after the run: {:?}", harness.request("test"));
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "owing nothing more");
}

/// An overflow while the read after the run is in flight keeps that read, which may have read before
/// the loss, so its answer moves the baseline over nothing: the burst it restarts reads the whole
/// subtree, and runs on what was written unheard.
#[test]
fn an_overflow_while_the_read_after_the_run_is_in_flight_keeps_it() {
    let mut harness = rebasing();
    let rebase = harness.request("test").correlation;
    harness.disk_mut().write("/src/a.rs", 1);

    harness.overflow();

    assert_eq!(harness.request("test").correlation, rebase, "the read in flight kept");
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Batching, "a burst restarts");
    harness.advance_to_read("test");
    assert!(reads_whole(&harness, "test"), "its closing read: {:?}", harness.request("test"));
    let next = harness.read("test");
    assert_eq!(next.effects.len(), 1, "{:?}", next.diagnostics);
}

/// A watch whose anchor refuses its kernel watch while its command runs, as an overflow asks for it
/// again, awaits its run to the end: the refusal is said of the slot as it is met, a change beside
/// it runs nothing, and the run's end is said as any is. Refused still once the read after the run
/// has answered, the watch gives its anchor up and parks, each said once. Back over a tree that stood
/// still, it runs what a failed command was handed, and nothing after one that ended well.
#[test]
fn an_anchor_refused_while_its_command_runs_parks_its_watch_at_the_runs_end() {
    let failed = EffectOutcome::Failed(Termination::Exit { code: 1 });
    for (outcome, runs) in [(EffectOutcome::Ok, 0), (failed, 1)] {
        let mut harness = Harness::new(["/var/w/big.bin"]);
        harness.attach(request("test", "/var/w"));
        harness.read("test");
        harness.edit(|disk| disk.write("/var/w/big.bin", 2));
        harness.conclude("test");
        let awaiting = harness.watch("test").state(harness.now());

        harness.watcher_mut().refuse("/var/w", PRESSURE);
        let refused = harness.overflow();
        let beside = harness.edit(|disk| disk.create("/var/beside"));
        assert_eq!(said(&refused), ["kernel_watch_refused"], "{:?}", refused.diagnostics);
        assert_eq!(said(&beside), [""; 0], "{:?}", beside.diagnostics);
        assert_eq!(harness.watch("test").state(harness.now()), awaiting, "the run as it was");
        let ended = harness.end_run("test", outcome);
        let failures =
            ended.diagnostics.iter().filter(|line| line.tag() == DiagnosticTag::RunFailed);
        assert_eq!(failures.count(), runs, "{:?}", ended.diagnostics);

        let read = harness.read("test");

        assert_eq!(said(&read), ["watch_claim_purged", "watch_parked"], "{:?}", read.diagnostics);
        assert_eq!(harness.watch("test").label(), StateLabel::Parked);
        harness.watcher_mut().accept("/var/w");
        harness.edit(|disk| disk.remove("/var/beside"));
        let back = harness.conclude("test");
        assert_eq!(back.effects.len(), runs, "{:?}", back.diagnostics);
    }
}

/// An anchor its run leaves unheard ran once: one refused its kernel watch while the command ran,
/// its directory refused too or not, and one gone and back by the command's end. A change at the
/// directory its watch stands on, heard while the read after the run is in flight, says nothing that
/// read does not: the anchor is asked for once it has answered, and is on the tree it read, the
/// command's own writes in it. No line is said of the watch, which gave up nothing.
#[test]
fn an_anchor_its_run_leaves_unheard_is_asked_for_once_the_read_after_it_answers() {
    // Each loses word of the anchor, and hands back an entry to make in the directory its watch then
    // stands on.
    let unheard: [fn(&mut Harness) -> &'static str; 3] = [
        |harness| {
            harness.refuse_next("/var/w", PRESSURE);
            harness.overflow();
            "/var/beside"
        },
        |harness| {
            harness.refuse_next("/var/w", PRESSURE);
            harness.watcher_mut().refuse("/var", PRESSURE);
            harness.overflow();
            "/beside"
        },
        |harness| {
            harness.edit(|disk| disk.remove("/var/w"));
            harness.disk_mut().create("/var/w/");
            harness.disk_mut().create("/var/w/out");
            "/var/beside"
        },
    ];
    for lose_word in unheard {
        let mut harness = Harness::new(["/var/w/big.bin"]);
        harness.attach(request("test", "/var/w"));
        harness.read("test");
        harness.edit(|disk| disk.write("/var/w/big.bin", 2));
        harness.conclude("test");
        harness.disk_mut().create("/var/w/out");
        let beside = lose_word(&mut harness);
        harness.end_run("test", EffectOutcome::Ok);
        let asked = harness.watcher().asks().len();

        harness.edit(|disk| disk.create(beside));
        assert_eq!(harness.watcher().asks().len(), asked, "{beside}: nothing asked for yet");
        let read = harness.read("test");

        assert!(harness.watcher().asks()[asked..].contains(&Path::new("/var/w")));
        assert_eq!(harness.watch("test").label(), StateLabel::Idle, "{beside}");
        assert_eq!(said(&read), [""; 0], "{beside}: {:?}", read.diagnostics);
    }
}

/// A watch's first read is its baseline: its Seed concludes on it and runs nothing, whatever the
/// tree holds, and waits for no run.
#[test]
fn fire_cycle_fresh_seed_skips_awaiting() {
    let mut harness = Harness::new(["/src/a.rs"]);
    harness.attach(request("test", "/src"));
    assert!(harness.watch("test").is_probing(), "a Seed reads at its birth");

    let seeded = harness.read("test");
    assert!(seeded.effects.is_empty(), "a first read runs nothing");
    assert_eq!(
        harness.watch("test").state(harness.now()),
        StateAccount::Idle { left_unread: None }
    );
    let ReactionAccount::Spawn { history, .. } = harness.watch("test").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 0);
}

/// A per-file run of two files is one line counting both, as the watch's own count does, and counts
/// their completions alike, a failure first, then ends at its last: the watch keeps how its run ended
/// there — two commands, one failed, as it ended — and says the failure there, and nothing at the
/// first.
#[test]
fn fire_cycle_mixed_ok_failed_decrements_uniformly() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");
    harness.edit(|disk| {
        for file in ["/src/a.txt", "/src/b.txt"] {
            disk.create(file);
        }
    });
    let fired = harness.conclude("fmt");
    let [effect_a, effect_b] = &fired.effects[..] else {
        panic!("an Effect a file: {:?}", fired.effects)
    };
    let counted = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { count, .. } => Some(count.get()),
        _ => None,
    });
    assert_eq!(counted, Some(2), "the run's line counts both files");
    let ReactionAccount::Spawn { history, .. } = harness.watch("fmt").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 2, "and so does the watch");
    let commands = NonZeroU32::new(2).expect("two files");
    let awaiting = |ended| StateAccount::Awaiting { commands, ended };
    assert_eq!(harness.watch("fmt").state(harness.now()), awaiting(0));

    let exited = Termination::Exit { code: 1 };
    let failed = EffectOutcome::Failed(exited);
    let first = harness.step(Input::EffectComplete(EffectCompletion::new(effect_a, failed)));
    assert!(
        first.diagnostics.is_empty(),
        "nothing is said before the end: {:?}",
        first.diagnostics
    );
    assert_eq!(harness.watch("fmt").state(harness.now()), awaiting(1));
    assert_eq!(last_run(&harness, "fmt"), None, "a run ends at its last completion");

    harness.advance(Duration::from_millis(10));
    let last =
        harness.step(Input::EffectComplete(EffectCompletion::new(effect_b, EffectOutcome::Ok)));
    let failures = Failures { count: NonZeroU32::MIN, last: exited };
    let end = RunEnd { commands, failures: Some(failures) };
    assert_eq!(last_run(&harness, "fmt"), Some((harness.now(), end)));
    let lines: Vec<&Diagnostic> = last
        .diagnostics
        .iter()
        .filter(|line| matches!(line, Diagnostic::RunFailed { .. }))
        .collect();
    let fmt = harness.watch("fmt").reference();
    let line = Diagnostic::RunFailed { watch: fmt, commands, failures };
    assert_eq!(lines, [&line], "one line for the run, whose last command exited Ok");
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle, "the run ends at its last");
}

/// A per-file run of files created, written and renamed at once: `z`, `d/b` and `d.txt` made, `m`
/// written and `old` renamed to `a`. The fire hands its files in their paths' order, `d/b` before
/// `d.txt`, and numbers them in it.
#[test]
fn a_per_file_run_of_files_created_written_and_renamed() {
    let mut harness = Harness::new(["/src/d/", "/src/m", "/src/old"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");
    harness.edit(|disk| {
        disk.create("/src/z");
        disk.create("/src/d/b");
        disk.create("/src/d.txt");
        disk.write("/src/m", 1);
        disk.rename("/src/old", "/src/a");
    });

    let fired = harness.conclude("fmt");

    let files: Vec<(Option<&str>, u64)> = fired
        .effects
        .iter()
        .map(|effect| (effect.file().map(EntryPath::as_str), effect.correlation.as_u64()))
        .collect();
    assert_eq!(
        files,
        [(Some("a"), 1), (Some("d/b"), 2), (Some("d.txt"), 3), (Some("m"), 4), (Some("z"), 5)]
    );
}

/// A watch detached while its command runs is gone at its removal, each kernel watch its tree held
/// let go, and the run it started is kept, said running at the removal and counted at work while it
/// is out: its last completion says the run's end under the detached watch's name, then that nothing
/// of it is left, where a watch's burst would read after its run what the command wrote.
#[test]
fn fire_cycle_detach_during_awaiting_reaps_at_its_last_completion() {
    let mut harness = running();
    let test = harness.watch("test").reference();

    let removal = harness.detach("test");
    assert_eq!(detached(&removal), [(test.clone(), DetachReason::Removed, Some(NonZeroU32::MIN))]);
    assert!(harness.engine().watch("test").is_none(), "detached");
    assert!(harness.watcher().held().is_empty(), "its tree let go: {:?}", harness.watcher().held());
    assert_eq!(harness.engine().active_count(), 1, "its run is at work");

    let stopped = EffectOutcome::Failed(Termination::Stopped);
    let reaped = harness.end_run("test", stopped);
    let ends: Vec<&Diagnostic> = reaped
        .diagnostics
        .iter()
        .filter(|line| {
            matches!(line, Diagnostic::RunFailed { .. } | Diagnostic::WatchReaped { .. })
        })
        .collect();
    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Stopped };
    assert_eq!(
        ends,
        [
            &Diagnostic::RunFailed { watch: test.clone(), commands: NonZeroU32::MIN, failures },
            &Diagnostic::WatchReaped { watch: test },
        ],
        "the run's line names the watch the registry no longer holds, before the reap",
    );
    assert_eq!(harness.engine().active_count(), 0, "reaped at the run's end");
}

/// A watch detached while the read after its run is in flight is gone at its removal, that read
/// cancelled: nothing of it is at work, and nothing of it is due.
#[test]
fn fire_cycle_detach_during_rebasing_reaps_at_once() {
    let mut harness = rebasing();
    let watch = harness.watch("test").id();
    let test = harness.watch("test").reference();

    let removal = harness.detach("test");

    assert_eq!(detached(&removal), [(test, DetachReason::Removed, None)]);
    let cancel = removal.probe_ops.get(&watch);
    assert!(matches!(cancel, Some(ProbeOp::Cancel { .. })), "its read is cancelled: {cancel:?}");
    assert_eq!(harness.engine().active_count(), 0);

    harness.advance(Duration::from_hours(1));
    assert_eq!(harness.engine().active_count(), 0, "an hour on, nothing woke it");
}

/// A read after the run that could not read what it was sent for names the directory it could not,
/// once, commits nothing and is not read again: the view stays the tree the run was decided on, the
/// baseline where the run's end left it, and the watch rests, leaving what its run absorbed, the
/// listing the command wrote, to the next change's burst, whose closing read reads it.
#[test]
fn an_unread_rebase_names_its_directory_commits_nothing_and_leaves_what_its_run_absorbed() {
    let mut harness = rebasing();
    let (view, baseline) = (harness.watch("test").view(), harness.watch("test").baseline().clone());
    harness.disk_mut().close("/src/locked");

    let unread = harness.read("test");

    assert_eq!(unreadable(&unread), [path("/src/locked")], "named once");
    let test = harness.watch("test");
    assert_eq!(test.view(), view, "nothing committed");
    assert_eq!(test.baseline(), &baseline, "the baseline where the run's end left it");
    let left = ScopeAccount::Paths(Sample { count: 1, first: vec![path("/src")] });
    assert_eq!(test.state(harness.now()), StateAccount::Idle { left_unread: Some(left) });
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// A read after the run that could not read ends as one that read does where a change was said while
/// it read: a burst restarts, told what was said, and what the run absorbed is owed. No event will
/// say what is owed, so its window opens as it starts, by a surprise at no one entry, and not where
/// and when the change was said.
#[test]
fn an_unread_rebase_told_something_restarts_a_burst_over_what_its_run_absorbed() {
    let mut harness = rebasing();
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    harness.advance(Duration::from_millis(3));
    harness.disk_mut().close("/src/locked");

    let unread = harness.read("test");

    assert_eq!(unreadable(&unread), [path("/src/locked")]);
    let StateAccount::Batching { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("a burst restarts: {:?}", harness.watch("test").state(harness.now()))
    };
    let opened =
        WindowAccount { quiet_ms: 0, opened_by: WindowTrigger::Surprise, opened_path: None };
    assert_eq!(burst.opened, Some(opened));
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// A read after the run that lacked a resource is one that could not read: the want said once, and
/// what its run absorbed owed still, for the burst that follows to read.
#[test]
fn a_rebase_that_lacked_a_resource_leaves_what_its_run_absorbed() {
    let mut harness = rebasing();
    harness.edit(|disk| disk.write("/src/a.rs", 1));
    let failure = ProbeFailure::Pressure { errno: 24 };

    let failed = harness.answer("test", ProbeOutcome::Failed(failure));

    let said = Diagnostic::ProbeFailed { watch: harness.watch("test").reference(), failure };
    assert_eq!(failed.diagnostics.iter().filter(|line| **line == said).count(), 1, "said once");
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// The deadline a burst armed before its run falls due while the run's command still runs: the run
/// waits on, and no read is sent.
#[test]
fn fire_cycle_burst_deadline_during_awaiting_dropped_silently() {
    let mut harness = running();
    let awaiting = StateAccount::Awaiting { commands: NonZeroU32::MIN, ended: 0 };

    harness.advance(MAX_SETTLE * 2);

    assert_eq!(harness.watch("test").state(harness.now()), awaiting);
    assert!(!harness.watch("test").is_probing(), "the deadline past the fire sends no read");
}

/// A change made by another hand while the command runs is absorbed by the run: the read after the
/// run takes it into the baseline, and it runs no command of its own, a stated loss of fidelity.
#[test]
fn fire_cycle_concurrent_user_edit_during_awaiting_folds_into_baseline() {
    let mut harness = running();

    harness.edit(|disk| disk.create("/src/user_edit.txt"));
    harness.end_run("test", EffectOutcome::Ok);
    let rebased = harness.read("test");

    assert!(rebased.effects.is_empty(), "the edit runs no command of its own");
    let test = harness.watch("test");
    assert_eq!(test.label(), StateLabel::Idle);
    let Baseline::Snapshot(TreeSnapshot::Dir(listing)) = test.baseline() else {
        panic!("a listing: {:?}", test.baseline())
    };
    assert!(listing.entries().contains_key("user_edit.txt"), "the baseline holds the edit");
}

/// A command that writes into the tree it watches leaves the tree the read after its run takes as
/// its baseline: a later event over that tree concludes on the baseline without a second run, and
/// is counted suppressed.
#[test]
fn fire_cycle_standard_post_rebase_phantom_does_not_refire_for_non_idempotent_command() {
    let mut harness = running();
    let suppressed = |harness: &Harness| match harness.watch("test").reaction() {
        ReactionAccount::Spawn { suppressed_count, .. } => suppressed_count,
        other @ ReactionAccount::Mint { .. } => panic!("a watch runs its program: {other:?}"),
    };
    assert_eq!(suppressed(&harness), 0, "the first read's pin: nothing asked it for quiet");

    harness.edit(|disk| disk.create("/src/post.rs"));
    harness.end_run("test", EffectOutcome::Ok);
    harness.read("test");
    let test = harness.watch("test");
    assert_eq!(test.label(), StateLabel::Idle);
    let Some(TreeSnapshot::Dir(listing)) = test.view() else {
        panic!("a listing: {:?}", test.view())
    };
    assert!(listing.entries().contains_key("post.rs"), "the read after the run took the write");
    let view = TreeSnapshot::Dir(listing);
    assert_eq!(test.baseline(), &Baseline::Snapshot(view), "and is the baseline");

    harness.edit(|disk| {
        disk.create("/src/passing");
        disk.remove("/src/passing");
    });
    let phantom = harness.conclude("test");
    assert!(phantom.effects.is_empty(), "the tree the run left runs nothing again");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle);
    assert_eq!(
        suppressed(&harness),
        1,
        "a burst an event woke, settled on the baseline, is counted"
    );
}

/// A per-file watch whose change holds no file — a deletion — runs nothing, and its view is the
/// baseline the next change is measured against.
#[test]
fn fire_cycle_per_file_change_holding_no_file_pins_its_view() {
    let mut harness = Harness::new(["/src/x"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.edit(|disk| disk.remove("/src/x"));
    let concluded = harness.conclude("fmt");

    assert!(concluded.effects.is_empty(), "a deletion hands a per-file watch no file");
    let fmt = harness.watch("fmt");
    let Some(TreeSnapshot::Dir(listing)) = fmt.view() else {
        panic!("a listing: {:?}", fmt.view())
    };
    assert!(listing.entries().is_empty(), "x gone");
    let view = TreeSnapshot::Dir(listing);
    assert_eq!(fmt.baseline(), &Baseline::Snapshot(view), "the view is the baseline");
}

/// A per-file watch runs on the files and the symlinks a change holds alone, a symlink targeting a
/// file in practice: a directory and a FIFO the change makes run nothing.
#[test]
fn a_per_file_run_is_handed_files_and_symlinks_alone() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.edit(|disk| {
        disk.symlink("/src/link");
        disk.create("/src/main.rs");
        disk.create("/src/newdir/");
        disk.fifo("/src/pipe");
    });
    let fired = harness.conclude("fmt");

    let files: Vec<Option<&str>> =
        fired.effects.iter().map(|effect| effect.file().map(EntryPath::as_str)).collect();
    assert_eq!(files, [Some("link"), Some("main.rs")], "newdir and pipe run nothing");
}

/// A file renamed inside the tree reaches the diff as renamed alone, neither created nor modified:
/// a per-file watch runs it once, under its new name.
#[test]
fn a_file_renamed_into_place_runs_once_under_its_new_name() {
    let mut harness = Harness::new(["/src/a.rs.tmp"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.edit(|disk| disk.rename("/src/a.rs.tmp", "/src/a.rs"));
    let fired = harness.conclude("fmt");

    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    assert_eq!(effect.file().map(EntryPath::as_str), Some("a.rs"));
    let diff = effect.diff().expect("a per-file run carries its diff");
    let [Rename { from, to }] = &diff.renamed[..] else { panic!("one rename: {diff:?}") };
    assert_eq!((from.relative.as_str(), to.relative.as_str()), ("a.rs.tmp", "a.rs"));
    assert!(
        diff.created.is_empty() && diff.deleted.is_empty() && diff.modified.is_empty(),
        "renamed alone: {diff:?}"
    );
}

/// The per-file mirror of the phantom: a formatter that rewrites its file in place — the same object,
/// another size — leaves the file the read after its run takes into the baseline, so its last write,
/// told after that read, finds the file as the baseline holds it and runs nothing.
#[test]
fn fire_cycle_per_file_suppresses_post_rebase_phantom_for_non_idempotent_format() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");
    harness.edit(|disk| disk.create("/src/foo.rs"));
    let fired = harness.conclude("fmt");
    assert!(runs_file(&fired, "foo.rs"), "the new file runs");

    harness.edit(|disk| disk.write("/src/foo.rs", 1));
    harness.disk_mut().write("/src/foo.rs", 2);
    harness.end_run("fmt", EffectOutcome::Ok);
    harness.read("fmt");
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle);

    harness.drain();
    let phantom = harness.conclude("fmt");
    assert!(phantom.effects.is_empty(), "the file as the baseline holds it runs nothing");
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle);
}

/// A per-file watch's Effect fires where its file is in the diff, and again on a later real change
/// to that file, deduped by nothing but the diff: here a rewrite in place that keeps its size, told
/// by its stamp's mtime alone. A gate keyed on the watch having run, or on a file's size, runs
/// nothing the second time.
#[test]
fn fire_cycle_per_file_refires_on_real_change() {
    let mut harness = Harness::new(["/src/foo.rs"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.edit(|disk| disk.write("/src/foo.rs", 5));
    let first = harness.conclude("fmt");
    assert!(runs_file(&first, "foo.rs"), "the written file runs");
    harness.end_run("fmt", EffectOutcome::Ok);
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle);

    harness.edit(|disk| disk.write("/src/foo.rs", 5));
    let second = harness.conclude("fmt");
    assert!(runs_file(&second, "foo.rs"), "the file rewritten runs again");
}

/// The user-reported `scp` regression. A watch on a directory hears its listing alone: `scp` makes
/// the destination file, which its listing says, then streams data into it across many settle
/// windows, kernel-silent without being still. Each read that finds the file first seen or moved
/// reopens the window — the look shows it for the first time, the closing read shows it grown, which
/// no event announced — and the next closing read, finding nothing new, concludes and runs once.
#[test]
fn scp_into_structure_only_does_not_fire_during_growing_file() {
    let mut harness = Harness::new(["/dest/"]);
    harness.attach(WatchRequest { events: ClassSet::STRUCTURE, ..request("build", "/dest") });
    harness.read("build");

    harness.edit(|disk| {
        disk.create("/dest/scp.bin");
        disk.write("/dest/scp.bin", 10);
    });
    harness.advance_to_read("build");
    let seen = harness.read("build");
    assert!(seen.effects.is_empty(), "the file seen for the first time is still moving");

    harness.disk_mut().write("/dest/scp.bin", 4096);
    harness.advance_to_read("build");
    let grown = harness.read("build");
    assert!(grown.effects.is_empty(), "the file grown, which no event said, is still moving");

    harness.advance_to_read("build");
    let still = harness.read("build");
    assert_eq!(still.effects.len(), 1, "the read that finds nothing new runs once");
}
