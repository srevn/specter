//! A run the deadline forced, over a stated disk: a burst its changes keep from settling runs at
//! its bound, and says so. Its tree still moving as it starts, the run absorbs nothing, and the read
//! after it folds nothing. What is said while its commands run restarts a burst, which runs on it
//! and on what that read found beside it; where nothing was said, what the read found waits for the
//! next change.

use super::{chains, reads_whole, request, said, undischarged, unreadable};
use specter_core::testkit::true_program;
use specter_core::{
    ClassSet, Departure, Diagnostic, DiagnosticTag, EffectCompletion, EffectOutcome, EffectScope,
    EntryPath, ForcedWindow, FsEvent, LossyPath, SpawnSpec, StateAccount, StateLabel, Termination,
    WatchRequest, WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, SETTLE};
use specter_engine::{Input, StepOutput};
use std::path::Path;
use std::time::Duration;

/// The fixtures' watch `test` on `/src`, hearing `events`, its bound two settles on, running its
/// program once for each file a change holds.
fn bounded(events: ClassSet) -> WatchRequest {
    let mut watch = request("test", "/src", events);
    watch.parameters.settle.max_settle = SETTLE * 2;
    watch.parameters.spawn = SpawnSpec::new(true_program(), EffectScope::PerStableFile);
    watch
}

/// What leaves a write to `/src/d/log` unheard: a mask that hears no write, and a watch the kernel
/// refused there.
const UNHEARD: [(ClassSet, Option<&str>); 2] =
    [(ClassSet::STRUCTURE, None), (DEFAULT_EVENTS, Some("/src/d/log"))];

/// `test` on `/src`, which holds `a` and `d/log`, hearing `events`: `f1` to `f4` made there a half
/// settle apart, each looked at as it is made, and the read its deadline sends a half settle after
/// the last. The kernel refuses each watch asked for at `refused`. The harness, and the step that
/// ran the four.
fn forced(events: ClassSet, refused: Option<&str>) -> (Harness, StepOutput) {
    let mut harness = Harness::new(["/src/a", "/src/d/log"]);
    if let Some(path) = refused {
        harness.watcher_mut().refuse(path, PRESSURE);
    }
    harness.attach(bounded(events));
    harness.read("test");
    for file in ["/src/f1", "/src/f2", "/src/f3", "/src/f4"] {
        harness.disk_mut().create(file);
        harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance(Duration::ZERO);
        harness.read("test");
        harness.advance(SETTLE / 2);
    }
    let fired = harness.read("test");
    assert_eq!(files(&fired), ["f1", "f2", "f3", "f4"], "fixture: the four are run on");
    assert!(fired.effects().iter().all(|effect| effect.forced), "fixture: at the deadline");
    (harness, fired)
}

/// The files the per-file run of `fired` is handed, in its order.
fn files(fired: &StepOutput) -> Vec<&str> {
    fired.effects().iter().filter_map(|effect| effect.file()).map(EntryPath::as_str).collect()
}

/// Each command `fired` handed out ended as `outcome`: the last one's step.
fn end(harness: &mut Harness, fired: &StepOutput, outcome: EffectOutcome) -> StepOutput {
    let ends = fired.effects().iter().map(|effect| EffectCompletion::new(effect, outcome));
    ends.map(|end| harness.step(Input::EffectComplete(end))).last().expect("a run has a command")
}

/// A burst its changes keep from settling past its deadline reads at the deadline, and the read,
/// meeting its window still open, concludes it forced: its Effect says so.
#[test]
fn force_fire_emits_effect_with_forced_true() {
    let mut harness = Harness::new(["/src/a"]);
    let mut watch = request("build", "/src", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = SETTLE * 2;
    harness.attach(watch);
    harness.read("build");

    // A write each half settle, the last a half settle before the deadline.
    for size in 1..=4 {
        harness.disk_mut().write("/src/a", size);
        harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance(SETTLE / 2);
    }
    assert!(harness.watch("build").is_probing(), "the deadline sent the read");
    let fired = harness.read("build");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert!(effect.forced, "a forced run's Effect says so");
    let cut_short = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { forced, .. } => Some(forced),
        _ => None,
    });
    let window =
        ForcedWindow { by: WindowTrigger::Event, path: Some(LossyPath::from(Path::new("/src/a"))) };
    assert_eq!(
        cut_short,
        Some(&Some(window)),
        "and its line what the deadline cut short, and where"
    );
}

/// A burst its deadline cuts short while a surprise holds its window open — an entry a read showed
/// that no event had said — names that entry on its run's line, and leaves the listing that showed
/// it owed to the read after the run, though the run absorbed nothing: nothing will announce the
/// next motion there.
#[test]
fn a_run_forced_on_a_surprise_names_its_entry_and_leaves_it_owed() {
    let mut harness = Harness::new(["/src/"]);
    // A bound inside the window: the deadline falls before the closing read is due.
    let mut watch = request("build", "/src", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = SETTLE / 2;
    harness.attach(watch);
    harness.read("build");
    harness.disk_mut().create("/src/draft");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("build");
    // `late` is made, and no event says it: the deadline takes the closing read at once.
    harness.disk_mut().create("/src/late");
    harness.advance_to_read("build");

    let fired = harness.read("build");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let cut_short = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { forced, .. } => Some(forced),
        _ => None,
    });
    let window = ForcedWindow {
        by: WindowTrigger::Surprise,
        path: Some(LossyPath::from(Path::new("/src/late"))),
    };
    assert_eq!(cut_short, Some(&Some(window)), "the entry the surprise showed");
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(chains(&harness, "build"), [Path::new("/src")], "the read after the run");
}

/// What is said while a forced run's commands run is no run's: the read after the run takes it, as
/// it takes what any run absorbs, and folds nothing. The burst that read restarts runs on it once
/// the tree is quiet, unforced, and on a change no event says that the read found beside it.
#[test]
fn what_is_said_under_a_forced_run_is_run_on_next() {
    let (mut harness, fired) = forced(DEFAULT_EVENTS, None);
    // `a` moves unheard, as by space preallocated in it, and `b` is made beside it.
    harness.disk_mut().write("/src/a", 1);
    harness.disk_mut().create("/src/b");
    let made = harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(made.diagnostics[..], [], "not said absorbed");

    end(&mut harness, &fired, EffectOutcome::Ok);
    assert_eq!(chains(&harness, "test"), [Path::new("/src")], "the read after the run");
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Batching, "a burst restarts");
    let next = harness.conclude("test");

    assert_eq!(files(&next), ["a", "b"]);
    assert!(!next.effects()[0].forced, "the tree was quiet");
}

/// What no watch speaks for waits past a forced run as it does at rest: a file written unheard as
/// its commands run, with nothing heard beside it, restarts no burst. The read after the run finds
/// it and folds it nowhere, so the next change the watch hears runs on it too.
#[test]
fn what_no_watch_speaks_for_waits_past_a_forced_run_for_the_next_change() {
    for (events, refused) in UNHEARD {
        let (mut harness, fired) = forced(events, refused);
        harness.disk_mut().write("/src/d/log", 1);
        end(&mut harness, &fired, EffectOutcome::Ok);
        harness.read("test");
        let at_rest = StateAccount::Idle { left_unread: None };
        assert_eq!(harness.watch("test").state(harness.now()), at_rest, "{events:?}");

        harness.disk_mut().create("/src/later");
        harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
        let next = harness.conclude("test");

        assert_eq!(files(&next), ["d/log", "later"], "{events:?}");
    }
}

/// A forced run that left nothing to read ends with its last command, as any run does: nothing was
/// said while it ran and each file is watched, so no read follows, and nothing retries what failed.
#[test]
fn a_forced_run_that_left_nothing_rests_and_is_not_retried() {
    let (mut harness, fired) = forced(DEFAULT_EVENTS, None);

    let ended = end(&mut harness, &fired, EffectOutcome::Failed(Termination::Exit { code: 1 }));

    let tags: Vec<_> = ended.diagnostics.iter().map(Diagnostic::tag).collect();
    assert_eq!(tags, [DiagnosticTag::RunFailed]);
    let at_rest = StateAccount::Idle { left_unread: None };
    assert_eq!(harness.watch("test").state(harness.now()), at_rest);
}

/// What a forced run's commands wrote forces no run after it, heard or not, however long a read
/// takes: the read after the run takes all of it, on no burst's time, so the burst it restarts finds
/// the tree as that read left it, quiet from its birth. Here each read outlasts the bound, and the
/// commands make a file the watch hears and write one, in another directory, that it may not.
#[test]
fn what_a_forced_runs_commands_wrote_forces_no_run_after_it() {
    for (events, refused) in std::iter::once((DEFAULT_EVENTS, None)).chain(UNHEARD) {
        let (mut harness, fired) = forced(events, refused);
        harness.disk_mut().create("/src/out");
        harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.disk_mut().write("/src/d/log", 1);
        if harness.watcher().watched("/src/d/log").is_some() {
            harness.inject("/src/d/log", FsEvent::Changed(ClassSet::CONTENT));
        }
        end(&mut harness, &fired, EffectOutcome::Ok);

        harness.advance(SETTLE * 3);
        harness.read("test");
        harness.advance_to_read("test");
        harness.advance(SETTLE * 3);
        let next = harness.read("test");

        assert_eq!(files(&next), ["d/log", "out"], "{events:?} {refused:?}");
        assert!(!next.effects()[0].forced, "{events:?} {refused:?}: nothing moved since the run");
    }
}

/// What an overflow loses word of while a forced run's commands run, and what is found of its anchor
/// then, waits for their end as under any run: the read after them reads the whole tree, and is the
/// next burst's. An anchor that refuses its watch still is given up there.
#[test]
fn what_is_in_doubt_under_a_forced_run_is_read_whole_after_it() {
    let overflowed: fn(&mut Harness) = |harness| {
        harness.step(Input::SensorOverflow);
    };
    let replaced: fn(&mut Harness) = |harness| {
        harness.disk_mut().rename("/src", "/old");
        harness.disk_mut().create("/src/");
        harness.inject("/src", FsEvent::Gone(Departure::Renamed));
    };
    let refused: fn(&mut Harness) = |harness| {
        harness.watcher_mut().refuse("/src", PRESSURE);
        harness.step(Input::SensorOverflow);
    };
    let parked = &["watch_claim_purged", "watch_parked"][..];
    for (act, after, lines) in [
        (overflowed, StateLabel::Batching, &[][..]),
        (replaced, StateLabel::Batching, &[]),
        (refused, StateLabel::Parked, parked),
    ] {
        let (mut harness, fired) = forced(DEFAULT_EVENTS, None);
        act(&mut harness);
        assert_eq!(harness.watch("test").label(), StateLabel::Awaiting);
        end(&mut harness, &fired, EffectOutcome::Ok);
        assert!(reads_whole(&harness, "test"), "{:?}", harness.request("test"));

        let read = harness.read("test");

        assert_eq!(harness.watch("test").label(), after);
        assert_eq!(said(&read), lines);
    }
}

/// What was said under a forced run outlives a read after it that could not read: the burst it
/// restarts reads it again a settle on, as before a run, where what any other run absorbed waits
/// for the next change. Here a directory made while its commands ran, which no walk may read.
#[test]
fn an_unread_read_after_a_forced_run_is_taken_again() {
    let (mut harness, fired) = forced(DEFAULT_EVENTS, None);
    harness.disk_mut().create("/src/locked/");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    end(&mut harness, &fired, EffectOutcome::Ok);

    let unread =
        harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));

    assert_eq!(unreadable(&unread), [LossyPath::from(Path::new("/src/locked"))]);
    assert_eq!(harness.watch("test").label(), StateLabel::Batching);
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src")]);
}
