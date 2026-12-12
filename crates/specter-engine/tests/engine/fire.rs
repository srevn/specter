//! A watch's run, over a stated disk: the burst that concludes on a view that differs from its
//! baseline runs the watch's program, waits for each command to end, and reads after the run what
//! it left; one that concludes on its baseline runs nothing.

use super::{chains, path, reads_whole, undischarged, unreadable};
use specter_core::testkit::{empty_program, single_exec_program};
use specter_core::{
    ArgPart, ArgTemplate, Baseline, ClassSet, Departure, Diagnostic, Effect, EffectCompletion,
    EffectOutcome, EffectScope, EffectTarget, Failures, FsEvent, Placeholder, ProbeFailure,
    ProbeOutcome, ProbeRequest, ReapTrigger, Rename, ResourceKind, RunEnd, Sample, ScopeAccount,
    SpawnSpec, StateLabel, SubAttachAnchor, SubAttachRequest, SubParameters, SubRef, Termination,
    TreeSnapshot, WatchState, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request, probe_response,
};
use specter_engine::{Input, StepOutput, WatchReaction};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// The fixtures' watch `name` on `anchor`, running its program once for each file a change holds.
fn per_file_request(name: &str, anchor: &str) -> SubAttachRequest {
    let request = request(name, anchor);
    let spawn = SpawnSpec::new(empty_program(), EffectScope::PerStableFile);
    SubAttachRequest { parameters: SubParameters { spawn, ..request.parameters }, ..request }
}

/// `test` on `/src`, its burst concluded on `a.rs`, made under it, and its run in flight: the
/// harness, and the step that ran it.
fn running() -> (Harness, StepOutput) {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("test", "/src"));
    harness.read("test");
    harness.disk_mut().create("/src/a.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("test");
    (harness, fired)
}

/// [`running`]'s run, its command having made `locked`, which no walk may read: the read after the
/// run in flight, reading the listing the command wrote.
fn rebasing() -> Harness {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.disk_mut().create("/src/locked/");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness
}

/// How `name`'s own last run ended, and when.
fn last_run(harness: &Harness, name: &str) -> Option<(Instant, RunEnd)> {
    match harness.watch(name).reaction() {
        WatchReaction::Spawn { history, .. } => history.last_run,
        other @ WatchReaction::Mint { .. } => panic!("{name} runs its program: {other:?}"),
    }
}

/// The one command `fired` runs, where it runs on the file `relative` names under its anchor.
fn per_file_effect<'o>(fired: &'o StepOutput, relative: &str) -> Option<&'o Effect> {
    match fired.effects() {
        [effect] => match &effect.target {
            EffectTarget::PerFile { relative: file, .. } if file == relative => Some(effect),
            EffectTarget::PerFile { .. } | EffectTarget::Subtree { .. } => None,
        },
        _ => None,
    }
}

/// A run whose command writes nothing a watch hears ends with its last command, sending no read after
/// it, and leaves its view the baseline: a later event over the same tree concludes on it.
#[test]
fn fire_cycle_terminates_in_one_run_for_idempotent_command() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let awaiting = WatchState::Awaiting { commands: NonZeroU32::MIN, ended: 0 };
    assert_eq!(harness.watch("test").state(harness.now()), awaiting);

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    let test = harness.watch("test");
    assert!(!test.is_probing(), "the run left nothing to read");
    assert_eq!(test.label(), StateLabel::Idle);
    let view = test.view().expect("read");
    assert_eq!(test.baseline(), &Baseline::Snapshot(view), "the run's view is its baseline");

    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    let again = harness.conclude("test");
    assert!(again.effects().is_empty(), "a view equal to its baseline runs nothing");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle);
}

/// A burst that concludes on a view that differs from its baseline runs its watch's program once
/// over its subtree, unforced: the Effect names the watch, its program and the anchor it runs in, a
/// directory, and carries no diff its program does not name.
#[test]
fn a_run_carries_its_watch_its_program_and_its_anchor() {
    let (harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let WatchReaction::Spawn { parameters, .. } = harness.watch("test").reaction() else {
        panic!("a watch runs its program")
    };

    assert_eq!(effect.sub_name, "test");
    assert!(Arc::ptr_eq(&effect.program, parameters.spawn.program()), "the watch's program");
    assert!(!effect.forced, "its window closed short of its deadline");
    assert!(matches!(effect.target, EffectTarget::Subtree { .. }), "{:?}", effect.target);
    assert_eq!((&*effect.anchor_path, effect.anchor_kind), (Path::new("/src"), ResourceKind::Dir));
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
    harness.attach(SubAttachRequest {
        parameters: SubParameters { spawn, ..request.parameters },
        ..request
    });
    harness.read("fmt");
    harness.disk_mut().create("/src/new.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    let fired = harness.conclude("fmt");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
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
    harness.disk_mut().write("/parentdir/main.rs", 1);
    harness.inject("/parentdir/main.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("build");
    let file = Path::new("/parentdir/main.rs");
    let ProbeRequest::AnchorFile { target_path, .. } = harness.request("build") else {
        panic!("a file's stat: {:?}", harness.request("build"))
    };
    assert_eq!(**target_path, *file, "of the file itself");

    let fired = harness.read("build");

    assert!(matches!(harness.watch("build").view(), Some(TreeSnapshot::File(_))), "a file's view");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert_eq!((&*effect.anchor_path, effect.anchor_kind), (file, ResourceKind::File));
    assert_eq!(effect.relative(), "", "over the file itself");
}

/// A change heard under the tree while its command runs is the run's: said absorbed, it sends no
/// read and leaves the run as it was, and the read after the run takes its entry's chain.
#[test]
fn fire_cycle_absorbs_descendant_event_during_awaiting() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let profile = harness.watch("test").profile();
    let awaiting = harness.watch("test").state(harness.now());

    harness.disk_mut().write("/src/a.rs", 1);
    let written = harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    assert!(
        written.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventAbsorbedByRun { profile: p, event, .. }
                if *p == profile && *event == FsEvent::Changed(ClassSet::CONTENT)
        )),
        "the run absorbs the write: {:?}",
        written.diagnostics,
    );
    assert!(!harness.watch("test").is_probing(), "an absorbed change sends no read");
    assert_eq!(harness.watch("test").state(harness.now()), awaiting, "the run as it was");

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the read after the run");
}

/// A run that absorbed nothing and left nothing owed still reads after it what no kernel watch speaks
/// for: a file whose watch the kernel refused, its chain alone, where a run whose every entry is
/// watched sends no read (`fire_cycle_terminates_in_one_run_for_idempotent_command`).
#[test]
fn a_run_over_an_entry_no_watch_speaks_for_reads_it_after_the_run() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("test", "/src"));
    harness.read("test");
    harness.disk_mut().create("/src/a.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    // The look's commit asks for `a.rs`'s watch, which the kernel refuses.
    harness.refuse_next("/src/a.rs", PRESSURE);
    let fired = harness.conclude("test");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert_eq!(harness.watcher().watched("/src/a.rs"), None, "no watch speaks for a.rs");

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));

    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the read after the run");
}

/// A change said while the read after the run is in flight, the command having ended, is no write
/// of the command's: the burst that read restarts is told it, its window opening where and when the
/// change was said, and rests for its closing read, which reads that change alone. The anchor's watch
/// stands across the restart, asked for nothing again.
#[test]
fn fire_cycle_post_rebase_residual_restarts_debounced_burst() {
    let ms = Duration::from_millis;
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(harness.watch("test").state(harness.now()), WatchState::Rebasing { read_ms: 0 });

    harness.advance(ms(2));
    harness.disk_mut().write("/src/a.rs", 2);
    let said = harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    assert!(
        !said.diagnostics.iter().any(|line| matches!(line, Diagnostic::EventAbsorbedByRun { .. })),
        "a change after the command's end is not the run's",
    );
    let asked = harness.watcher().asks().len();

    harness.advance(ms(3));
    harness.read("test");
    let WatchState::Batching { burst, .. } = harness.watch("test").state(harness.now()) else {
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
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("test");
    // The overflow sends the closing read again, whole, and leaves `a.rs`'s watch, which views claim
    // alone, to the commit that still shows it.
    harness.step(Input::SensorOverflow);
    let read = harness.disk().probe(harness.request("test"));
    harness.disk_mut().write("/src/a.rs", 2);
    let fired = harness.answer("test", read);
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));

    assert!(!harness.watch("test").is_probing(), "what was named is the restart's to read");
    let WatchState::Batching { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("a burst restarts: {:?}", harness.watch("test").state(harness.now()))
    };
    let opened = WindowAccount { quiet_ms: 0, opened_by: WindowTrigger::Event, opened_path: None };
    assert_eq!(burst.opened, Some(opened), "opened at the completion, by no one entry");
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src/a.rs")], "the closing read");
}

/// What another watch's bind finds against the run's view is the run's: another object under a name
/// the run's view holds, bound by a watch of another tree as its first read claims it. While the
/// command runs it is absorbed, read after the run at the listing that held it; while that read is
/// in flight it is the run's still, and restarts no burst.
#[test]
fn what_another_watchs_bind_finds_past_the_fire_is_the_runs() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    // Each watch's bound makes it a tree of its own.
    let attach = |harness: &mut Harness, name: &str, max_settle| {
        harness.attach(SubAttachRequest { max_settle, ..request(name, "/src") });
        harness.read(name);
    };
    harness.disk_mut().replace("/src/a.rs");
    attach(&mut harness, "other", MAX_SETTLE + Duration::from_secs(1));

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(chains(&harness, "test"), [Path::new("/src")], "the read after the run");

    harness.disk_mut().replace("/src/a.rs");
    attach(&mut harness, "third", MAX_SETTLE + Duration::from_secs(2));
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "no burst restarts");
}

/// The anchor's removal while its command runs is the run's: the burst waits for its run, whose
/// completion sends the read after it, and that read, finding nothing at the anchor, loses it: the
/// watch looks for it under `/` again, and keeps the baseline the run's end left.
#[test]
fn fire_cycle_anchor_gone_while_its_command_runs_is_lost_at_its_rebase() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let profile = harness.watch("test").profile();
    let view = harness.watch("test").view().expect("read");

    harness.disk_mut().remove("/src");
    let departed = harness.inject("/src", FsEvent::Gone(Departure::Removed));
    assert!(
        departed.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventAbsorbedByRun { profile: p, event, .. }
                if *p == profile && *event == FsEvent::Gone(Departure::Removed)
        )),
        "the departure is the run's: {:?}",
        departed.diagnostics,
    );
    assert_eq!(harness.watch("test").label(), StateLabel::Awaiting);

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness.read("test");
    let lost = harness.watch("test");
    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(lost.state(harness.now()), looking);
    assert_eq!(lost.baseline(), &Baseline::Snapshot(view), "the run's view, kept across the loss");
}

/// The anchor's removal while the read after its run is in flight cancels that read and loses the
/// anchor at once: the watch looks for it under `/`, and the cancelled read's late answer is stale.
#[test]
fn fire_cycle_anchor_loss_during_rebasing_cancels_probe() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    // The command writes `a.rs`, so its completion sends the read after it.
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    let rebase = harness.request("test").clone();

    harness.disk_mut().remove("/src");
    harness.inject("/src", FsEvent::Gone(Departure::Removed));
    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("test").state(harness.now()), looking);

    let stale = harness.step(probe_response(&rebase, harness.disk().probe(&rebase)));
    let line =
        Diagnostic::StaleProbeResponse { owner: rebase.owner(), correlation: rebase.correlation() };
    assert!(stale.diagnostics.contains(&line), "{:?}", stale.diagnostics);
    // Its descent's read finds no `src` under `/` yet: it waits there.
    harness.read("test");
    assert_eq!(harness.watch("test").state(harness.now()), looking);
}

/// An overflow while the command runs is the run's: the run absorbs the whole subtree, so the read
/// after it reads the whole subtree, and the burst ends on that read, owing nothing more.
#[test]
fn an_overflow_while_the_command_runs_is_the_runs() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let awaiting = harness.watch("test").state(harness.now());

    harness.step(Input::SensorOverflow);

    assert_eq!(harness.watch("test").state(harness.now()), awaiting, "the run as it was");
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert!(reads_whole(&harness, "test"), "the read after the run: {:?}", harness.request("test"));
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "owing nothing more");
}

/// An overflow while the read after the run is in flight keeps that read, which may have read before
/// the loss: the burst it restarts reads the whole subtree.
#[test]
fn an_overflow_while_the_read_after_the_run_is_in_flight_keeps_it() {
    let mut harness = rebasing();
    let rebase = harness.request("test").correlation();

    harness.step(Input::SensorOverflow);

    assert_eq!(harness.request("test").correlation(), rebase, "the read in flight kept");
    harness.read("test");
    assert_eq!(harness.watch("test").label(), StateLabel::Batching, "a burst restarts");
    harness.advance_to_read("test");
    assert!(reads_whole(&harness, "test"), "its closing read: {:?}", harness.request("test"));
}

/// Run 1's anchor watch is refused while its command runs, as an overflow asks for it again: the
/// watch parks, which ends its burst, and the pool still owes the run's completion. A change at the
/// parent sends the watch looking for its anchor, and the Seed born there runs run 2 on the same
/// key. Run 1's completion, failed, then names an Effect run 2 did not emit: said with how its
/// command ended, it counts for nothing — run 2 waits for its own, whose end says no failure and
/// moves the baseline to the tree run 2 ran on.
#[test]
fn fire_cycle_earlier_runs_completion_across_a_park_leaves_next_run_awaiting() {
    let mut harness = Harness::new(["/var/w/big.bin"]);
    harness.attach(request("test", "/var/w"));
    harness.read("test");
    let (sub, profile) = (harness.watch("test").id(), harness.watch("test").profile());
    let found = harness.watch("test").baseline().clone();
    harness.disk_mut().write("/var/w/big.bin", 2);
    harness.inject("/var/w/big.bin", FsEvent::Changed(ClassSet::CONTENT));
    let run_1 = harness.conclude("test");
    let [earlier] = run_1.effects() else { panic!("run 1 is one Effect: {:?}", run_1.effects()) };

    harness.refuse_next("/var/w", PRESSURE);
    harness.step(Input::SensorOverflow);
    let parked = harness.watch("test");
    assert_eq!(parked.state(harness.now()), WatchState::Parked { resumes_at: Some(path("/var")) });
    assert_eq!(parked.baseline(), &found, "the park leaves the baseline where the run found it");

    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("test");
    let run_2 = harness.conclude("test");
    let [own] = run_2.effects() else { panic!("run 2 is one Effect: {:?}", run_2.effects()) };
    assert_eq!(earlier.key(), own.key(), "both runs fire on one key");

    let failed = EffectOutcome::Failed(Termination::Exit { code: 1 });
    let late = harness.step(Input::EffectComplete(EffectCompletion::new(earlier, failed)));
    let unawaited = Diagnostic::EffectCompleteUnawaited {
        sub: SubRef { id: sub, name: "test".into(), minted_by: None },
        profile,
        correlation: earlier.correlation,
        outcome: failed,
    };
    assert!(late.diagnostics.contains(&unawaited), "{:?}", late.diagnostics);
    let awaiting = WatchState::Awaiting { commands: NonZeroU32::MIN, ended: 0 };
    assert_eq!(harness.watch("test").state(harness.now()), awaiting, "run 2 awaits its own");

    let ended = harness.step(Input::EffectComplete(EffectCompletion::new(own, EffectOutcome::Ok)));
    assert!(
        !ended.diagnostics.iter().any(|line| matches!(line, Diagnostic::RunFailed { .. })),
        "run 1's failure is no part of run 2: {:?}",
        ended.diagnostics,
    );
    let test = harness.watch("test");
    assert_eq!(test.label(), StateLabel::Idle, "run 2's own completion ends it");
    let view = test.view().expect("read");
    assert_eq!(test.baseline(), &Baseline::Snapshot(view), "the tree run 2 ran on");
}

/// A watch's first read is its baseline: its Seed concludes on it and runs nothing, whatever the
/// tree holds, and waits for no run.
#[test]
fn fire_cycle_fresh_seed_skips_awaiting() {
    let mut harness = Harness::new(["/src/a.rs"]);
    harness.attach(request("test", "/src"));
    assert!(harness.watch("test").is_probing(), "a Seed reads at its birth");

    let seeded = harness.read("test");
    assert!(seeded.effects().is_empty(), "a first read runs nothing");
    assert_eq!(harness.watch("test").state(harness.now()), WatchState::Idle { left_unread: None });
    let WatchReaction::Spawn { history, .. } = harness.watch("test").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 0);
}

/// A per-file run of two files is one line counting both, and counts their completions alike, a
/// failure first, then ends at its last: the watch keeps how its run ended there — two commands,
/// one failed, as it ended — and not at the failure.
#[test]
fn fire_cycle_mixed_ok_failed_decrements_uniformly() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");
    let (sub, profile) = (harness.watch("fmt").id(), harness.watch("fmt").profile());
    for file in ["/src/a.txt", "/src/b.txt"] {
        harness.disk_mut().create(file);
    }
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("fmt");
    let [effect_a, effect_b] = fired.effects() else {
        panic!("an Effect a file: {:?}", fired.effects())
    };
    let counted = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::SubFired { count, .. } => Some(count.get()),
        _ => None,
    });
    assert_eq!(counted, Some(2), "the run's line counts both files");
    let commands = NonZeroU32::new(2).expect("two files");
    let awaiting = |ended| WatchState::Awaiting { commands, ended };
    assert_eq!(harness.watch("fmt").state(harness.now()), awaiting(0));

    let exited = Termination::Exit { code: 1 };
    let failed = EffectOutcome::Failed(exited);
    let first = harness.step(Input::EffectComplete(EffectCompletion::new(effect_a, failed)));
    assert!(
        !first.diagnostics.iter().any(|line| matches!(line, Diagnostic::RunFailed { .. })),
        "a failure is said with its run's end, not before",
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
    let fmt = SubRef { id: sub, name: "fmt".into(), minted_by: None };
    let line = Diagnostic::RunFailed { sub: fmt, profile, commands, failures };
    assert_eq!(lines, [&line], "one line for the run, whose last command exited Ok");
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle, "the run ends at its last");
}

/// Two watches of one tree each hold their share of its run: the first share to end is its watch's
/// to keep while the other's command still runs, and the run's last completion ends the other's.
#[test]
fn fire_cycle_two_subs_each_end_their_share_of_one_run() {
    let mut harness = Harness::new(["/src/"]);
    for name in ["a", "b"] {
        harness.attach(request(name, "/src"));
    }
    let (a, b, profile) =
        (harness.watch("a").id(), harness.watch("b").id(), harness.watch("a").profile());
    assert_eq!(harness.watch("b").profile(), profile, "both watches share one Profile");
    harness.read("a");
    harness.disk_mut().create("/src/a.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("a");
    let [effect_a, effect_b] = [a, b].map(|sub| {
        fired.effects().iter().find(|effect| effect.sub == sub).expect("each watch is handed one")
    });

    let exited = Termination::Exit { code: 3 };
    let failed = EffectOutcome::Failed(exited);
    let first = harness.step(Input::EffectComplete(EffectCompletion::new(effect_a, failed)));
    let first_at = harness.now();
    let failures = Failures { count: NonZeroU32::MIN, last: exited };
    let end_a = RunEnd { commands: NonZeroU32::MIN, failures: Some(failures) };
    let ref_a = SubRef { id: a, name: "a".into(), minted_by: None };
    let line = Diagnostic::RunFailed { sub: ref_a, profile, commands: NonZeroU32::MIN, failures };
    assert_eq!(first.diagnostics[..], [line], "a's run is said while b's command runs");
    assert_eq!(last_run(&harness, "a"), Some((first_at, end_a)), "a's share ended at its command");
    assert_eq!(last_run(&harness, "b"), None, "b's command still runs");
    let commands = NonZeroU32::new(2).expect("two watches");
    let awaiting = WatchState::Awaiting { commands, ended: 1 };
    assert_eq!(harness.watch("b").state(harness.now()), awaiting);

    harness.advance(Duration::from_millis(10));
    let last =
        harness.step(Input::EffectComplete(EffectCompletion::new(effect_b, EffectOutcome::Ok)));
    assert!(
        !last.diagnostics.iter().any(|line| matches!(line, Diagnostic::RunFailed { .. })),
        "b's commands all exited Ok: its run says nothing",
    );
    let end_b = RunEnd { commands: NonZeroU32::MIN, failures: None };
    assert_eq!(last_run(&harness, "b"), Some((harness.now(), end_b)));
    assert_eq!(
        last_run(&harness, "a"),
        Some((first_at, end_a)),
        "the run's end leaves a's as it was"
    );
}

/// A watch detached while its command runs leaves its Profile to the run: no watch is found by its
/// name while the Profile is counted at work, and the run's last completion ends the burst, says
/// the run's end under the detached watch's name, and reaps the Profile, where a watch's burst would
/// read after its run what the command wrote.
#[test]
fn fire_cycle_detach_during_awaiting_reaps_at_its_last_completion() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let (sub, profile) = (harness.watch("test").id(), harness.watch("test").profile());

    harness.step(Input::DetachSub(sub));
    assert!(harness.engine().watch("test").is_none(), "detached");
    assert_eq!(harness.engine().active_profile_count(), 1, "its Profile awaits the run");
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));

    let stopped = EffectOutcome::Failed(Termination::Stopped);
    let reaped = harness.step(Input::EffectComplete(EffectCompletion::new(effect, stopped)));
    let ends: Vec<&Diagnostic> = reaped
        .diagnostics
        .iter()
        .filter(|line| {
            matches!(line, Diagnostic::RunFailed { .. } | Diagnostic::ProfileReaped { .. })
        })
        .collect();
    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Stopped };
    assert_eq!(
        ends,
        [
            &Diagnostic::RunFailed {
                sub: SubRef { id: sub, name: "test".into(), minted_by: None },
                profile,
                commands: NonZeroU32::MIN,
                failures,
            },
            &Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst },
        ],
        "the run's line names the watch the registry no longer holds, before the reap",
    );
    assert_eq!(harness.engine().active_profile_count(), 0, "reaped at the run's end");
}

/// A burst whose last watch detached while the read after its run is in flight ends at that read's
/// answer, as any burst does, and its Profile is reaped there, though a change was said while it
/// read and the answer could not read a directory: no burst restarts, no read follows, and no timer
/// wakes it.
#[test]
fn fire_cycle_zombie_rebase_unread_reaps_its_profile() {
    let mut harness = rebasing();
    let (sub, profile) = (harness.watch("test").id(), harness.watch("test").profile());
    let rebase = harness.request("test").clone();

    harness.step(Input::DetachSub(sub));
    assert!(harness.engine().watch("test").is_none(), "detached");
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));

    let outcome = undischarged(&harness, &rebase, ["/src/locked"]);
    let end = harness.step(probe_response(&rebase, outcome));
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
    assert_eq!(harness.engine().active_profile_count(), 0);

    harness.advance(Duration::from_hours(1));
    assert_eq!(harness.engine().active_profile_count(), 0, "an hour on, nothing woke it");
}

/// A read after the run that could not read what it was sent for names the directory it could not,
/// once, commits nothing and is not read again: the view stays the tree the run was decided on, the
/// baseline where the run's end left it, and the watch rests, leaving what its run absorbed, the
/// listing the command wrote, to the next change's burst, whose closing read reads it.
#[test]
fn an_unread_rebase_names_its_directory_commits_nothing_and_leaves_what_its_run_absorbed() {
    let mut harness = rebasing();
    let (view, baseline) = (harness.watch("test").view(), harness.watch("test").baseline().clone());

    let unread =
        harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));

    assert_eq!(unreadable(&unread), [path("/src/locked")], "named once");
    let test = harness.watch("test");
    assert_eq!(test.view(), view, "nothing committed");
    assert_eq!(test.baseline(), &baseline, "the baseline where the run's end left it");
    let left = ScopeAccount::Paths(Sample { count: 1, first: vec![path("/src")] });
    assert_eq!(test.state(harness.now()), WatchState::Idle { left_unread: Some(left) });
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// A read after the run that could not read ends as one that read does where a change was said while
/// it read: a burst restarts, told what was said, and owing what its run absorbed.
#[test]
fn an_unread_rebase_told_something_restarts_a_burst_owing_what_its_run_absorbed() {
    let mut harness = rebasing();
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));

    let unread =
        harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));

    assert_eq!(unreadable(&unread), [path("/src/locked")]);
    assert_eq!(harness.watch("test").label(), StateLabel::Batching, "a burst restarts");
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// A read after the run that lacked a resource is one that could not read: the want said once, and
/// what its run absorbed owed by the burst it restarts.
#[test]
fn a_rebase_that_lacked_a_resource_leaves_what_its_run_absorbed() {
    let mut harness = rebasing();
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    let failure = ProbeFailure::Pressure { errno: 24 };

    let failed = harness.answer("test", ProbeOutcome::Failed(failure));

    let said = Diagnostic::ProbeFailed { profile: harness.watch("test").profile(), failure };
    assert_eq!(failed.diagnostics.iter().filter(|line| **line == said).count(), 1, "said once");
    harness.advance_to_read("test");
    assert_eq!(chains(&harness, "test"), [Path::new("/src"), Path::new("/src/a.rs")]);
}

/// The deadline a burst armed before its run falls due while the run's command still runs: the run
/// waits on, and no read is sent.
#[test]
fn fire_cycle_burst_deadline_during_awaiting_dropped_silently() {
    let (mut harness, _fired) = running();
    let awaiting = WatchState::Awaiting { commands: NonZeroU32::MIN, ended: 0 };

    harness.advance(MAX_SETTLE * 2);

    assert_eq!(harness.watch("test").state(harness.now()), awaiting);
    assert!(!harness.watch("test").is_probing(), "the deadline past the fire sends no read");
}

/// A change made by another hand while the command runs is absorbed by the run: the read after the
/// run takes it into the baseline, and it runs no command of its own, a stated loss of fidelity.
#[test]
fn fire_cycle_concurrent_user_edit_during_awaiting_folds_into_baseline() {
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };

    harness.disk_mut().create("/src/user_edit.txt");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    let rebased = harness.read("test");

    assert!(rebased.effects().is_empty(), "the edit runs no command of its own");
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
    let (mut harness, fired) = running();
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let suppressed = |harness: &Harness| match harness.watch("test").reaction() {
        WatchReaction::Spawn { suppressed_count, .. } => suppressed_count,
        other @ WatchReaction::Mint { .. } => panic!("a watch runs its program: {other:?}"),
    };
    assert_eq!(suppressed(&harness), 0, "the first read's pin: nothing asked it for quiet");

    harness.disk_mut().create("/src/post.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness.read("test");
    let test = harness.watch("test");
    assert_eq!(test.label(), StateLabel::Idle);
    let Some(TreeSnapshot::Dir(listing)) = test.view() else {
        panic!("a listing: {:?}", test.view())
    };
    assert!(listing.entries().contains_key("post.rs"), "the read after the run took the write");
    let view = TreeSnapshot::Dir(listing);
    assert_eq!(test.baseline(), &Baseline::Snapshot(view), "and is the baseline");

    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let phantom = harness.conclude("test");
    assert!(phantom.effects().is_empty(), "the tree the run left runs nothing again");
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

    harness.disk_mut().remove("/src/x");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let concluded = harness.conclude("fmt");

    assert!(concluded.effects().is_empty(), "a deletion hands a per-file watch no file");
    let fmt = harness.watch("fmt");
    let Some(TreeSnapshot::Dir(listing)) = fmt.view() else {
        panic!("a listing: {:?}", fmt.view())
    };
    assert!(listing.entries().is_empty(), "x gone");
    let view = TreeSnapshot::Dir(listing);
    assert_eq!(fmt.baseline(), &Baseline::Snapshot(view), "the view is the baseline");
}

/// A per-file watch runs on the files a change holds alone: a directory the change makes runs
/// nothing.
#[test]
fn a_per_file_watch_runs_no_directory_a_change_makes() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.disk_mut().create("/src/main.rs");
    harness.disk_mut().create("/src/newdir/");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("fmt");

    let files: Vec<&str> = fired.effects().iter().map(Effect::relative).collect();
    assert_eq!(files, ["main.rs"], "newdir runs nothing");
}

/// A file renamed inside the tree reaches the diff as renamed alone, neither created nor modified:
/// a per-file watch runs it once, under its new name.
#[test]
fn a_file_renamed_into_place_runs_once_under_its_new_name() {
    let mut harness = Harness::new(["/src/a.rs.tmp"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");

    harness.disk_mut().rename("/src/a.rs.tmp", "/src/a.rs");
    harness.inject("/src/a.rs.tmp", FsEvent::Gone(Departure::Renamed));
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("fmt");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert_eq!(effect.relative(), "a.rs");
    let diff = effect.diff().expect("a per-file run carries its diff");
    let [Rename { from, to }] = &diff.renamed[..] else { panic!("one rename: {diff:?}") };
    assert_eq!((from.relative.as_str(), to.relative.as_str()), ("a.rs.tmp", "a.rs"));
    assert!(
        diff.created.is_empty() && diff.deleted.is_empty() && diff.modified.is_empty(),
        "renamed alone: {diff:?}"
    );
}

/// The per-file mirror of the phantom: a formatter that rewrites its file in place — the same object,
/// another size — leaves the file the read after its run takes into the baseline, so a later event
/// at that file finds it as the baseline holds it and runs nothing.
#[test]
fn fire_cycle_per_file_suppresses_post_rebase_phantom_for_non_idempotent_format() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(per_file_request("fmt", "/src"));
    harness.read("fmt");
    harness.disk_mut().create("/src/foo.rs");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("fmt");
    let effect = per_file_effect(&fired, "foo.rs").expect("the new file runs");

    harness.disk_mut().write("/src/foo.rs", 1);
    harness.inject("/src/foo.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness.read("fmt");
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle);

    harness.inject("/src/foo.rs", FsEvent::Changed(ClassSet::CONTENT));
    let phantom = harness.conclude("fmt");
    assert!(phantom.effects().is_empty(), "the file as the baseline holds it runs nothing");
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

    harness.disk_mut().write("/src/foo.rs", 5);
    harness.inject("/src/foo.rs", FsEvent::Changed(ClassSet::CONTENT));
    let first = harness.conclude("fmt");
    let effect = per_file_effect(&first, "foo.rs").expect("the written file runs");
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(harness.watch("fmt").label(), StateLabel::Idle);

    harness.disk_mut().write("/src/foo.rs", 5);
    harness.inject("/src/foo.rs", FsEvent::Changed(ClassSet::CONTENT));
    let second = harness.conclude("fmt");
    assert!(per_file_effect(&second, "foo.rs").is_some(), "the file rewritten runs again");
}

/// The user-reported `scp` regression. A watch on a directory hears its listing alone: `scp` makes
/// the destination file, which its listing says, then streams data into it across many settle
/// windows, kernel-silent without being still. Each read that finds the file first seen or moved
/// reopens the window — the look shows it for the first time, the closing read shows it grown, which
/// no event announced — and the next closing read, finding nothing new, concludes and runs once.
#[test]
fn scp_into_structure_only_does_not_fire_during_growing_file() {
    let mut harness = Harness::new(["/dest/"]);
    harness.attach(SubAttachRequest { events: ClassSet::STRUCTURE, ..request("build", "/dest") });
    harness.read("build");

    harness.disk_mut().create("/dest/scp.bin");
    harness.disk_mut().write("/dest/scp.bin", 10);
    harness.inject("/dest", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("build");
    let seen = harness.read("build");
    assert!(seen.effects().is_empty(), "the file seen for the first time is still moving");

    harness.disk_mut().write("/dest/scp.bin", 4096);
    harness.advance_to_read("build");
    let grown = harness.read("build");
    assert!(grown.effects().is_empty(), "the file grown, which no event said, is still moving");

    harness.advance_to_read("build");
    let still = harness.read("build");
    assert_eq!(still.effects().len(), 1, "the read that finds nothing new runs once");
}
