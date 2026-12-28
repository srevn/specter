//! Several watches over one tree. A watch whose tree holds another's anchor drains, its run held
//! back, while the nested watch's burst may run a command, or its commands run on past its removal,
//! and its own deadline runs it past the hold; one attached under a removed watch's name drains alike
//! while that watch's commands run. Two trees on one anchor share its watch, and each reads a change
//! there itself. What an outer watch finds gone took the nested watch's path along, and that one is
//! told; what an outer watch is refused is its own.

use super::{chains, detached, path, read_ms, reads_whole, request};
use specter_core::testkit::{Disk, watch_name};
use specter_core::{
    ClassSet, DetachReason, Diagnostic, EffectOutcome, EffectScope, Failures, GlobPattern, Holder,
    ProbeFailure, ProbeOutcome, Sample, StateAccount, StateLabel, SubtreeScan, Termination,
    WatchRequest, WindowAccount, WindowTrigger,
};
use specter_engine::Input;
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, PRESSURE, SETTLE, discovery_request, watches,
};
use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

/// `parent` on `/src` draining for `child` on `/src/mid/foo`, both hearing their tree's listings
/// and their files' content: an entry made in the child's anchor wakes both, each looks where its
/// look is sent, and the parent's closing read concludes on a run owed while the child's is in
/// flight.
fn draining() -> Harness {
    draining_for(request("child", "/src/mid/foo", DEFAULT_EVENTS))
}

/// [`draining`], for `child`.
fn draining_for(child: WatchRequest) -> Harness {
    let mut harness = Harness::new(["/src/mid/foo/"]);
    for watch in [request("parent", "/src", DEFAULT_EVENTS), child] {
        let name = watch.name.clone();
        harness.attach(watch);
        harness.read(&name);
    }
    harness.edit(|disk| disk.create("/src/mid/foo/x"));
    harness.advance(Duration::ZERO);
    for name in ["parent", "child"] {
        harness.read(name);
    }
    harness.advance_to_read("parent");
    harness.read("parent");
    assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "fixture: the parent drains");
    harness
}

/// `a` on `/src`, listing its anchor alone, `b` on `/src/mid`, hearing `events`, and `p` on
/// `/src/mid/foo`, each hearing its files' content: `p` holds `a` through `b` alone.
fn between(events: ClassSet) -> [WatchRequest; 3] {
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    [
        WatchRequest { scan: one_level, ..request("a", "/src", ClassSet::CONTENT) },
        request("b", "/src/mid", events),
        request("p", "/src/mid/foo", ClassSet::CONTENT),
    ]
}

/// The watches [`between`] gives, `a` draining for `p` through `b`: a write in `a`'s tree and one
/// in `p`'s, which `b` hears where its events take content, and `a`'s closing read concluding on a
/// run owed while `p`'s, sent with it, is in flight.
fn draining_through(events: ClassSet) -> Harness {
    let mut harness = Harness::new(["/src/f", "/src/mid/foo/g"]);
    harness.step(watches(between(events)));
    for name in ["a", "b", "p"] {
        harness.read(name);
    }
    for file in ["/src/f", "/src/mid/foo/g"] {
        harness.edit(|disk| disk.write(file, 1));
    }
    harness.advance_to_read("a");
    harness.read("a");
    assert_eq!(harness.watch("a").label(), StateLabel::Draining, "fixture: a drains");
    harness
}

/// `parent` on `/src`, hearing its files' metadata alone, and `child` on `/src/foo`, hearing their
/// content, so a change in one class wakes one of them. `bar`, written and given another mode, has
/// the closing read of each in flight: the child's, answered first, runs it before the parent's
/// concludes.
fn reading_together() -> Harness {
    let mut harness = Harness::new(["/src/foo/bar"]);
    for (name, anchor, events) in
        [("parent", "/src", ClassSet::METADATA), ("child", "/src/foo", ClassSet::CONTENT)]
    {
        harness.attach(request(name, anchor, events));
        harness.read(name);
    }
    harness.edit(|disk| {
        disk.write("/src/foo/bar", 1);
        disk.chmod("/src/foo/bar");
    });
    harness.advance_to_read("parent");
    harness
}

/// `parent` on `/o/src`, hearing its files' metadata alone, draining for `child` on `/o/src/foo`,
/// whose command runs over a write to `bar`, though nothing asked the parent's burst for quiet: its
/// run over `g`, written and given another mode, failed, and an overflow then had it read again,
/// its view differing from its baseline still. `outer` on `/o`, listing its anchor alone, is at rest.
fn draining_unasked() -> Harness {
    let mut harness = Harness::new(["/o/f", "/o/src/g", "/o/src/foo/bar"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.step(watches([
        WatchRequest { scan: one_level, ..request("outer", "/o", ClassSet::CONTENT) },
        request("parent", "/o/src", ClassSet::METADATA),
        request("child", "/o/src/foo", ClassSet::CONTENT),
    ]));
    for name in ["outer", "parent", "child"] {
        harness.read(name);
    }
    harness.edit(|disk| {
        disk.write("/o/src/g", 1);
        disk.chmod("/o/src/g");
    });
    harness.conclude("parent");
    harness.end_run("parent", EffectOutcome::Failed(Termination::Exit { code: 1 }));
    // Made before the read after that run, which takes it in, and told after it: first shown by the
    // read an overflow asks for, it would ask for quiet.
    harness.disk_mut().write("/o/src/foo/bar", 1);
    harness.read("parent");
    harness.drain();
    harness.conclude("child");
    harness.overflow();
    for name in ["outer", "parent"] {
        harness.read(name);
    }
    let StateAccount::Draining { burst, .. } = harness.watch("parent").state(harness.now()) else {
        panic!("fixture: the parent drains: {:?}", harness.watch("parent").label())
    };
    assert_eq!(burst.opened, None, "fixture: nothing asked it for quiet");
    harness
}

/// A watch settled while a watch nested in its tree runs a command drains for as long as the nested
/// watch's burst runs: through its run, the read after it, which a mask hearing no listing takes
/// after every run, and the burst that read restarts in place on a write heard while it read, run
/// and all. That burst's end releases it, once, to rest for the close its window passed long before,
/// so its read goes at once.
#[test]
fn parent_stays_gated_across_child_run_restart() {
    let mut harness = reading_together();
    let held = |harness: &Harness| harness.watch("parent").label() == StateLabel::Draining;
    harness.read("child");
    harness.read("parent");
    assert!(held(&harness), "the child's run holds the parent's back");
    harness.end_run("child", EffectOutcome::Ok);
    assert_eq!(harness.watch("child").label(), StateLabel::Rebasing);
    assert!(held(&harness), "through the read after it");

    harness.edit(|disk| disk.write("/src/foo/bar", 2));
    harness.read("child");
    assert_eq!(harness.watch("child").label(), StateLabel::Batching, "the read restarts the burst");
    assert!(held(&harness), "in place: no end between the two bursts releases the parent");

    harness.conclude("child");
    harness.end_run("child", EffectOutcome::Ok);
    harness.read("child");
    assert_eq!(harness.watch("child").label(), StateLabel::Idle);
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the restarted burst's end releases the parent");
}

/// Two watches on one anchor each drain for a watch nested in their tree, neither holding the other:
/// the nested watch's end releases both.
#[test]
fn a_nested_watchs_end_releases_each_watch_that_drains_for_it() {
    let mut harness = Harness::new(["/src/foo/bar"]);
    for (name, anchor) in [("a", "/src"), ("b", "/src"), ("child", "/src/foo")] {
        harness.attach(request(name, anchor, DEFAULT_EVENTS));
        harness.read(name);
    }
    harness.edit(|disk| disk.write("/src/foo/bar", 1));
    for name in ["child", "a", "b"] {
        harness.conclude(name);
    }
    let labels = |harness: &Harness| ["a", "b"].map(|name| harness.watch(name).label());
    assert_eq!(labels(&harness), [StateLabel::Draining; 2], "fixture: the child's run holds both");

    harness.end_run("child", EffectOutcome::Ok);

    assert_eq!(labels(&harness), [StateLabel::Batching; 2]);
}

/// A nested watch whose view differs from its baseline already, its last run having failed, holds
/// the outer watch back from its burst's birth, though nothing asked that burst for quiet: it runs
/// though its read shows nothing new. Both drain for a deeper command, whose end releases the nested
/// one alone, and the outer waits for the run that follows.
#[test]
fn a_burst_that_owes_a_failed_run_holds_the_outer_though_nothing_asked_it_for_quiet() {
    let mut harness = draining_unasked();
    harness.edit(|disk| disk.write("/o/f", 1));
    harness.conclude("outer");
    let StateAccount::Draining { held_by, .. } = harness.watch("outer").state(harness.now()) else {
        panic!("fixture: the outer drains: {:?}", harness.watch("outer").label())
    };
    let holders = ["child", "parent"].map(|name| Holder::Watch(watch_name(name)));
    assert_eq!(held_by, Sample { count: 2, first: holders.to_vec() });

    harness.end_run("child", EffectOutcome::Ok);
    harness.read("child");

    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the child's end releases the parent");
    assert_eq!(harness.watch("outer").label(), StateLabel::Draining, "which holds the outer");
    let fired = harness.read("parent");
    assert_eq!(fired.effects.len(), 1, "{:?}", fired.effects);
    assert_eq!(harness.watch("outer").label(), StateLabel::Draining, "through its run");
}

/// `absorb` armed on the parent while the child's command runs: a burst that folds runs nothing, so
/// nothing holds it back. It folds at its closing read, where one that would run drains until that
/// command ends (`parent_stays_gated_across_child_run_restart`).
#[test]
fn a_burst_an_absorb_takes_in_folds_while_a_nested_command_runs() {
    let mut harness = reading_together();
    harness.read("child");
    assert_eq!(harness.watch("child").label(), StateLabel::Awaiting, "fixture: the child runs");
    harness.step(Input::ArmAbsorb { watch: harness.watch("parent").id(), duration: None });

    let concluded = harness.read("parent");

    let parent = harness.watch("parent");
    let folded = Diagnostic::QuiescenceAbsorbed { watch: parent.reference() };
    assert!(concluded.diagnostics.contains(&folded), "{:?}", concluded.diagnostics);
    assert_eq!(parent.label(), StateLabel::Idle);
}

/// `absorb` armed on the parent once it drains: it takes in the burst held back, which will run
/// nothing, so nothing holds it back from then on. It reads at once and folds, the child's command
/// running still, whether or not anything had asked its burst for quiet.
#[test]
fn a_draining_burst_met_by_an_absorb_folds_while_the_nested_command_runs() {
    let mut heard = reading_together();
    for name in ["child", "parent"] {
        heard.read(name);
    }
    for mut harness in [heard, draining_unasked()] {
        assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "fixture: it drains");

        harness.step(Input::ArmAbsorb { watch: harness.watch("parent").id(), duration: None });

        harness.advance(Duration::ZERO);
        assert_eq!(read_ms(&harness, "parent"), 0, "the arm has it read");
        let concluded = harness.read("parent");
        let parent = harness.watch("parent");
        let folded = Diagnostic::QuiescenceAbsorbed { watch: parent.reference() };
        assert!(concluded.diagnostics.contains(&folded), "{:?}", concluded.diagnostics);
        assert_eq!(parent.label(), StateLabel::Idle);
        assert_eq!(harness.watch("child").label(), StateLabel::Awaiting, "the child runs still");
    }
}

/// `absorb` armed on the child while its burst settles, the parent draining for it: the child's burst
/// will fold and run nothing, so the arm releases the parent, whose read goes at once while the child
/// still reads.
#[test]
fn a_child_burst_met_by_an_absorb_while_its_parent_drains() {
    let mut harness = draining();

    harness.step(Input::ArmAbsorb { watch: harness.watch("child").id(), duration: None });

    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the arm releases the parent");
    assert!(harness.watch("child").is_probing(), "while the child still reads");
}

/// `absorb` armed on the child while its command runs, the parent draining for it, and a write said
/// while the read after the run is in flight: that read restarts the child's burst in place, born
/// under the window to fold, which releases the parent, whose read goes at once while the restarted
/// burst rests.
#[test]
fn a_child_burst_restarted_under_an_absorb_while_its_parent_drains() {
    let mut harness = reading_together();
    harness.read("child");
    harness.read("parent");
    assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "fixture: the run holds it");
    harness.step(Input::ArmAbsorb { watch: harness.watch("child").id(), duration: None });
    harness.end_run("child", EffectOutcome::Ok);
    harness.edit(|disk| disk.write("/src/foo/bar", 2));

    harness.read("child");

    assert_eq!(harness.watch("child").label(), StateLabel::Batching, "the read restarts the burst");
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the restart releases the parent");
    assert_eq!(harness.watch("child").label(), StateLabel::Batching, "while the restart rests");
}

/// A watch draining for a nested watch whose read is in flight reads once its deadline is reached,
/// and runs past the nested watch, which still reads; its read met its window closed, so the run is
/// not forced.
#[test]
fn a_natural_answer_at_a_reached_deadline_fires_past_a_running_descendant_unforced() {
    let mut harness = draining();

    harness.advance(MAX_SETTLE);

    let fired = harness.read("parent");
    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    assert!(!effect.forced, "its read met its window closed: the run is not forced");
    assert!(harness.watch("child").is_probing(), "the child still reads");
}

/// A draining watch's anchor leaves, and the nested watch's with it: both bursts end in the step
/// that hears it, the draining watch's first, and each watch waits for its path. The nested watch's
/// end rests nothing: the watch it held drains no longer.
#[test]
fn a_draining_watch_whose_anchor_leaves_waits_for_its_path() {
    let mut harness = draining();

    let departed = harness.edit(|disk| disk.remove("/src"));

    let tags: Vec<_> = departed.diagnostics.iter().map(|line| line.tag().as_str()).collect();
    let waits = "pending_path_awaiting_segment";
    assert_eq!(tags, [waits; 2], "each waits, and no more is said of it");
    for name in ["parent", "child"] {
        assert_eq!(harness.watch(name).label(), StateLabel::Pending, "{name}");
    }
}

/// A draining watch whose anchor is replaced reads the directory that took its name at once, its
/// window open again at the anchor and the deadline its burst was born with standing.
#[test]
fn a_draining_watch_whose_anchor_is_replaced_reads_it_at_once_its_deadline_standing() {
    let mut harness = draining();
    let StateAccount::Draining { burst: drained, .. } =
        harness.watch("parent").state(harness.now())
    else {
        panic!("fixture: the parent drains")
    };

    harness.edit(|disk| {
        disk.rename("/src", "/old");
        for made in ["/src/", "/src/mid/", "/src/mid/foo/"] {
            disk.create(made);
        }
    });

    let StateAccount::Verifying { burst, .. } = harness.watch("parent").state(harness.now()) else {
        panic!("the parent reads: {:?}", harness.watch("parent").state(harness.now()))
    };
    assert!(reads_whole(&harness, "parent"), "{:?}", harness.request("parent"));
    assert_eq!(burst.deadline_in_ms, drained.deadline_in_ms);
    let reopened = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/src")),
    };
    assert_eq!(burst.opened, Some(reopened));
}

/// A nested watch refused its anchor's watch while its command runs holds the outer watch that drains
/// for it to that command's end, and through the read after it.
#[test]
fn a_nested_run_whose_anchor_refuses_its_watch_holds_the_outer_to_its_end() {
    let mut harness = draining();
    harness.conclude("child");

    harness.refuse_next("/src/mid/foo", PRESSURE);
    harness.overflow();

    assert_eq!(harness.watch("child").label(), StateLabel::Awaiting, "its run is out");
    harness.end_run("child", EffectOutcome::Ok);
    assert_eq!(harness.watch("parent").label(), StateLabel::Draining);
    harness.read("child");
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the child's end releases the parent");
}

/// A watch attached between a draining watch and the nested watch that holds it changes nothing:
/// its attach releases nothing, its Seed holds nothing back, and the nested watch's end releases
/// the draining watch at once, its reconfirm reading what it was told.
#[test]
fn interposing_covering_watch_mid_burst_does_not_strand_draining_ancestor() {
    let mut harness = draining();

    harness.attach(request("mid", "/src/mid", NO_EVENTS));
    assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "the attach keeps it");

    harness.conclude("child");
    harness.end_run("child", EffectOutcome::Ok);
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "parent"), 0, "the child's end releases the parent");
    assert!(harness.watch("mid").is_probing(), "while mid's Seed still reads");
    assert_eq!(chains(&harness, "parent"), [Path::new("/src/mid/foo")], "what it was told");
}

/// A watch draining for a nested watch that holds it through the watch between them alone is released
/// at once where that one is removed: a hop at rest, and while it reads a holder too, its burst one
/// that may run. The nested watch still reads.
#[test]
fn a_watch_between_two_nested_ones_removed_releases_the_outer() {
    let [b, p] = ["b", "p"].map(|name| Holder::Watch(watch_name(name)));
    for (events, holders) in [(NO_EVENTS, vec![p.clone()]), (ClassSet::CONTENT, vec![b, p])] {
        let mut harness = draining_through(events);
        let StateAccount::Draining { held_by, .. } = harness.watch("a").state(harness.now()) else {
            panic!("fixture: a drains")
        };
        assert_eq!(held_by.first, holders, "fixture: p holds a, through b");

        harness.detach("b");

        harness.advance(Duration::ZERO);
        assert_eq!(read_ms(&harness, "a"), 0, "b's removal releases a, held by {holders:?}");
        assert!(harness.watch("p").is_probing(), "while p still reads");
    }
}

/// A nested watch denied its anchor's read gives the anchor up, its burst with it, and holds nobody
/// from then on: the outer watch that drains for it, told nothing itself, is released in that step.
#[test]
fn a_nested_watch_denied_its_anchor_releases_the_outer_that_drains_for_it() {
    let mut harness = draining();

    harness.answer("child", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    assert_eq!(harness.watch("child").label(), StateLabel::Parked);
    assert_eq!(harness.watch("parent").label(), StateLabel::Batching);
}

/// A nested watch whose burst gives up at its ceiling, its every read wanting a resource, rests and
/// holds nobody from then on: the outer watch that drains for it is released in that step, its own
/// ceiling far off.
#[test]
fn a_nested_burst_that_gives_up_releases_the_outer_that_drains_for_it() {
    let mut child = request("child", "/src/mid/foo", DEFAULT_EVENTS);
    child.parameters.settle.max_settle = SETTLE * 2;
    let mut harness = draining_for(child);
    harness.advance(SETTLE * 2);
    assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "fixture: it drains still");

    harness.answer("child", ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }));

    assert_eq!(harness.watch("child").label(), StateLabel::Idle);
    assert_eq!(harness.watch("parent").label(), StateLabel::Batching);
}

/// A nested watch that runs a file at a time holds the outer watch by its view alone: its last run
/// was forced, and the command removed a directory, which no class of its mask announces, so its
/// baseline keeps what its view lacks. An overflow, the outer's own word of that lost in it, has
/// both read again, the nested burst asked for quiet by nothing. Its read concludes over a difference
/// that holds no file, so it starts no run, and its baseline moves to its view: the hold drops there,
/// before the burst ends, and the outer is released in that step.
#[test]
fn a_nested_burst_that_differs_and_starts_no_run_releases_the_outer() {
    let mut harness = Harness::new(["/o/w/a", "/o/w/d/"]);
    harness.attach(request("outer", "/o", ClassSet::STRUCTURE));
    harness.read("outer");
    // A bound inside the window: the deadline runs it before the closing read is due.
    let mut inner = request("inner", "/o/w", ClassSet::CONTENT);
    inner.parameters.settle.max_settle = SETTLE / 2;
    inner.parameters.spawn.scope = EffectScope::PerStableFile;
    harness.attach(inner);
    harness.read("inner");
    harness.edit(|disk| disk.write("/o/w/a", 1));
    harness.conclude("inner");
    harness.disk_mut().remove("/o/w/d");
    harness.end_run("inner", EffectOutcome::Ok);
    harness.read("inner");
    assert_eq!(harness.watch("inner").label(), StateLabel::Idle, "fixture: nothing is left owed");
    harness.overflow();
    harness.conclude("outer");
    assert_eq!(harness.watch("outer").label(), StateLabel::Draining, "fixture: it holds the outer");
    let StateAccount::Verifying { burst, .. } = harness.watch("inner").state(harness.now()) else {
        panic!("fixture: the inner reads: {:?}", harness.watch("inner").label())
    };
    assert_eq!(burst.opened, None, "fixture: nothing asked it for quiet");

    let concluded = harness.read("inner");

    assert!(concluded.effects.is_empty(), "{:?}", concluded.effects);
    assert_eq!(harness.watch("inner").label(), StateLabel::Idle);
    assert_eq!(harness.watch("outer").label(), StateLabel::Batching);
}

/// A nested watch whose anchor is replaced goes on holding the outer watch that drains for it: its
/// burst goes on over the directory it finds there in that step, and may run a command. `a` lists
/// `/src` alone, so nothing of the replacement is `a`'s to hear.
#[test]
fn a_nested_watch_whose_anchor_is_replaced_goes_on_holding_the_outer_that_drains_for_it() {
    let mut harness = draining_through(NO_EVENTS);

    harness.edit(|disk| {
        disk.rename("/src/mid/foo", "/old");
        disk.create("/src/mid/foo/");
    });

    assert_eq!(harness.watch("p").label(), StateLabel::Verifying, "p holds the new one");
    assert_eq!(harness.watch("a").label(), StateLabel::Draining, "a is held still");
}

/// A nested watch whose directory is replaced under its command, and again under the read after it:
/// that read's answer ends its burst, and the look the step then takes finds the second directory,
/// which it holds anew and asks for quiet. It lets go and takes hold inside one step, and what drains
/// is rested by the holds a step leaves, so the outer watch drains on, sent for no read. The watch
/// between them, parked on a denied read, holds nobody itself.
#[test]
fn a_nested_watch_that_lets_go_and_takes_hold_in_one_step_keeps_the_outer_held() {
    let mut harness = Harness::new(["/src/f", "/src/mid/foo/g"]);
    harness.step(watches(between(NO_EVENTS)));
    harness.answer("b", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    for name in ["a", "p"] {
        harness.read(name);
    }
    for file in ["/src/f", "/src/mid/foo/g"] {
        harness.edit(|disk| disk.write(file, 1));
    }
    harness.advance_to_read("a");
    harness.read("a");
    harness.read("p");
    assert_eq!(harness.watch("a").label(), StateLabel::Draining, "fixture: p's run holds it");
    harness.edit(|disk| {
        disk.remove("/src/mid/foo");
        disk.create("/src/mid/foo/");
    });
    harness.end_run("p", EffectOutcome::Ok);
    let read = harness.disk().probe(harness.request("p"));
    harness.disk_mut().remove("/src/mid/foo");
    harness.disk_mut().create("/src/mid/foo/");

    harness.answer("p", read);

    assert_eq!(harness.watch("p").label(), StateLabel::Verifying, "p holds the second directory");
    assert_eq!(harness.watch("a").label(), StateLabel::Draining, "a is held through it");
}

/// A nested watch on a directory holds the outer watch through a watch between them that takes files
/// by a pattern. A file put at that directory's name, which the pattern refuses, is the nested
/// watch's to hold, its burst going on over it, and the outer is released: nothing in its tree holds
/// it any longer. The watch between has read nothing, parked on a denied read, so its scan alone
/// says where its tree would reach.
#[test]
fn a_nested_directory_replaced_by_a_file_a_pattern_refuses_releases_the_outer() {
    let mut harness = Harness::new(["/p/f.rs", "/p/m/src/a"]);
    let rust = || SubtreeScan::builder().pattern(GlobPattern::compile("*.rs").expect("a glob"));
    let one_level = rust().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/p", ClassSet::CONTENT) });
    harness.read("outer");
    harness.attach(request("inner", "/p/m/src", ClassSet::CONTENT));
    harness.read("inner");
    harness.attach(WatchRequest { scan: rust().build(), ..request("middle", "/p/m", NO_EVENTS) });
    harness.answer("middle", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    for file in ["/p/f.rs", "/p/m/src/a"] {
        harness.edit(|disk| disk.write(file, 1));
    }
    harness.advance_to_read("outer");
    harness.read("outer");
    assert_eq!(harness.watch("outer").label(), StateLabel::Draining, "fixture: inner holds it");

    harness.edit(|disk| {
        disk.remove("/p/m/src");
        disk.create("/p/m/src");
    });

    assert_eq!(harness.watch("inner").label(), StateLabel::Verifying, "inner holds the file");
    assert_eq!(harness.watch("outer").label(), StateLabel::Batching, "outer is released");
}

/// `inner`'s command swaps its watched `/t/d` for another directory, and `outer` on `/t` reads the
/// swap: its commit asks for the watch of the slot `inner` is anchored at while the read after
/// `inner`'s run is in flight. That watch is on the new directory already, from the step that found
/// it there, though a step saw the name empty between the swap's two renames: the ask, kept, tells
/// `inner` nothing, and it runs once.
#[test]
fn a_nested_watch_whose_command_swaps_its_directory_runs_once_beside_an_outer_that_reads_it() {
    for seen_empty in [false, true] {
        let mut harness = Harness::new(["/t/d/a", "/ready/a"]);
        for (name, anchor) in [("outer", "/t"), ("inner", "/t/d")] {
            harness.attach(request(name, anchor, DEFAULT_EVENTS));
            harness.read(name);
        }
        harness.edit(|disk| disk.write("/t/d/a", 1));
        harness.conclude("inner");
        // Sent as inner's was: its own read of the write, which concludes on a run held back.
        harness.read("outer");

        harness.disk_mut().rename("/t/d", "/old");
        if seen_empty {
            harness.drain();
        }
        harness.edit(|disk| disk.rename("/ready", "/t/d"));
        harness.advance_to_read("outer");
        harness.end_run("inner", EffectOutcome::Ok);
        let asked = harness.watcher().asks().len();
        harness.read("outer");
        assert!(
            harness.watcher().asks()[asked..].contains(&Path::new("/t/d")),
            "fixture: outer's commit asks for the slot: {:?}",
            harness.watcher().asks()[asked..].to_vec(),
        );

        assert_eq!(harness.watch("inner").label(), StateLabel::Rebasing, "empty {seen_empty}");
        harness.read("inner");
        assert_eq!(harness.watch("inner").label(), StateLabel::Idle, "empty {seen_empty}");
    }
}

/// A watch between two nested ones replaced in place by an edit, while the outer drains through it:
/// its successor stands where it stood, so the outer stays held and reads nothing.
#[test]
fn a_watch_between_two_nested_ones_replaced_at_rest_keeps_the_outer_held() {
    let mut harness = draining_through(NO_EVENTS);

    harness.step(watches(between(ClassSet::METADATA)));

    harness.advance(Duration::ZERO);
    let StateAccount::Draining { held_by, .. } = harness.watch("a").state(harness.now()) else {
        panic!("b's edit releases a: {:?}", harness.watch("a").label())
    };
    let p = Sample { count: 1, first: vec![Holder::Watch(watch_name("p"))] };
    assert_eq!(held_by, p, "p holds a, through b's successor");
}

/// A watch between two nested ones, removed while its own command runs, holds the outer by its run
/// alone: its removal cuts the nested watch's chain to the outer, and the run's end releases the
/// outer, the nested watch still reading. `b` hears its files' content, and a write beside `p`'s
/// tree runs it.
#[test]
fn a_watch_between_two_nested_ones_removed_mid_run_holds_the_outer_by_its_run() {
    let mut harness = Harness::new(["/src/f", "/src/mid/g", "/src/mid/foo/h"]);
    harness.step(watches(between(ClassSet::CONTENT)));
    for name in ["a", "b", "p"] {
        harness.read(name);
    }
    harness.edit(|disk| disk.write("/src/mid/g", 1));
    harness.conclude("b");
    for file in ["/src/mid/foo/h", "/src/f"] {
        harness.edit(|disk| disk.write(file, 1));
    }
    harness.conclude("a");
    let held_by = |harness: &Harness| match harness.watch("a").state(harness.now()) {
        StateAccount::Draining { held_by, .. } => held_by,
        other => panic!("a drains: {other:?}"),
    };
    let watches = [Holder::Watch(watch_name("b")), Holder::Watch(watch_name("p"))];
    assert_eq!(held_by(&harness), Sample { count: 2, first: watches.to_vec() }, "fixture");

    harness.detach("b");

    let removed = Sample { count: 1, first: vec![Holder::Removed(watch_name("b"))] };
    assert_eq!(held_by(&harness), removed, "b's run alone holds a: p's chain went with b");
    harness.end_run("b", EffectOutcome::Ok);
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "a"), 0, "b's run's end releases a");
    assert!(harness.watch("p").is_probing(), "while p still reads");
}

/// A watch draining for a nested watch through a match between them is released by the pass that
/// reaps the match. The match's loss alone releases nothing, its watch waiting for its anchor a hop
/// still. `outer` lists two levels, so `inner` holds it through the match alone, and hears its files'
/// content alone, so neither the departure nor the listing wakes it.
#[test]
fn a_vanished_match_between_two_nested_watches_releases_the_outer() {
    let mut harness = Harness::new(["/p/f", "/p/m/in/src/a"]);
    let two_levels = SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build();
    harness.attach(WatchRequest { scan: two_levels, ..request("outer", "/p", ClassSet::CONTENT) });
    harness.read("outer");
    harness.attach(request("inner", "/p/m/in/src", ClassSet::CONTENT));
    harness.read("inner");
    harness.attach(discovery_request("dyn", "/p/*/in"));
    harness.read("dyn");
    harness.read("dyn@/p/m/in");
    harness.edit(|disk| disk.write("/p/m/in/src/a", 1));
    harness.conclude("inner");
    harness.edit(|disk| disk.write("/p/f", 1));
    harness.conclude("outer");

    harness.edit(|disk| disk.remove("/p/m/in"));
    let StateAccount::Draining { held_by, .. } = harness.watch("outer").state(harness.now()) else {
        panic!("the match's loss releases nothing: {:?}", harness.watch("outer").label())
    };
    let inner = Sample { count: 1, first: vec![Holder::Watch(watch_name("inner"))] };
    assert_eq!(held_by, inner, "inner holds it through the waiting match");

    harness.conclude("dyn");

    assert!(harness.engine().watch("dyn@/p/m/in").is_none(), "the pass reaps the match");
    harness.advance(Duration::ZERO);
    assert_eq!(read_ms(&harness, "outer"), 0, "the match's reap releases outer");
}

/// The child runs, and is removed while its command runs: its run is kept past it, said running at
/// the removal, and holds no claim, so its anchor refusing its watch and an overflow reach nothing
/// of it. The parent, which drained for it, drains on, held by the run, said removed; the command's
/// end, failed, says the run's end under the child's name, then that nothing of it is left, and
/// releases the parent.
#[test]
fn a_child_removed_mid_run_then_refused_at_its_anchor() {
    let mut harness = draining();
    harness.conclude("child");
    let child = harness.watch("child").reference();
    let removal = harness.detach("child");
    assert_eq!(detached(&removal), [(child.clone(), DetachReason::Removed, Some(NonZeroU32::MIN))]);
    // The refusal lasts, so no ask need take it: an answer set for the next ask trips the watcher
    // where none comes.
    harness.watcher_mut().refuse("/src/mid/foo", PRESSURE);

    let overflowed = harness.overflow();

    assert_eq!(overflowed.diagnostics[..], [Diagnostic::SensorOverflow], "its line alone");
    let StateAccount::Draining { held_by, .. } = harness.watch("parent").state(harness.now())
    else {
        panic!("the parent drains on: {:?}", harness.watch("parent").label())
    };
    assert_eq!(held_by, Sample { count: 1, first: vec![Holder::Removed(watch_name("child"))] });
    let outcome = EffectOutcome::Failed(Termination::Exit { code: 1 });
    let ended = harness.end_run("child", outcome);
    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 1 } };
    let commands = NonZeroU32::MIN;
    let failed = Diagnostic::RunFailed { watch: child.clone(), commands, failures };
    let reaped = Diagnostic::WatchReaped { watch: child };
    assert_eq!(ended.diagnostics[..], [failed, reaped]);
    assert_eq!(harness.watch("parent").label(), StateLabel::Batching, "released at the run's end");
}

/// A nested watch's run holds an outer watch back through the watch between them before that one
/// has read, and where it holds no anchor at all: the holder's anchor is read as the kind its watch
/// holds, and each hop as a directory, for another anchor lies below it. `outer` lists its anchor
/// alone, so no read has listed `src`; and both take files by a pattern that a directory passes and
/// that `src` and `m`, read as files, would not.
#[test]
fn a_nested_run_holds_an_outer_watch_through_a_watch_between_that_has_not_read() {
    for parked in [false, true] {
        let mut harness = Harness::new(["/p/f.rs", "/p/m/src/a"]);
        let rust = || SubtreeScan::builder().pattern(GlobPattern::compile("*.rs").expect("a glob"));
        let one_level = rust().max_depth(NonZeroU32::new(1)).build();
        harness.attach(WatchRequest { scan: one_level, ..request("outer", "/p", DEFAULT_EVENTS) });
        harness.read("outer");
        harness.attach(request("inner", "/p/m/src", ClassSet::CONTENT));
        harness.read("inner");
        let between = WatchRequest { scan: rust().build(), ..request("middle", "/p/m", NO_EVENTS) };
        harness.attach(between);
        if parked {
            harness.answer("middle", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        }
        let middle = if parked { StateLabel::Parked } else { StateLabel::Verifying };
        assert_eq!(
            harness.watch("middle").label(),
            middle,
            "fixture: no read of it has listed src"
        );

        harness.edit(|disk| disk.write("/p/m/src/a", 1));
        harness.conclude("inner");
        assert_eq!(harness.watch("inner").label(), StateLabel::Awaiting, "fixture: inner runs");

        harness.edit(|disk| disk.write("/p/f.rs", 1));
        let concluded = harness.conclude("outer");

        assert_eq!(harness.watch("outer").label(), StateLabel::Draining, "middle {middle:?}");
        assert!(concluded.effects.is_empty(), "its run waits for inner's");
    }
}

/// A watch on a file, removed while its command runs, holds back an outer watch whose `pattern` takes
/// the file, and none whose `pattern` refuses it: the run holds as the file its watch held, where
/// read as a directory `notes.txt` would pass the pattern and hold. `outer` hears its files' metadata
/// alone and `inner` its file's content, so each change wakes one of them.
#[test]
fn a_removed_file_watchs_run_holds_by_the_kind_it_held() {
    for (file, taken) in [("/p/a.rs", true), ("/p/notes.txt", false)] {
        let mut harness = Harness::new(["/p/f.rs", file]);
        let rust = SubtreeScan::builder().pattern(GlobPattern::compile("*.rs").expect("a glob"));
        harness.attach(WatchRequest {
            scan: rust.build(),
            ..request("outer", "/p", ClassSet::METADATA)
        });
        harness.read("outer");
        harness.attach(request("inner", file, ClassSet::CONTENT));
        harness.read("inner");
        harness.edit(|disk| disk.write(file, 1));
        harness.conclude("inner");
        assert_eq!(harness.watch("inner").label(), StateLabel::Awaiting, "fixture: inner runs");
        harness.detach("inner");

        harness.edit(|disk| {
            disk.write("/p/f.rs", 1);
            disk.chmod("/p/f.rs");
        });
        harness.conclude("outer");

        let removed = Sample { count: 1, first: vec![Holder::Removed(watch_name("inner"))] };
        match (taken, harness.watch("outer").state(harness.now())) {
            (true, StateAccount::Draining { held_by, .. }) => {
                assert_eq!(held_by, removed, "{file}");
            }
            (false, StateAccount::Awaiting { .. }) => {}
            (_, other) => panic!("{file}: {other:?}"),
        }
    }
}

/// `w` on `/p/w` runs, and is removed while its command runs. A watch attached then under its name
/// waits for that command, held by its run, said removed, through the sweep that follows another
/// watch's removal, and released at the run's end: at `w`'s place, and at `/p`, whose scan takes
/// it, where the run holds it once, by its name and by its place. One of another name at `w`'s place
/// runs beside it. Each hears its files' content.
#[test]
fn a_watch_attached_under_the_name_of_a_run_still_out_waits_for_it() {
    for (name, anchor, held) in [("w", "/p/w", true), ("v", "/p/w", false), ("w", "/p", true)] {
        let mut harness = Harness::new(["/p/w/f", "/p/w/g"]);
        harness.attach(request("elsewhere", "/q", NO_EVENTS));
        harness.attach(request("w", "/p/w", ClassSet::CONTENT));
        harness.read("w");
        harness.edit(|disk| disk.write("/p/w/f", 1));
        harness.conclude("w");
        harness.detach("w");
        harness.attach(request(name, anchor, ClassSet::CONTENT));
        harness.read(name);

        harness.edit(|disk| disk.write("/p/w/g", 1));
        harness.conclude(name);

        let removed = Sample { count: 1, first: vec![Holder::Removed(watch_name("w"))] };
        match (held, harness.watch(name).state(harness.now())) {
            (true, StateAccount::Draining { held_by, .. }) => {
                assert_eq!(held_by, removed, "{name} on {anchor}");
            }
            (false, StateAccount::Awaiting { .. }) => continue,
            (_, other) => panic!("{name} on {anchor}: {other:?}"),
        }
        harness.detach("elsewhere");
        assert_eq!(harness.watch(name).label(), StateLabel::Draining, "a sweep keeps {name} held");
        harness.end_run("w", EffectOutcome::Ok);
        harness.advance(Duration::ZERO);
        assert_eq!(read_ms(&harness, name), 0, "the run's end releases {name} on {anchor}");
    }
}

/// Two watches on one anchor share the anchor's watch, which the second's claim asks for again. A
/// change there wakes both, and each reads it itself, again where a second change meets both reads
/// in flight: a read of one tree stands in for none of the other's.
#[test]
fn co_located_trees_each_read_a_change_at_their_anchor() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("a", "/src", DEFAULT_EVENTS));
    harness.read("a");
    let asked = harness.watcher().asks().len();
    harness.attach(request("b", "/src", DEFAULT_EVENTS));
    harness.read("b");
    assert_eq!(harness.watcher().asks()[asked..], ["/src"], "b's claim asks");

    harness.edit(|disk| disk.create("/src/x"));
    harness.advance(Duration::ZERO);
    for name in ["a", "b"] {
        assert_eq!(chains(&harness, name), [Path::new("/src")], "{name} reads the change");
    }

    harness.edit(|disk| disk.create("/src/y"));
    for name in ["a", "b"] {
        harness.read(name);
    }
    harness.advance(Duration::ZERO);
    for name in ["a", "b"] {
        assert_eq!(chains(&harness, name), [Path::new("/src")], "{name} reads the second");
    }
}

/// An overflow while a watch drains keeps its place, and its reconfirm reads the whole subtree, where
/// without one it reads what it was told
/// (`interposing_covering_watch_mid_burst_does_not_strand_draining_ancestor`); the nested watch,
/// still proving its quiet, is reseeded in place, reading its whole subtree at once. Its end releases
/// the draining watch, whose view the overflow kept.
#[test]
fn global_overflow_keeps_a_draining_ancestor_owing_its_reconfirm_the_whole_subtree() {
    let mut harness = draining();

    harness.overflow();

    assert_eq!(harness.watch("parent").label(), StateLabel::Draining, "the parent keeps its place");
    assert!(reads_whole(&harness, "child"), "the child reseeded: {:?}", harness.request("child"));
    harness.conclude("child");
    harness.end_run("child", EffectOutcome::Ok);
    harness.advance(Duration::ZERO);
    assert!(reads_whole(&harness, "parent"), "its reconfirm: {:?}", harness.request("parent"));
    assert!(harness.watch("parent").view().is_some(), "its view kept across the overflow");
}

/// A watch hears of no directory above the one it stands on, but from another watch that finds one
/// gone: `outer` on `/a`, whatever it hears and however few of its levels it lists, as it reads its
/// tree, for `/a/b`, or as its own path goes from under it. `inner`, two names or more below what
/// left, is told in that step: it waits for the name, or holds what was made again at its path. An
/// `outer` that hears no listing reads its tree as `f` changes.
#[test]
fn a_directory_an_outer_watch_finds_gone_is_told_to_a_watch_nested_below_it() {
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let hears = |events| request("outer", "/a", events);
    for outer in [
        hears(DEFAULT_EVENTS),
        hears(ClassSet::STRUCTURE),
        hears(ClassSet::CONTENT),
        hears(ClassSet::METADATA),
        WatchRequest { scan: one_level, ..hears(DEFAULT_EVENTS) },
    ] {
        for (left, awaits, under) in [("/a/b", "b", "/a"), ("/a", "a", "/")] {
            for remade in [false, true] {
                let mut harness = Harness::new(["/a/b/c/w/", "/a/f"]);
                for watch in [outer.clone(), request("inner", "/a/b/c/w", DEFAULT_EVENTS)] {
                    let name = watch.name.clone();
                    harness.attach(watch);
                    harness.read(&name);
                }

                harness.edit(|disk| {
                    disk.write("/a/f", 1);
                    disk.chmod("/a/f");
                    disk.rename(left, "/left");
                    for made in ["/a/", "/a/b/", "/a/b/c/", "/a/b/c/w/"] {
                        if remade && made.starts_with(left) {
                            disk.create(made);
                        }
                    }
                });
                if left == "/a/b" {
                    harness.advance_to_read("outer");
                    harness.read("outer");
                }

                let inner = harness.watch("inner").state(harness.now());
                let (awaits, under) = (awaits.into(), path(under));
                let waiting = StateAccount::Pending { awaits, under, unwatchable: None };
                let told = if remade {
                    matches!(inner, StateAccount::Verifying { .. })
                } else {
                    inner == waiting
                };
                assert!(told, "{left} left, made again {remade}: {inner:?} below {outer:?}");
            }
        }
    }
}

/// A step's files are asked for before any of its watches looks down its path. `outer`, which lists
/// `/a` alone, reads another directory at `/a/b` and a file made beside it; `inner`, told so in that
/// step, looks, and has the directory it finds at its own path asked for: after the file.
#[test]
fn a_steps_files_are_asked_for_before_its_watches_look() {
    let mut harness = Harness::new(["/a/b/c/w/"]);
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(WatchRequest { scan: one_level, ..request("outer", "/a", DEFAULT_EVENTS) });
    harness.read("outer");
    harness.attach(request("inner", "/a/b/c/w", DEFAULT_EVENTS));
    harness.read("inner");
    harness.edit(|disk| {
        disk.rename("/a/b", "/left");
        for made in ["/a/b/", "/a/b/c/", "/a/b/c/w/", "/a/f"] {
            disk.create(made);
        }
    });
    harness.advance_to_read("outer");
    let asked = harness.watcher().asks().len();

    harness.read("outer");

    assert_eq!(harness.watcher().asks()[asked..], ["/a/b/c", "/a/f", "/a/b/c/w"]);
}

/// Another directory that an outer watch reads at its own path took all below the last one along,
/// what the outer leaves out among it: `inner`, in a hidden directory, is told as that read answers,
/// whatever the outer hears, and is asked for nothing by a read of the directory it held. The outer's
/// path is swapped while its command runs, and the read after the run finds the new one; or a
/// directory two names above it is, which it hears nothing of, and it reads as the files it knew
/// change where they went.
#[test]
fn another_directory_an_outer_watch_reads_is_told_to_a_watch_in_what_it_leaves_out() {
    let paths = ["/v/", "/v/x/", "/v/x/y/", "/v/x/y/f", "/v/x/y/.d/", "/v/x/y/.d/w/"];
    let swap = |disk: &mut Disk, at: &str| {
        disk.rename(at, "/left");
        for made in paths.iter().filter(|made| made.starts_with(at)) {
            disk.create(made);
        }
    };
    let change = |disk: &mut Disk, at: &str| {
        disk.create(&format!("{at}/made"));
        disk.write(&format!("{at}/f"), 1);
        disk.chmod(&format!("{at}/f"));
    };
    for events in [DEFAULT_EVENTS, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA] {
        for runs in [true, false] {
            let mut harness = Harness::new(paths);
            harness.attach(request("outer", "/v/x/y", events));
            harness.read("outer");
            harness.attach(request("inner", "/v/x/y/.d/w", DEFAULT_EVENTS));
            harness.read("inner");
            if runs {
                harness.edit(|disk| change(disk, "/v/x/y"));
                let asked = harness.watcher().asks().len();
                harness.conclude("outer");
                assert!(!harness.watcher().asks()[asked..].contains(&Path::new("/v/x/y/.d")));
                harness.edit(|disk| swap(disk, "/v/x/y"));
                harness.end_run("outer", EffectOutcome::Ok);
            } else {
                harness.edit(|disk| {
                    swap(disk, "/v");
                    change(disk, "/left/x/y");
                });
                harness.advance_to_read("outer");
            }
            assert_eq!(harness.watch("inner").label(), StateLabel::Idle, "fixture: told nothing");

            harness.read("outer");

            let told = harness.watch("inner").label();
            assert_eq!(told, StateLabel::Verifying, "{events:?}, a run {runs}");
        }
    }
}

/// On Linux a removed directory that a process sits in says nothing until that leaves, so its
/// listing's is the one word of it. `outer`, which lists `/a` alone, reads there that `b` went, and
/// the watch at that name is asked for again, `inner` anchored at it or standing on it.
#[test]
fn a_removal_its_listing_alone_says_is_told_to_whoever_leans_on_the_name() {
    for anchor in ["/a/b", "/a/b/w"] {
        let mut harness = Harness::new(["/a/b/w/"]);
        let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
        harness.attach(WatchRequest { scan: one_level, ..request("outer", "/a", DEFAULT_EVENTS) });
        harness.read("outer");
        harness.attach(request("inner", anchor, DEFAULT_EVENTS));
        harness.read("inner");
        harness.disk_mut().remove("/a/b");
        let listing = harness.watcher_mut().drain().pop().expect("`/a`'s, told last");

        harness.step(Input::WatcherEvents(vec![listing]));
        assert_eq!(harness.watch("inner").label(), StateLabel::Idle, "fixture: told nothing");
        harness.advance_to_read("outer");
        harness.read("outer");

        let waiting =
            StateAccount::Pending { awaits: "b".into(), under: path("/a"), unwatchable: None };
        assert_eq!(harness.watch("inner").state(harness.now()), waiting, "{anchor}");
    }
}

/// An outer watch refused its read, a directory above its path closed, lets its view go and has found
/// nothing of the names in it, whatever it hears: `inner`, which waits in one of its directories,
/// is asked for nothing there, where the ask would be refused too and park it.
#[test]
fn an_outer_watch_refused_its_tree_leaves_a_watch_waiting_in_it_where_it_stands() {
    for events in [DEFAULT_EVENTS, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA] {
        let mut harness = Harness::new(["/p/a/b/", "/p/a/f"]);
        harness.attach(request("outer", "/p/a", events));
        harness.read("outer");
        harness.attach(request("inner", "/p/a/b/w", DEFAULT_EVENTS));
        harness.edit(|disk| {
            disk.create("/p/a/g");
            disk.write("/p/a/f", 1);
            disk.chmod("/p/a/f");
            disk.close("/p");
        });
        harness.advance_to_read("outer");

        harness.read("outer");

        assert_eq!(harness.watch("outer").label(), StateLabel::Parked, "{events:?}");
        let waiting =
            StateAccount::Pending { awaits: "w".into(), under: path("/p/a/b"), unwatchable: None };
        assert_eq!(harness.watch("inner").state(harness.now()), waiting, "{events:?}");
    }
}
