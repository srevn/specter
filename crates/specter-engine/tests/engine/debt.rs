//! What a burst that gave up at its ceiling was told, left owed by its watch's view, so that the
//! region it named cannot stand on a stale baseline once the obstruction heals. It rides the next
//! burst's read, never a poll: giving up is to stop reading.

use super::{chains, path, reads_whole, request, undischarged, unreadable};
use specter_core::{
    ClassSet, Diagnostic, FsEvent, LossyPath, ProbeFailure, ProbeOutcome, ScopeAccount,
    StateAccount, StateLabel, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE};
use specter_engine::{Input, StepOutput, TreeSnapshot};
use std::path::Path;
use std::time::Duration;

/// `test` on `/src`, hearing both classes of its subtree's proof, its burst over a write to `a`
/// abandoned at its deadline: every read it sent met `locked`, made beside `a`, which it may not
/// read. The harness, and the step whose answer abandoned it.
fn abandoned() -> (Harness, StepOutput) {
    let mut harness = Harness::new(["/src/a", "/src/b"]);
    harness.attach(request("test", "/src", DEFAULT_EVENTS));
    harness.read("test");
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.disk_mut().create("/src/locked/");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    // Its look meets `locked`; its closing read, sent a settle on, is in flight when its deadline
    // falls, and its answer is the burst's last.
    harness.advance_to_read("test");
    harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));
    harness.advance(MAX_SETTLE);
    let abandon =
        harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));
    (harness, abandon)
}

/// A burst whose every read meets a directory it may not read abandons at its deadline, loudly: the
/// directory named, nothing committed, what it was told left owed. A later, unrelated change at `b`
/// opens a fresh burst, whose closing read reads the owed `a` chain beside its own, and whose answer,
/// the obstruction healed, runs the change the abandoned burst witnessed.
#[test]
fn what_an_abandoned_burst_left_owed_rides_the_next_bursts_read_and_runs() {
    let (mut harness, abandon) = abandoned();
    let watch = harness.watch("test").id();
    let locked = LossyPath::from(Path::new("/src/locked"));
    assert!(
        abandon.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::QuiescenceCeilingUnreadable { watch: reference, first_unread }
                if reference.id == watch && *first_unread == locked
        )),
        "the abandon names the directory: {:?}",
        abandon.diagnostics,
    );
    let test = harness.watch("test");
    assert_eq!(test.label(), StateLabel::Idle, "the abandon finishes the burst");
    let Some(TreeSnapshot::Dir(view)) = test.view() else { panic!("a listing: {:?}", test.view()) };
    assert!(!view.entries().contains_key("locked"), "no directory it could not read is committed");

    harness.advance(Duration::from_secs(5));
    harness.disk_mut().write("/src/b", 1);
    harness.inject("/src/b", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("test");
    let read = chains(&harness, "test");
    assert!(
        read.contains(&Path::new("/src/a")),
        "the owed chain rides the next burst's read: {read:?}"
    );

    // What an earlier burst was told is this one's to read, not its announcement: `a` written is a
    // change it shows that no event of this burst announced, so the window reopens, and the read a
    // settle on runs it.
    let reopened = harness.read("test");
    assert!(reopened.effects().is_empty(), "a change no event of this burst announced reopens");
    let fired = harness.conclude("test");
    assert!(!fired.effects().is_empty(), "the witnessed change runs once the obstruction heals");
}

/// A directory no walk can read is named once a burst: not again as a burst gives up over it, and
/// again by the next burst whose read meets it.
#[test]
fn a_directory_that_stays_closed_is_named_again_by_the_next_burst() {
    let (mut harness, abandon) = abandoned();
    assert_eq!(unreadable(&abandon), [], "its burst named it already");
    harness.disk_mut().write("/src/b", 1);
    harness.inject("/src/b", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("test");

    let unread =
        harness.answer("test", undischarged(&harness, harness.request("test"), ["/src/locked"]));

    assert_eq!(unreadable(&unread), [path("/src/locked")]);
}

/// A burst that gives up names the first directory it could not read, in path order, whether its
/// last read met its window closed or a write said inside that read held it open.
#[test]
fn a_burst_that_gives_up_names_the_first_unread_directory_in_path_order() {
    for written in [false, true] {
        let mut harness = Harness::new(["/src/a"]);
        harness.attach(request("test", "/src", DEFAULT_EVENTS));
        harness.read("test");
        for dir in ["/src/y/", "/src/x/"] {
            harness.disk_mut().create(dir);
        }
        harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance_to_read("test");
        let sealed = ["/src/y", "/src/x"];
        harness.answer("test", undischarged(&harness, harness.request("test"), sealed));
        harness.advance(MAX_SETTLE);
        if written {
            harness.disk_mut().write("/src/a", 1);
            harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
        }

        let last = harness.answer("test", undischarged(&harness, harness.request("test"), sealed));

        let line = Diagnostic::QuiescenceCeilingUnreadable {
            watch: harness.watch("test").reference(),
            first_unread: LossyPath::from(Path::new("/src/x")),
        };
        assert!(last.diagnostics.contains(&line), "written {written}: {:?}", last.diagnostics);
    }
}

/// What an abandoned burst left owed testifies to a change no run answered: the Seed born over it —
/// here an overflow's reseed — is asked for quiet by it, so its window is open from its birth and
/// it rests on its first read for a closing read a `settle` on, where a Seed nothing asked for quiet
/// concludes on its first. That conclusion runs where its view differs from its baseline.
#[test]
fn what_is_left_owed_opens_the_window_of_the_seed_born_over_it() {
    let (mut harness, _) = abandoned();
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "abandoned");

    harness.advance(Duration::from_secs(1));
    harness.step(Input::SensorOverflow);
    let StateAccount::Verifying { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("a Seed reads at its birth: {:?}", harness.watch("test").state(harness.now()))
    };
    assert!(
        matches!(burst.opened, Some(WindowAccount { opened_path: None, .. })),
        "what is owed opens the Seed's window, at no one entry: {:?}",
        burst.opened,
    );

    let rested = harness.read("test");
    assert!(rested.effects().is_empty(), "the Seed rests on its first read");
    assert_eq!(harness.watch("test").label(), StateLabel::Batching);
    let ran = harness.conclude("test");
    assert_eq!(ran.effects().len(), 1, "its conclusion runs: the write to `a` was never read");
}

/// A watch whose first read gave up holds no view and owes the whole tree a read: the next change
/// it hears has it read whole at once, its window open where that change was heard.
#[test]
fn a_change_at_a_watch_whose_first_read_gave_up_reads_it_whole_at_once() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("test", "/src", DEFAULT_EVENTS));
    harness.advance(MAX_SETTLE);
    harness.answer("test", ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 }));
    let gave_up = StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) };
    assert_eq!(harness.watch("test").state(harness.now()), gave_up);
    harness.disk_mut().create("/src/b");

    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    let StateAccount::Verifying { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("it reads at once: {:?}", harness.watch("test").state(harness.now()))
    };
    let heard = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/src")),
    };
    assert_eq!(burst.opened, Some(heard));
    assert!(reads_whole(&harness, "test"), "{:?}", harness.request("test"));
}
