//! A standing obligation: what a burst that abandoned at its ceiling was told, parked with its watch,
//! so that the region it named cannot stand on a stale baseline once the obstruction heals. It rides
//! the next burst's read, never a poll: the park keeps the abandon's intent to stop reading.

use super::undischarged;
use specter_core::{
    ClassSet, Diagnostic, FsEvent, LossyPath, ProbeRequest, ProofObligation, StateLabel,
    SubAttachAnchor, SubAttachRequest, TreeSnapshot, WatchState, WindowAccount,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, anchor_request};
use specter_engine::{Input, StepOutput};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `test` on `/src`, hearing both classes of its subtree's proof, its burst over a write to `a`
/// abandoned at its deadline: every read it sent met `locked`, made beside `a`, which it may not
/// read. The harness, and the step whose answer abandoned it.
fn abandoned() -> (Harness, StepOutput) {
    let mut harness = Harness::new(["/src/a", "/src/b"]);
    let anchor = SubAttachAnchor::Path(PathBuf::from("/src"));
    harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("test", anchor) });
    harness.read("test");
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.disk_mut().create("/src/locked/");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    // Its look meets `locked`; its closing read, sent a settle on, is in flight when its deadline
    // falls, and its answer is the burst's last.
    harness.advance_to_read("test");
    harness.answer("test", undischarged(&harness, harness.request("test"), "/src/locked"));
    harness.advance(MAX_SETTLE);
    let abandon =
        harness.answer("test", undischarged(&harness, harness.request("test"), "/src/locked"));
    (harness, abandon)
}

/// A burst whose every read meets a directory it may not read abandons at its deadline, loudly: the
/// directory named, nothing committed, what it was told parked. A later, unrelated change at `b`
/// opens a fresh burst, whose closing read reads the parked `a` chain beside its own, and whose
/// answer, the obstruction healed, runs the change the abandoned burst witnessed.
#[test]
fn abandoned_burst_evidence_rides_next_bursts_obligation_and_fires() {
    let (mut harness, abandon) = abandoned();
    let profile = harness.watch("test").profile();
    let locked = LossyPath::from(Path::new("/src/locked"));
    assert!(
        abandon.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::QuiescenceCeilingUnreadable { profile: p, first_unread }
                if *p == profile && *first_unread == locked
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
    let ProbeRequest::Subtree { obligation: ProofObligation::Chains(chains), .. } =
        harness.request("test")
    else {
        panic!("a mask that hears both classes reads chains: {:?}", harness.request("test"))
    };
    assert!(
        chains.iter().any(|chain| **chain == *Path::new("/src/a")),
        "the parked chain rides the next burst's read: {chains:?}",
    );

    // What an earlier burst was told is this one's to read, not its announcement: `a` written is a
    // change it shows that no event of this burst announced, so the window reopens, and the read a
    // settle on runs it.
    let reopened = harness.read("test");
    assert!(reopened.effects().is_empty(), "a change no event of this burst announced reopens");
    let fired = harness.conclude("test");
    assert!(!fired.effects().is_empty(), "the witnessed change runs once the obstruction heals");
}

/// Evidence an abandoned burst parked testifies to a change no run answered: the Seed born over it
/// — here an overflow's reseed — is asked for quiet by it, so its window is open from its birth and
/// it rests on its first read for a closing read a `settle` on, where a Seed nothing asked for quiet
/// concludes on its first. That conclusion runs where its view differs from its baseline.
#[test]
fn parked_evidence_opens_the_window_of_the_seed_born_over_it() {
    let (mut harness, _) = abandoned();
    assert_eq!(harness.watch("test").label(), StateLabel::Idle, "abandoned");

    harness.advance(Duration::from_secs(1));
    harness.step(Input::SensorOverflow);
    let WatchState::Verifying { burst, .. } = harness.watch("test").state(harness.now()) else {
        panic!("a Seed reads at its birth: {:?}", harness.watch("test").state(harness.now()))
    };
    assert!(
        matches!(burst.opened, Some(WindowAccount { opened_path: None, .. })),
        "the parked evidence opens the Seed's window, at no one entry: {:?}",
        burst.opened,
    );

    let rested = harness.read("test");
    assert!(rested.effects().is_empty(), "the Seed rests on its first read");
    assert_eq!(harness.watch("test").label(), StateLabel::Batching);
    let ran = harness.conclude("test");
    assert_eq!(ran.effects().len(), 1, "its conclusion runs: the write to `a` was never read");
}
