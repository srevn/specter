//! A watch a refusal stopped — a read that could not read its anchor, a watch the kernel refused —
//! reads `parked`: it rests on the directory above what refused it, and a change there or at its
//! own anchor's name, or an overflow, sends it down its path again. A read that fails for want of a
//! resource is no refusal: the watch keeps its anchor.

use super::{lifted, path, said};
use specter_core::{
    ClassSet, Departure, DescentWitness, Diagnostic, EffectOutcome, FsEvent, ProbeFailure,
    ProbeOutcome, StateAccount, StateLabel, WatchFailure, WatchRefusal, WatchRequest,
};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request};

/// The fixtures' watch `name` on `anchor`, hearing its files' content.
fn request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest { events: ClassSet::CONTENT, ..anchor_request(name, anchor) }
}

/// `P` on `/w`, a directory, its Seed's read in flight.
fn seeding() -> Harness {
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request("P", "/w"));
    harness
}

/// [`seeding`] at rest, a write to `a` heard, and the closing read it rests for in flight.
fn reading() -> Harness {
    let mut harness = seeding();
    harness.read("P");
    harness.disk_mut().write("/w/a", 1);
    harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("P");
    harness
}

/// [`reading`]'s run ended: the read after it, which a mask hearing no listing takes, in flight.
fn rebasing() -> Harness {
    let mut harness = reading();
    harness.conclude("P");
    harness.end_run("P", EffectOutcome::Ok);
    harness
}

/// A read denied at its anchor, a Seed's, a closing read or the one after a run, rests the watch on
/// that denial: it says the read failed and that the watch is parked, on no refusal of the anchor's
/// watch, and nothing besides. The denial is the read's answer, so none is left to cancel.
#[test]
fn a_read_denied_at_its_anchor_rests_the_watch_on_the_denial() {
    for mut harness in [seeding(), reading(), rebasing()] {
        let denied = harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        assert!(denied.probe_ops.is_empty(), "{:?}", denied.probe_ops);
        assert!(
            matches!(
                denied.diagnostics[..],
                [Diagnostic::ProbeFailed { .. }, Diagnostic::WatchParked { refusal: None, .. }]
            ),
            "{:?}",
            denied.diagnostics
        );
    }
}

/// A parked watch whose anchor another watch keeps watched hears its anchor's own changes: an entry
/// made there sends it down its path, and it finds its anchor in that step, said as a wait lifted,
/// never a run. The refusal's own release, which narrows that watch on the object it stands on, ends
/// nothing.
#[test]
fn a_change_at_a_parked_watchs_own_anchor_finds_it_and_runs_nothing() {
    let mut harness = Harness::new(["/var/log/app/", "/var/log/syslog"]);
    // `R`'s anchor is under `P`'s: its claim above its anchor holds `/var/log` once `P` parks.
    harness.attach(request("R", "/var/log/app"));
    harness.read("R");
    harness.attach(request("P", "/var/log"));
    harness.read("P");
    harness.disk_mut().write("/var/log/syslog", 1);
    harness.inject("/var/log/syslog", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("P");

    harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE), "narrowed to R's claim above its anchor");

    harness.disk_mut().create("/var/log/new");
    let found = harness.inject("/var/log", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(lifted(&found), Some((StateLabel::Parked, DescentWitness::Unobserved)));
    assert!(found.effects.is_empty(), "a wait lifts into a Seed, never a run");
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "its Seed reads the anchor");
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE | ClassSet::CONTENT), "its anchor's claim back");
}

/// A parked watch whose anchor another watch's view keeps watched is sent down its path by its
/// anchor's departure: `/var/log`, swapped for a new directory, is found in that step, said as a
/// wait lifted.
#[test]
fn a_departure_of_a_parked_watchs_own_anchor_finds_what_took_its_name() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request("T", "/var") });
    harness.read("T");
    harness.attach(request("P", "/var/log"));
    harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);
    harness.disk_mut().rename("/var/log", "/var/old");
    harness.disk_mut().create("/var/log/");

    let departed = harness.inject("/var/log", FsEvent::Gone(Departure::Renamed));

    assert_eq!(lifted(&departed), Some((StateLabel::Parked, DescentWitness::Unobserved)));
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "its Seed reads the anchor");
}

/// An overflow sends a parked watch down its path, where it reseeds a watch at rest, and the anchor
/// it finds is watched again for it: a Seed over a tree it no longer watched would stand a baseline
/// no read vouched for. Here `outer`'s first read lists `src`, whose watch its view's claim widens
/// to its listing, and the kernel refuses the widening once.
#[test]
fn an_overflow_sends_a_parked_watch_down_its_path() {
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(request("P", "/watch/src"));
    harness.read("P");
    harness.attach(WatchRequest { events: ClassSet::STRUCTURE, ..request("outer", "/watch") });
    harness.refuse_next("/watch/src", PRESSURE);
    harness.read("outer");
    let parked = StateAccount::Parked { resumes_at: Some(path("/watch")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);

    let overflowed = harness.step(Input::SensorOverflow);

    assert_eq!(lifted(&overflowed), Some((StateLabel::Parked, DescentWitness::Unobserved)));
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "its Seed reads the anchor");
    assert_eq!(harness.watch("outer").label(), StateLabel::Verifying, "the rest reseeds");
    let watched = harness.watcher().watched("/watch/src");
    assert_eq!(watched, Some(ClassSet::CONTENT | ClassSet::STRUCTURE), "P's claim beside outer's");
}

/// A watch that rests on a refusal asks again where it is sent down its path, which is how a refusal
/// that has passed is found, and a refusal that only repeats says nothing: here an overflow asks
/// for the directory the watch stands on, then for the one that refused.
#[test]
fn a_refusal_that_repeats_under_a_resting_watch_says_nothing() {
    let mut harness = Harness::new(["/watch/"]);
    harness.watcher_mut().refuse("/watch", PRESSURE);
    harness.attach(request("A", "/watch/foo"));
    let parked = StateAccount::Parked { resumes_at: Some(path("/")) };
    assert_eq!(harness.watch("A").state(harness.now()), parked);
    let asked = harness.watcher().asks().len();

    let overflowed = harness.step(Input::SensorOverflow);

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/watch"]);
    assert_eq!(said(&overflowed), [""; 0], "{:?}", overflowed.diagnostics);
    assert_eq!(harness.watch("A").state(harness.now()), parked);
}

/// A watch parked on its read's denial, whose kernel watch is refused at the next change beside it,
/// is told so: a denied read is no refusal of the watch, so the refusal is news, and so is the
/// watch's rest on it. The denial is said by the line before its park, the refusal on its park's own.
#[test]
fn a_kernel_watch_refused_after_a_denied_read_is_said() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.attach(request("P", "/var/log"));
    let (watch, prefix) = (harness.watch("P").reference(), Some(path("/var")));
    let denial = ProbeFailure::Denied { errno: 13 };

    let denied = harness.answer("P", ProbeOutcome::Failed(denial));

    let lines = [
        Diagnostic::ProbeFailed { watch: watch.clone(), failure: denial },
        Diagnostic::WatchParked { watch: watch.clone(), prefix: prefix.clone(), refusal: None },
    ];
    assert_eq!(denied.diagnostics[..], lines);
    let failure = WatchFailure::Unwatchable { errno: 13 };
    harness.watcher_mut().refuse("/var/log", failure);
    harness.disk_mut().create("/var/other");
    let asked = harness.watcher().asks().len();

    let beside = harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watcher().asks()[asked..], ["/var/log"], "asked for, and refused");
    let refusal = WatchRefusal { path: path("/var/log"), failure };
    let lines = [
        Diagnostic::KernelWatchRefused { path: path("/var/log"), failure },
        Diagnostic::WatchParked { watch, prefix, refusal: Some(refusal) },
    ];
    assert_eq!(beside.diagnostics[..], lines);
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked, "it stands where it stood");
}

/// A Seed whose reads fail for want of a resource until its deadline rests unread, holding its
/// anchor's watch with no view — no park, so a change at its parent sends it nowhere.
#[test]
fn pressure_forced_seed_idle_is_not_kidnapped_into_descent() {
    let pressure = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(request("P", "/watch/src"));
    let deadline = harness.now() + MAX_SETTLE;
    while harness.watch("P").label() != StateLabel::Idle {
        harness.advance_to_read("P");
        assert!(harness.now() <= deadline, "its deadline ends the Seed unread");
        harness.answer("P", pressure.clone());
    }
    assert!(harness.watch("P").view().is_none(), "no read landed");
    assert_eq!(harness.watcher().watched("/watch/src"), Some(ClassSet::CONTENT), "anchor watched");

    harness.disk_mut().create("/watch/other/");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.watch("P").label(), StateLabel::Idle, "a watch at rest is not sent looking");
}

/// A read that fails for want of a resource is no loss: said, it rests the burst for another window
/// while the deadline holds — a look's for the closing read, a closing read's for another — and one
/// at the deadline ends the burst at rest. The anchor stays watched and the baseline as it was —
/// the want says nothing of the tree — and what the burst was told is left unread for the next
/// change's burst.
#[test]
fn standard_pressure_retries_then_forced_finishes_retaining_anchor() {
    let pressure = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..request("P", "/watch/src") });
    harness.read("P");
    let found = harness.watch("P").baseline().clone();
    harness.disk_mut().create("/watch/src/a");
    harness.inject("/watch/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let deadline = harness.now() + MAX_SETTLE;
    harness.advance_to_read("P");

    let retry = harness.answer("P", pressure.clone());

    let failure = ProbeFailure::Pressure { errno: 24 };
    let failed = Diagnostic::ProbeFailed { watch: harness.watch("P").reference(), failure };
    assert!(retry.diagnostics.contains(&failed), "{:?}", retry.diagnostics);
    assert_eq!(harness.watch("P").label(), StateLabel::Batching, "another window");
    while harness.watch("P").label() != StateLabel::Idle {
        harness.advance_to_read("P");
        assert!(harness.now() <= deadline, "its deadline ends the burst");
        harness.answer("P", pressure.clone());
    }
    let watch = harness.watch("P");
    assert_eq!(watch.baseline(), &found, "the baseline as it was");
    let at_rest = watch.state(harness.now());
    assert!(matches!(at_rest, StateAccount::Idle { left_unread: Some(_) }), "{at_rest:?}");
    assert_eq!(harness.watcher().watched("/watch/src"), Some(DEFAULT_EVENTS), "anchor watched");
}
