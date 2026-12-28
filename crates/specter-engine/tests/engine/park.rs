//! A watch a refusal stopped — a read that could not read its anchor, a watch the kernel refused —
//! reads `parked`: it rests on the directory above what refused it, and a change there, or an
//! overflow, sends it down its path again. What another watch hears at that path is no word to it.
//! A read that fails for want of a resource is no refusal: the watch keeps its anchor.

use super::{lifted, path, said};
use specter_core::{
    ClassSet, Diagnostic, EffectOutcome, PathWitness, ProbeFailure, ProbeOutcome, StateAccount,
    StateLabel, WatchFailure, WatchRefusal, WatchRequest,
};
use specter_core::{Line, testkit::line};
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
    harness.edit(|disk| disk.write("/w/a", 1));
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
                denied.lines[..],
                [
                    Line { diagnostic: Diagnostic::ProbeFailed { .. }, .. },
                    Line { diagnostic: Diagnostic::WatchParked { refusal: None, .. }, .. },
                ]
            ),
            "{:?}",
            denied.lines
        );
    }
}

/// A parked watch hears the directory it stands on, and nothing by the watch another keeps on its
/// anchor: an entry made in its anchor leaves it parked, and one made beside its anchor sends it
/// down its path, to find its anchor in that step, said as a wait lifted, never a run. The refusal's
/// own release, which narrows its anchor's watch on the object it stands on, ends nothing.
#[test]
fn a_parked_watch_resumes_where_it_stands_and_not_at_its_own_anchor() {
    let mut harness = Harness::new(["/var/log/app/", "/var/log/syslog"]);
    // `R`'s anchor is under `P`'s: its claim above its anchor holds `/var/log` once `P` parks.
    harness.attach(request("R", "/var/log/app"));
    harness.read("R");
    harness.attach(request("P", "/var/log"));
    harness.read("P");
    harness.edit(|disk| disk.write("/var/log/syslog", 1));
    harness.advance_to_read("P");

    harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE), "narrowed to R's claim above its anchor");

    let within = harness.edit(|disk| disk.create("/var/log/new"));
    assert!(within.lines.is_empty(), "{:?}", within.lines);
    assert_eq!(harness.watch("P").state(harness.now()), parked);

    let found = harness.edit(|disk| disk.create("/var/beside"));

    assert_eq!(lifted(&found), Some((StateLabel::Parked, PathWitness::Unobserved)));
    assert!(found.effects.is_empty(), "a wait lifts into a Seed, never a run");
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "its Seed reads the anchor");
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE | ClassSet::CONTENT), "its anchor's claim back");
}

/// A parked watch stands above its path's directory where that refused its watch, and hears nothing
/// of its path's going, though another watch there does: it waits for a change where it stands, as
/// it would by itself, and finds its path gone at that one.
#[test]
fn a_parked_watch_standing_further_up_is_told_nothing_of_its_paths_going() {
    let mut harness = Harness::new(["/g/p/w/"]);
    harness.watcher_mut().refuse("/g/p", PRESSURE);
    for name in ["P", "beside"] {
        harness.attach(request(name, "/g/p/w"));
    }
    harness.read("beside");
    harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    harness.watcher_mut().accept("/g/p");
    let parked = StateAccount::Parked { resumes_at: Some(path("/g")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);

    harness.edit(|disk| disk.remove("/g/p/w"));

    assert_eq!(harness.watch("P").state(harness.now()), parked);
    let waiting =
        StateAccount::Pending { awaits: "w".into(), under: path("/g/p"), unwatchable: None };
    assert_eq!(harness.watch("beside").state(harness.now()), waiting);

    harness.edit(|disk| disk.create("/g/made"));
    assert_eq!(harness.watch("P").state(harness.now()), waiting);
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

    let overflowed = harness.overflow();

    assert_eq!(lifted(&overflowed), Some((StateLabel::Parked, PathWitness::Unobserved)));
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

    let overflowed = harness.overflow();

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/watch"]);
    assert_eq!(said(&overflowed), [""; 0], "{:?}", overflowed.lines);
    assert_eq!(harness.watch("A").state(harness.now()), parked);
}

/// A watch parked on its read's denial, whose kernel watch is refused at the next change beside it,
/// is told so: a denied read is no refusal of the watch, so the refusal is news, and so is the
/// watch's rest on it. The denial is said by the line before its park, the refusal on its park's own.
#[test]
fn a_kernel_watch_refused_after_a_denied_read_is_said() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.attach(request("P", "/var/log"));
    let (prefix, denial) = (Some(path("/var")), ProbeFailure::Denied { errno: 13 });

    let denied = harness.answer("P", ProbeOutcome::Failed(denial));

    let lines = [
        line("P", Diagnostic::ProbeFailed { failure: denial }),
        line("P", Diagnostic::WatchParked { prefix: prefix.clone(), refusal: None }),
    ];
    assert_eq!(denied.lines[..], lines);
    let failure = WatchFailure::Unwatchable { errno: 13 };
    harness.watcher_mut().refuse("/var/log", failure);
    let asked = harness.watcher().asks().len();

    let beside = harness.edit(|disk| disk.create("/var/other"));

    assert_eq!(harness.watcher().asks()[asked..], ["/var/log"], "asked for, and refused");
    let refusal = WatchRefusal { path: path("/var/log"), failure };
    let lines = [
        Line {
            watch: None,
            diagnostic: Diagnostic::KernelWatchRefused { path: path("/var/log"), failure },
        },
        line("P", Diagnostic::WatchParked { prefix, refusal: Some(refusal) }),
    ];
    assert_eq!(beside.lines[..], lines);
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked, "it stands where it stood");
}

/// A Seed whose reads fail for want of a resource until its deadline rests unread, holding its
/// anchor's watch with no view — no park, so a change at its parent sends it nowhere.
#[test]
fn a_seed_that_wants_a_resource_to_its_deadline_rests_and_does_not_park() {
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

    harness.edit(|disk| disk.create("/watch/other/"));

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
    harness.edit(|disk| disk.create("/watch/src/a"));
    let deadline = harness.now() + MAX_SETTLE;
    harness.advance_to_read("P");

    let retry = harness.answer("P", pressure.clone());

    let failure = ProbeFailure::Pressure { errno: 24 };
    let failed = line("P", Diagnostic::ProbeFailed { failure });
    assert!(retry.lines.contains(&failed), "{:?}", retry.lines);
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
