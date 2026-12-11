//! A watch with no anchor to stand on — a read that could not read it, a watch the kernel refused —
//! parks: said once, it waits for a change at its parent or at its own anchor's name, an overflow,
//! or another watch's attach, each of which sends it looking for its anchor, never reading where it
//! stood; its detach reaps it.

use super::path;
use specter_core::{
    ClassSet, DescentEntry, DescentWitness, Diagnostic, FsEvent, ProbeFailure, ProbeOutcome,
    ReapTrigger, StateLabel, SubAttachAnchor, SubAttachRequest, WatchState,
};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request};
use std::path::PathBuf;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its files' content.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events: ClassSet::CONTENT, ..anchor_request(name, anchor) }
}

/// `P` on `/watch/src`, parked at rest: `outer`'s first read lists `src`, whose watch its view's
/// claim widens to its listing, and the kernel refuses the widening. `outer` rests on its first read.
fn parked() -> Harness {
    let mut harness = Harness::new(["/watch/src/"]);
    harness.attach(request("P", "/watch/src"));
    harness.read("P");
    harness.attach(SubAttachRequest { events: ClassSet::STRUCTURE, ..request("outer", "/watch") });
    harness.refuse_next("/watch/src", PRESSURE);
    harness.read("outer");
    let parked = WatchState::Parked { resumes_at: Some(path("/watch")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked, "fixture: P parks");
    harness
}

/// A parked watch whose anchor another watch keeps watched hears its anchor's own changes: an entry
/// made there sends it looking for its anchor, and finding it seeds it, said as a park lifted, never
/// a run. The park's own release, which narrows that watch on the object it stands on, ends nothing.
#[test]
fn event_at_co_watched_parked_anchor_must_not_fire_unanchored() {
    let mut harness = Harness::new(["/var/log/app/", "/var/log/syslog"]);
    // `R`'s anchor is under `P`'s: its parent's claim holds `/var/log` once `P` parks.
    harness.attach(request("R", "/var/log/app"));
    harness.read("R");
    harness.attach(request("P", "/var/log"));
    harness.read("P");
    let profile = harness.watch("P").profile();
    harness.disk_mut().write("/var/log/syslog", 1);
    harness.inject("/var/log/syslog", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("P");

    harness.answer("P", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = WatchState::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("P").state(harness.now()), parked);
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE), "narrowed to R's claim on its parent");

    harness.disk_mut().create("/var/log/new");
    harness.inject("/var/log", FsEvent::Changed(ClassSet::STRUCTURE));
    let looking =
        WatchState::Pending { awaits: "log".into(), under: path("/var"), unwatchable: None };
    assert_eq!(harness.watch("P").state(harness.now()), looking);

    let found = harness.read("P");
    assert!(
        found.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathMaterialized {
                profile: p,
                entry: DescentEntry::Park,
                witness: DescentWitness::Unobserved,
                ..
            } if *p == profile
        )),
        "the park lifted: {:?}",
        found.diagnostics,
    );
    assert!(found.effects().is_empty(), "a park lifts into a Seed, never a run");
    let watched = harness.watcher().watched("/var/log");
    assert_eq!(watched, Some(ClassSet::STRUCTURE | ClassSet::CONTENT), "its anchor's claim back");
}

/// An overflow sends a parked watch looking for its anchor, where it reseeds a watch at rest, and
/// the anchor found is watched again for the parked watch: a Seed over a tree the park no longer
/// observes would stand a baseline no read vouched for.
#[test]
fn overflow_reseed_of_park_reanchors_or_descends() {
    let mut harness = parked();

    harness.step(Input::SensorOverflow);

    let looking =
        WatchState::Pending { awaits: "src".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("P").state(harness.now()), looking, "the park looks");
    assert_eq!(harness.watch("outer").label(), StateLabel::Verifying, "the rest reseeds");
    harness.read("P");
    assert_eq!(harness.watch("P").label(), StateLabel::Verifying, "its Seed reads the anchor");
    let watched = harness.watcher().watched("/watch/src");
    assert_eq!(watched, Some(ClassSet::CONTENT | ClassSet::STRUCTURE), "P's claim beside outer's");
}

/// A look an overflow sends that finds the anchor still gone waits under the parent, and the parent's
/// next change looks again: no trigger shuts the way back.
#[test]
fn parent_event_after_overflow_recovery_reprobes_descent() {
    let mut harness = parked();
    // Its notes lost to the overflow.
    harness.disk_mut().remove("/watch/src");
    harness.step(Input::SensorOverflow);

    harness.read("P");
    let waiting =
        WatchState::Pending { awaits: "src".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("P").state(harness.now()), waiting);
    assert!(!harness.watch("P").is_probing(), "it waits for the next change");

    harness.disk_mut().create("/watch/src/");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(harness.watch("P").state(harness.now()), waiting);
    assert!(harness.watch("P").is_probing(), "the parent's change looks again");
}

/// A watch that joins a parked tree sends it looking for its anchor again, where the park would leave
/// both waiting: here a park with no parent to resume at, whose look climbs from the parent its path
/// names to the deepest directory the disk holds.
#[test]
fn attach_join_onto_parked_profile_rearms_recovery() {
    let mut harness = Harness::new(["/watch/"]);
    harness.refuse_next("/watch", PRESSURE);
    harness.attach(request("A", "/watch/foo/bar"));
    assert_eq!(harness.watch("A").state(harness.now()), WatchState::Parked { resumes_at: None });

    harness.step(Input::AttachSub(request("B", "/watch/foo/bar")));

    assert_eq!(harness.watch("B").profile(), harness.watch("A").profile(), "B joins A's tree");
    let looking =
        WatchState::Pending { awaits: "foo".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("B").state(harness.now()), looking);
    assert!(harness.watch("B").is_probing(), "its look leaves with the attach");
}

/// A watch of another tree attached where a parked watch's path is not there yet waits for it, as
/// any attach over an absent path does: it asks for the deepest directory the disk holds, and for
/// nothing of the path below it.
#[test]
fn reattach_over_never_observed_path_classifies_pending() {
    let mut harness = Harness::new(["/watch/"]);
    harness.refuse_next("/watch", PRESSURE);
    harness.attach(request("A", "/watch/foo/bar"));
    assert_eq!(harness.watch("A").label(), StateLabel::Parked);
    let asked = harness.watcher().asks().len();

    // `C`'s bound gives it a tree of its own on the same path.
    let max_settle = MAX_SETTLE + Duration::from_secs(1);
    harness.attach(SubAttachRequest { max_settle, ..request("C", "/watch/foo/bar") });

    assert_ne!(harness.watch("C").profile(), harness.watch("A").profile());
    let waiting =
        WatchState::Pending { awaits: "foo".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("C").state(harness.now()), waiting);
    assert_eq!(harness.watcher().asks()[asked..], ["/watch"], "its prefix's watch alone");
}

/// A look sent for a change at its prefix is that change's only observer: one that fails for want
/// of a resource looks again, within its budget, rather than wait for a note that will not come
/// again, and the look that reads finds what the change made.
#[test]
fn signal_bearing_pressure_repay_failure_eventually_reprobes() {
    let pressure = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
    let mut harness = Harness::new(["/watch/"]);
    harness.step(Input::AttachSub(request("A", "/watch/foo")));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("A");

    harness.disk_mut().create("/watch/foo");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.answer("A", pressure.clone());
    assert!(harness.watch("A").is_probing(), "the change's own look follows the failed one");
    harness.answer("A", pressure);

    assert!(harness.watch("A").is_probing(), "the change's look, failed, looks again");
    harness.read("A");
    assert_eq!(harness.watch("A").label(), StateLabel::Verifying, "its anchor found, read");
}

/// The looks a change at a descent's prefix is owed, failing for want of a resource, are bounded:
/// once its budget of looks is spent the descent gives up, said with that count, and waits with no
/// look in flight for its prefix's next change — the change's own look and one a retry, no more.
#[test]
fn descent_signal_bearing_pressure_failure_retries_then_exhausts() {
    let pressure = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
    let mut harness = Harness::new(["/watch/"]);
    harness.step(Input::AttachSub(request("A", "/watch/foo")));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("A");
    harness.disk_mut().create("/watch/other");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));

    let mut looks = 0;
    let gave_up = loop {
        let failed = harness.answer("A", pressure.clone());
        if !harness.watch("A").is_probing() {
            break failed;
        }
        looks += 1;
        assert!(looks <= 16, "the looks are bounded");
    };

    let retries = gave_up
        .diagnostics
        .iter()
        .find_map(|line| match line {
            Diagnostic::PendingPathRetriesExhausted { retries, .. } => Some(*retries),
            _ => None,
        })
        .expect("said as it gives up");
    assert_eq!(looks, 1 + usize::from(retries), "the change's own look, then its budget");
    let waiting =
        WatchState::Pending { awaits: "foo".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("A").state(harness.now()), waiting);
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
    harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..request("P", "/watch/src") });
    harness.read("P");
    let found = harness.watch("P").baseline().clone();
    harness.disk_mut().create("/watch/src/a");
    harness.inject("/watch/src", FsEvent::Changed(ClassSet::STRUCTURE));
    let deadline = harness.now() + MAX_SETTLE;
    harness.advance_to_read("P");

    let retry = harness.answer("P", pressure.clone());

    let failure = ProbeFailure::Pressure { errno: 24 };
    let said = Diagnostic::ProbeFailed { profile: harness.watch("P").profile(), failure };
    assert!(retry.diagnostics.contains(&said), "{:?}", retry.diagnostics);
    assert_eq!(harness.watch("P").label(), StateLabel::Batching, "another window");
    while harness.watch("P").label() != StateLabel::Idle {
        harness.advance_to_read("P");
        assert!(harness.now() <= deadline, "its deadline ends the burst");
        harness.answer("P", pressure.clone());
    }
    let watch = harness.watch("P");
    assert_eq!(watch.baseline(), &found, "the baseline as it was");
    let at_rest = watch.state(harness.now());
    assert!(matches!(at_rest, WatchState::Idle { left_unread: Some(_) }), "{at_rest:?}");
    assert_eq!(harness.watcher().watched("/watch/src"), Some(DEFAULT_EVENTS), "anchor watched");
}

/// A watch that joins a tree parked with a parent to resume at sends it looking under that parent
/// at once; `attach_join_onto_parked_profile_rearms_recovery` is the park with none.
#[test]
fn parked_rejoin_rearms_recovery_for_channel_bearing_park() {
    let mut harness = Harness::new(["/watch/src/a"]);
    harness.attach(request("A", "/watch/src"));
    harness.read("A");
    harness.disk_mut().write("/watch/src/a", 1);
    harness.inject("/watch/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("A");
    harness.answer("A", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = WatchState::Parked { resumes_at: Some(path("/watch")) };
    assert_eq!(harness.watch("A").state(harness.now()), parked);

    harness.step(Input::AttachSub(request("B", "/watch/src")));

    assert_eq!(harness.watch("B").profile(), harness.watch("A").profile(), "B joins the park");
    let looking =
        WatchState::Pending { awaits: "src".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("B").state(harness.now()), looking);
    assert!(harness.watch("B").is_probing(), "its look leaves with the attach");
}

/// An overflow gives a park with no parent to resume at one look: it asks for its path's parent's
/// watch again, once, and a refusal of that ask parks it again in the same step, said once, its look
/// cancelled.
#[test]
fn overflow_on_channel_less_park_descends_once_and_rejection_reparks() {
    let mut harness = Harness::new(["/watch/"]);
    harness.refuse_next("/watch", PRESSURE);
    harness.attach(request("A", "/watch/foo"));
    let parked = WatchState::Parked { resumes_at: None };
    assert_eq!(harness.watch("A").state(harness.now()), parked);
    let (profile, asked) = (harness.watch("A").profile(), harness.watcher().asks().len());

    harness.refuse_next("/watch", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(harness.watcher().asks()[asked..], ["/watch"], "the parent's watch, asked once");
    let parks: Vec<&Diagnostic> = overflow
        .diagnostics
        .iter()
        .filter(|line| matches!(line, Diagnostic::ProfileParked { .. }))
        .collect();
    assert_eq!(parks, [&Diagnostic::ProfileParked { profile, recovery: None }], "parked again");
    assert_eq!(harness.watch("A").state(harness.now()), parked);
    assert!(!harness.watch("A").is_probing(), "its look cancelled");
}

/// A park is said once, as it enters, with the parent it resumes at — none here — the watch reads
/// parked, and its detach reaps its tree at once.
#[test]
fn park_narrates_once_and_its_detach_reaps_it() {
    let mut harness = Harness::new(["/watch/"]);
    harness.step(Input::AttachSub(request("A", "/watch/foo")));
    let profile = harness.watch("A").profile();
    harness.refuse_next("/watch", PRESSURE);

    // `/` lists `watch`, whose watch the descent asks for: refused.
    let refused = harness.read("A");

    let parks: Vec<&Diagnostic> = refused
        .diagnostics
        .iter()
        .filter(|line| matches!(line, Diagnostic::ProfileParked { .. }))
        .collect();
    assert_eq!(parks, [&Diagnostic::ProfileParked { profile, recovery: None }], "said once");
    assert_eq!(harness.watch("A").label(), StateLabel::Parked);
    let detach = harness.step(Input::DetachSub(harness.watch("A").id()));
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert!(harness.engine().watch("A").is_none(), "reaped");
}
