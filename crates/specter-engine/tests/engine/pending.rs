//! A watch whose anchor is not there yet: its descent waits under the deepest directory of its path
//! the disk holds and looks again at each change there, and the Seed its anchor's arrival opens runs
//! where a look saw the anchor absent first, and pins where every look found its segment at once.

use super::path;
use specter_core::{
    ClassSet, DescentWitness, Diagnostic, EffectCompletion, EffectOutcome, ForcedWindow, FsEvent,
    ProbeFailure, ProbeOutcome, StateLabel, SubAttachAnchor, SubAttachRequest, WatchState,
    WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, anchor_request};
use specter_engine::{Input, WatchReaction};
use std::path::PathBuf;

/// The fixtures' watch `name` on `anchor`, hearing `events`.
fn request(name: &str, anchor: &str, events: ClassSet) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events, ..anchor_request(name, anchor) }
}

/// A file that appears after its watch attached is witnessed: the descent's look found it absent,
/// and the look its parent's change sends finds it, so the Seed born there owes its appearance a
/// run, which its second read runs. The watch then runs as any does: a write to its file runs again.
#[test]
fn pending_path_witnessed_appearance_fires() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    let waiting =
        WatchState::Pending { awaits: "app.log".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("pending").state(harness.now()), waiting);

    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let found = harness.read("pending");
    assert!(found.effects().is_empty(), "finding the anchor runs nothing");
    let first = harness.read("pending");
    assert!(first.effects().is_empty(), "a read over no view reopens the window");
    let fired = harness.conclude("pending");
    let [effect] = fired.effects() else { panic!("the appearance runs: {:?}", fired.effects()) };

    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(harness.watch("pending").label(), StateLabel::Idle);
    harness.disk_mut().write("/watch/app.log", 1);
    harness.inject("/watch/app.log", FsEvent::Changed(ClassSet::CONTENT));
    let written = harness.conclude("pending");
    assert_eq!(written.effects().len(), 1, "a write to its file runs again");
}

/// The deadline falls while a witnessed appearance's Seed takes its read at its birth: that read is
/// a closing read, so its answer is the burst's last, and the run it forces inside the window the
/// appearance opened is the appearance's — forced by an event. Its line names no entry: the read,
/// over no view, reopened the window at none.
#[test]
fn an_appearance_forced_on_its_first_read_runs_as_its_event() {
    let mut harness = Harness::new(["/watch/"]);
    harness.attach(request("pending", "/watch/app.log", DEFAULT_EVENTS));
    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("pending");
    let first_read = harness.request("pending").correlation();

    harness.advance(MAX_SETTLE);
    assert_eq!(harness.request("pending").correlation(), first_read, "the read in flight is kept");
    let out = harness.read("pending");

    let [effect] = out.effects() else {
        panic!("its answer is the burst's last: {:?}", out.effects())
    };
    assert!(effect.forced, "the deadline cut the appearance's window short");
    let fired = out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::SubFired { forced, .. } => Some(forced),
        _ => None,
    });
    assert_eq!(fired, Some(&Some(ForcedWindow { by: WindowTrigger::Event, path: None })));
}

/// A change at a descent's prefix while its look is in flight is owed a look of its own: the look
/// in flight may have read the prefix before the change, as here, where it finds the anchor still
/// absent. The look owed then finds it, completing the absence and the presence of an appearance,
/// so the Seed runs, as with no race (`pending_path_witnessed_appearance_fires`).
#[test]
fn pending_path_event_racing_inflight_probe_repays_and_fires() {
    let mut harness = Harness::new(["/watch/"]);
    harness.step(Input::AttachSub(request("pending", "/watch/app.log", DEFAULT_EVENTS)));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("pending");
    let look = harness.request("pending").clone();
    let before = harness.disk().probe(&look);

    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let in_flight = harness.request("pending").correlation();
    assert_eq!(in_flight, look.correlation(), "the change sends no look while one is in flight");

    harness.answer("pending", before);
    let owed = harness.request("pending").correlation();
    assert_ne!(owed, look.correlation(), "the look the change is owed, sent as the first ends");
    harness.read("pending");
    let WatchState::Verifying { burst, .. } = harness.watch("pending").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("pending").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "an appearance, witnessed through the race, opens its window");
    let fired = harness.conclude("pending");
    assert_eq!(fired.effects().len(), 1, "it runs");
}

/// Changes beside the path at its prefixes while a descent looks are no appearance of its anchor:
/// each look found its segment at once, so the Seed born at the anchor is cold, and pins.
#[test]
fn sibling_churn_during_attach_descent_pins_silently() {
    let mut harness = Harness::new(["/watch/a/b/"]);
    harness.step(Input::AttachSub(request("churn", "/watch/a/b", DEFAULT_EVENTS)));
    // `/` lists `watch`: the descent's look at `/watch` in flight.
    harness.read("churn");
    let look = harness.request("churn").correlation();
    harness.disk_mut().create("/watch/sibling");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(harness.request("churn").correlation(), look, "the look in flight stands");

    harness.read("churn");
    let look = harness.request("churn").correlation();
    harness.disk_mut().create("/watch/a/sibling");
    harness.inject("/watch/a", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(harness.request("churn").correlation(), look, "the look in flight stands");

    let found = harness.read("churn");
    assert!(
        found.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathMaterialized { witness: DescentWitness::Unobserved, .. }
        )),
        "found at once, never absent: {:?}",
        found.diagnostics,
    );
    let seeded = harness.read("churn");
    assert!(seeded.effects().is_empty(), "the cold Seed pins");
    let WatchReaction::Spawn { history, .. } = harness.watch("churn").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(history.fire_count, 0);
}

/// A descent's prefix gone while it looks is the whole path's absence: the descent climbs to the
/// parent it can stand on, and the path made again is an appearance, whose Seed runs.
#[test]
fn prefix_vanished_rewind_then_recompletion_fires() {
    let mut harness = Harness::new(["/watch/a/"]);
    harness.step(Input::AttachSub(request("vanish", "/watch/a/b", DEFAULT_EVENTS)));
    // `/` lists `watch`, and `/watch` lists `a`: the descent's look at `/watch/a` in flight.
    harness.read("vanish");
    harness.read("vanish");

    harness.disk_mut().remove("/watch/a");
    let rewound = harness.read("vanish");
    assert!(
        rewound
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. })),
        "the climb is said: {:?}",
        rewound.diagnostics,
    );
    let looking =
        WatchState::Pending { awaits: "a".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("vanish").state(harness.now()), looking);

    harness.disk_mut().create("/watch/a/");
    harness.disk_mut().create("/watch/a/b");
    harness.read("vanish");
    let found = harness.read("vanish");
    assert!(found.effects().is_empty(), "finding the anchor runs nothing");
    let fired = harness.conclude("vanish");
    assert_eq!(fired.effects().len(), 1, "the path made again runs");
}

/// A descent's look that cannot read its prefix says so and waits there.
#[test]
fn pending_path_failed_probe_retains_state() {
    let mut harness = Harness::new(["/var/"]);
    harness.step(Input::AttachSub(request("watch", "/var/missing", NO_EVENTS)));
    // `/` lists `var`: the descent's look at `/var` in flight.
    harness.read("watch");

    let failed = harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    assert!(
        failed.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathProbeFailed { failure: ProbeFailure::Denied { errno: 13 }, .. }
        )),
        "{:?}",
        failed.diagnostics,
    );
    let waiting =
        WatchState::Pending { awaits: "missing".into(), under: path("/var"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), waiting);
}

/// A descent an attach began waits unsaid where its look finds nothing — its steady state, where a
/// loss's says so — and a change at its prefix looks again at once, with no settle.
#[test]
fn pending_path_event_at_prefix_emits_fresh_probe() {
    let mut harness = Harness::new(["/var/"]);
    harness.step(Input::AttachSub(request("watch", "/var/missing", NO_EVENTS)));
    // `/` lists `var`: the descent's look at `/var` in flight.
    harness.read("watch");
    let waiting = harness.read("watch");
    assert!(
        !waiting
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathAwaitingSegment { .. })),
        "an attach's wait is unsaid: {:?}",
        waiting.diagnostics,
    );
    assert!(!harness.watch("watch").is_probing());

    harness.disk_mut().create("/var/other");
    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    assert!(harness.watch("watch").is_probing(), "the change at its prefix looks again");
}

/// One change at a directory reaches every watch waiting at it in one step: the descent waiting under
/// it looks again, the watch parked to resume at it looks for its anchor, and a watch of another
/// tree stays at rest.
#[test]
fn event_routes_descent_and_recovery_in_single_pass() {
    let mut harness = Harness::new(["/root/bar/", "/elsewhere/"]);
    harness.attach(request("watch-a", "/root/foo", NO_EVENTS));
    harness.attach(request("watch-b", "/root/bar", DEFAULT_EVENTS));
    harness.read("watch-b");
    harness.disk_mut().create("/root/bar/x");
    harness.inject("/root/bar", FsEvent::Changed(ClassSet::STRUCTURE));
    // The look the listing's change owes cannot read the anchor.
    harness.advance_to_read("watch-b");
    harness.answer("watch-b", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    let parked = WatchState::Parked { resumes_at: Some(path("/root")) };
    assert_eq!(harness.watch("watch-b").state(harness.now()), parked);
    harness.attach(request("watch-c", "/elsewhere", NO_EVENTS));
    harness.read("watch-c");

    harness.disk_mut().create("/root/new");
    harness.inject("/root", FsEvent::Changed(ClassSet::STRUCTURE));

    for (name, awaits) in [("watch-a", "foo"), ("watch-b", "bar")] {
        let looking =
            WatchState::Pending { awaits: awaits.into(), under: path("/root"), unwatchable: None };
        assert_eq!(harness.watch(name).state(harness.now()), looking, "{name}");
        assert!(harness.watch(name).is_probing(), "{name} looks");
    }
    let other = harness.watch("watch-c");
    assert_eq!(other.label(), StateLabel::Idle, "a watch of another tree stays at rest");
    assert!(!other.is_probing());
}
