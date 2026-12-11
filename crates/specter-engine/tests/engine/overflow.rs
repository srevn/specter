//! An overflow: the kernel lost what it would have said, so nothing a watch read before it stands.
//! A watch at rest reseeds, a burst still proving its quiet reads its whole tree at once, in place,
//! and a descent looks again; each bound watch no read would ask for again is asked for at once,
//! and each the reseed's commit asks for is compared, as it binds, with that read.

use super::{chains, path, reads_whole};
use specter_core::{
    ClassSet, Departure, Diagnostic, FsEvent, ProbeRequest, StateLabel, SubAttachAnchor,
    SubAttachRequest, WatchFailure, WatchState,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use specter_engine::{Input, StepOutput};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// `w` on `/w`, at rest over `paths`.
fn watching<const N: usize>(paths: [&str; N]) -> Harness {
    let mut harness = Harness::new(paths);
    harness.attach(request("w", "/w"));
    harness.read("w");
    harness
}

/// An overflow reseeds a watch at rest: its Seed reads the whole subtree at once, its window
/// unopened, nothing having asked it for quiet; and the overflow is said.
#[test]
fn an_overflow_reseeds_a_watch_at_rest() {
    let mut harness = watching(["/w/a"]);

    let overflow = harness.step(Input::SensorOverflow);

    assert!(
        overflow.diagnostics.contains(&Diagnostic::SensorOverflow),
        "{:?}",
        overflow.diagnostics
    );
    let WatchState::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("a Seed reads at its birth: {:?}", harness.watch("w").state(harness.now()))
    };
    assert_eq!(burst.opened, None, "nothing asked it for quiet");
    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
}

/// An overflow reseeds a burst still proving its quiet in place: the same burst, its window and its
/// deadline standing, reads its whole subtree at once.
#[test]
fn an_overflow_reads_a_settling_burst_whole_in_place() {
    let mut harness = watching(["/w/"]);
    harness.disk_mut().create("/w/x");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    // Its look shows `x` for the first time: it rests for its closing read.
    harness.advance(Duration::ZERO);
    harness.read("w");
    harness.advance(SETTLE / 2);
    let WatchState::Batching { burst: settling, .. } = harness.watch("w").state(harness.now())
    else {
        panic!("it settles: {:?}", harness.watch("w").state(harness.now()))
    };

    harness.step(Input::SensorOverflow);

    let WatchState::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("it reads at once: {:?}", harness.watch("w").state(harness.now()))
    };
    assert_eq!(burst, settling, "the same burst, its window and its deadline standing");
    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
}

/// An overflow sends a descent waiting for its next name looking again at once: the name made under
/// its prefix, whose note the overflow lost, is found by that look.
#[test]
fn an_overflow_sends_a_waiting_descent_looking_again() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(request("w", "/a/b"));
    let waiting = WatchState::Pending { awaits: "b".into(), under: path("/a"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), waiting);
    assert!(!harness.watch("w").is_probing(), "it waits for the next change");
    harness.disk_mut().create("/a/b/");

    harness.step(Input::SensorOverflow);

    assert!(harness.watch("w").is_probing(), "it looks again");
    harness.read("w");
    assert_eq!(harness.watch("w").label(), StateLabel::Verifying, "its anchor found, read");
}

/// An overflow asks at once, by no claim, for each bound watch no read would ask for again — the
/// anchor's and its parent's — and leaves a watch views claim alone to the commit that still shows
/// its entry, which asks for it after the reseed's read, as it asks for one whose object left its
/// name and came back; a watch the kernel refused is asked for by neither.
#[test]
fn an_overflow_asks_again_for_each_bound_watch() {
    let mut harness = Harness::new(["/w/viewed/", "/w/departed/", "/w/refused/"]);
    harness.attach(request("w", "/w"));
    harness.refuse_next("/w/refused", WatchFailure::Unwatchable { errno: 13 });
    harness.read("w");
    harness.disk_mut().rename("/w/departed", "/w/away");
    harness.disk_mut().rename("/w/away", "/w/departed");
    harness.inject("/w/departed", FsEvent::Gone(Departure::Renamed));
    let asked = harness.watcher().asks().len();

    harness.step(Input::SensorOverflow);

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/w"], "at once");
    let asked = harness.watcher().asks().len();
    harness.read("w");
    assert_eq!(harness.watcher().asks()[asked..], ["/w/departed", "/w/viewed"], "at its commit");
}

/// A round's asks are put in the order their slots were made, whichever answer made them. Two
/// descents wait at `/q/a` and `/r/b`, `/r`'s slot made before `/q`'s by a watch since detached;
/// both removed unheard, an overflow asks for both in one round, where each answer rewinds its
/// descent to the parent, `/q`'s rewind made first, and the next round asks for `/r` first.
#[test]
fn a_rounds_asks_are_put_in_slot_order() {
    let mut harness = Harness::new(["/r/c/", "/q/a/", "/r/b/"]);
    harness.attach(request("c", "/r/c"));
    harness.read("c");
    harness.attach(request("a", "/q/a/x"));
    harness.attach(request("b", "/r/b/y"));
    harness.step(Input::DetachSub(harness.watch("c").id()));
    harness.disk_mut().remove("/q/a");
    harness.disk_mut().remove("/r/b");
    let asked = harness.watcher().asks().len();

    harness.step(Input::SensorOverflow);

    assert_eq!(
        harness.watcher().asks()[asked..],
        ["/q/a", "/r/b", "/r", "/q"],
        "the rewind to /q is made first, /r asked first"
    );
}

/// At an overflow the anchor's watch is asked for again. Where another object took its name since,
/// its notes lost to the overflow, the ask is placed on that object: the anchor is lost, the reseed's
/// read cancelled, and the watch looks for its anchor under its parent, where it finds an appearance
/// it owes a run.
#[test]
fn an_anchor_found_another_object_at_an_overflow_is_lost_and_its_reseed_walk_cancelled() {
    let mut harness = watching(["/w/"]);
    harness.disk_mut().remove("/w");
    harness.disk_mut().create("/w/");

    harness.step(Input::SensorOverflow);

    let looking = WatchState::Pending { awaits: "w".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), looking);
    let look = harness.request("w");
    assert!(matches!(look, ProbeRequest::Descent { .. }), "the look in its walk's place: {look:?}");
    harness.read("w");
    let fired = harness.conclude("w");
    assert_eq!(fired.effects().len(), 1, "the appearance runs: {:?}", fired.diagnostics);
}

/// The commit of a reseed's read asks again for each watch its view claims, and a watch that stood
/// vouches for every change since it was asked but the read that claim made before asking, which
/// its bind is compared with: a directory as read draws nothing; one an entry was made in after the
/// read was taken is named, and the burst it opens at rest reads it.
#[test]
fn a_kept_watch_compares_the_view_of_the_claim_that_asked() {
    let mut harness = watching(["/w/d/"]);
    let named = |out: &StepOutput| {
        out.diagnostics.iter().any(|line| matches!(line, Diagnostic::BoundNotAsRead { .. }))
    };
    harness.step(Input::SensorOverflow);
    let as_read = harness.read("w");
    assert!(!named(&as_read), "{:?}", as_read.diagnostics);
    assert_eq!(harness.watch("w").label(), StateLabel::Idle);

    harness.step(Input::SensorOverflow);
    let read = harness.disk().probe(harness.request("w"));
    harness.disk_mut().create("/w/d/e");
    let moved = harness.answer("w", read);

    assert!(named(&moved), "{:?}", moved.diagnostics);
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "a burst opens from rest");
    harness.advance_to_read("w");
    assert_eq!(chains(&harness, "w"), [Path::new("/w/d")], "the moved directory, read itself");
}
