//! An overflow: the kernel lost what it would have said, so nothing a watch read before it stands.
//! A watch at rest reseeds, a burst still proving its quiet reads its whole tree at once, in place,
//! and a watch without its anchor looks down its path again; each bound watch no read would ask for
//! again is asked for at once, and each the reseed's commit asks for is compared, as it binds, with
//! that read.

use super::{chains, path, reads_whole, unreadable};
use specter_core::{
    ClassSet, Diagnostic, EffectOutcome, Line, Sample, StateAccount, StateLabel, WatchFailure,
    WatchRequest, WindowAccount, WindowTrigger,
};
use specter_engine::StepOutput;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, SETTLE, anchor_request};
use std::path::Path;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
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

    let overflow = harness.overflow();

    let said = Line { watch: None, diagnostic: Diagnostic::SensorOverflow };
    assert!(overflow.lines.contains(&said), "{:?}", overflow.lines);
    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("a Seed reads at its birth: {:?}", harness.watch("w").state(harness.now()))
    };
    assert_eq!(burst.opened, None, "nothing asked it for quiet");
    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
}

/// What an overflow lost word of holds its kernel watch still, and is counted with what holds none
/// no more than before it: the entry the kernel refused is, alone.
#[test]
fn an_overflow_counts_no_entry_unwatched_but_the_one_refused() {
    let mut harness = Harness::new(["/w/a", "/w/b", "/w/d/"]);
    harness.attach(request("w", "/w"));
    harness.refuse_next("/w/b", PRESSURE);
    harness.read("w");
    let refused = Sample { count: 1, first: vec![path("/w/b")] };
    assert_eq!(harness.watch("w").unwatched().entries, refused);

    harness.overflow();

    assert_eq!(harness.watch("w").unwatched().entries, refused, "its read in flight");
    assert_eq!(harness.watcher().held(), ["/", "/w", "/w/a", "/w/d"], "each held still");
}

/// A file whose write's note the overflow lost is found changed by the reseed's read, and nothing
/// announced it: its writer may be at it still. The watch asks for quiet there, by a surprise, and
/// runs once a later read finds the file as this one left it.
#[test]
fn a_file_an_overflow_finds_changed_waits_for_its_quiet() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("f", "/w/f"));
    harness.read("f");
    harness.disk_mut().write("/w/f", 1);
    harness.overflow();

    harness.read("f");

    let StateAccount::Batching { burst, .. } = harness.watch("f").state(harness.now()) else {
        panic!("it asks for quiet: {:?}", harness.watch("f").state(harness.now()))
    };
    let opened = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Surprise,
        opened_path: Some(path("/w/f")),
    };
    assert_eq!(burst.opened, Some(opened));
    let fired = harness.conclude("f");
    assert_eq!(fired.effects.len(), 1, "it runs once quiet: {:?}", fired.lines);
}

/// An overflow reseeds a burst still proving its quiet in place: the same burst, its window and its
/// deadline standing, reads its whole subtree at once.
#[test]
fn an_overflow_reads_a_settling_burst_whole_in_place() {
    let mut harness = watching(["/w/"]);
    harness.edit(|disk| disk.create("/w/x"));
    // Its look shows `x` for the first time: it rests for its closing read.
    harness.advance(Duration::ZERO);
    harness.read("w");
    harness.advance(SETTLE / 2);
    let StateAccount::Batching { burst: settling, .. } = harness.watch("w").state(harness.now())
    else {
        panic!("it settles: {:?}", harness.watch("w").state(harness.now()))
    };

    harness.overflow();

    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("it reads at once: {:?}", harness.watch("w").state(harness.now()))
    };
    assert_eq!(burst, settling, "the same burst, its window and its deadline standing");
    assert!(reads_whole(&harness, "w"), "{:?}", harness.request("w"));
}

/// A burst says the directories it could not read, and one an overflow has read anew is the same
/// burst: it says them still, and names none of them again.
#[test]
fn a_directory_a_burst_could_not_read_is_named_once_through_an_overflow() {
    let mut harness = watching(["/w/"]);
    harness.edit(|disk| {
        disk.create("/w/a/");
        disk.close("/w/a");
    });
    harness.advance_to_read("w");
    let first = harness.read("w");
    assert_eq!(unreadable(&first), [path("/w/a")]);

    harness.overflow();

    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("it reads at once: {:?}", harness.watch("w").state(harness.now()))
    };
    assert_eq!(burst.unread, Sample { count: 1, first: vec![path("/w/a")] });
    let again = harness.read("w");
    assert_eq!(unreadable(&again), []);
}

/// An overflow sends a watch waiting for a name down its path again: the name made in the directory
/// it stands on, whose note the overflow lost, is found in the overflow's step.
#[test]
fn an_overflow_sends_a_waiting_watch_down_its_path() {
    let mut harness = Harness::new(["/a/"]);
    harness.attach(request("w", "/a/b"));
    let waiting =
        StateAccount::Pending { awaits: "b".into(), under: path("/a"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), waiting);
    harness.disk_mut().create("/a/b/");

    harness.overflow();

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
    // Heard to leave, then home again: one drain of both would say it never left.
    harness.edit(|disk| disk.rename("/w/departed", "/w/away"));
    harness.disk_mut().rename("/w/away", "/w/departed");
    let asked = harness.watcher().asks().len();

    harness.overflow();

    assert_eq!(harness.watcher().asks()[asked..], ["/", "/w"], "at once");
    let asked = harness.watcher().asks().len();
    harness.read("w");
    assert_eq!(harness.watcher().asks()[asked..], ["/w/departed", "/w/viewed"], "at its commit");
}

/// A step's asks of directories are put least slot first, and one an answer owes a word on is put
/// in its turn among those still owed. Two watches wait in `/q/a` and `/r/b`, which refuse their
/// watches from now on; an overflow owes both a word, and each refusal has its watch claim the
/// directory above: `/q`, which `/q/a`'s answer owes, is put before `/r/b`, owed since the step
/// began, its slot being the lesser. The looks that follow those binds ask for the refusing
/// directories once more.
#[test]
fn directories_are_asked_for_least_slot_first_an_answers_among_them() {
    let mut harness = Harness::new(["/q/a/", "/r/b/"]);
    harness.attach(request("a", "/q/a/x"));
    harness.attach(request("b", "/r/b/y"));
    for refusing in ["/q/a", "/r/b"] {
        harness.watcher_mut().refuse(refusing, WatchFailure::Unwatchable { errno: 13 });
    }
    let asked = harness.watcher().asks().len();

    harness.overflow();

    let asks = ["/q/a", "/q", "/r/b", "/r", "/q/a", "/r/b"];
    assert_eq!(harness.watcher().asks()[asked..], asks);
}

/// At an overflow the anchor's watch is asked for again. Where another object took its name since,
/// its notes lost to the overflow, the ask is placed on that object, which the watch holds in that
/// step: an appearance, which asks for quiet as a reseed does not, and runs.
#[test]
fn another_object_found_at_the_anchor_by_an_overflow_is_held_as_an_appearance() {
    let mut harness = watching(["/w/"]);
    harness.disk_mut().remove("/w");
    harness.disk_mut().create("/w/");

    harness.overflow();

    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("w").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "no reseed in place: the object under its name appeared");
    assert!(harness.watch("w").view().is_none(), "the view of the object that left went with it");
    let fired = harness.conclude("w");
    assert_eq!(fired.effects.len(), 1, "the appearance runs: {:?}", fired.lines);
}

/// At an overflow the anchor's watch is asked for again and finds nothing at its name, its departure
/// lost to the overflow: the anchor is lost to that answer, the reseed's read cancelled unsent, and
/// the watch rests on it, waiting for its name.
#[test]
fn an_anchor_gone_at_an_overflow_is_lost_and_waits_for_its_name() {
    let mut harness = watching(["/w/"]);
    harness.disk_mut().remove("/w");

    harness.overflow();

    let waiting = StateAccount::Pending { awaits: "w".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), waiting);
}

/// The commit of a reseed's read asks again for each watch its view claims, and a watch that stood
/// vouches for every change since it was asked but the read that claim made before asking, which
/// its bind is compared with: a directory as read draws nothing; one an entry was made in after the
/// read was taken is named, and the burst it opens at rest reads it.
#[test]
fn a_kept_watch_compares_the_view_of_the_claim_that_asked() {
    let mut harness = watching(["/w/d/"]);
    let named = |out: &StepOutput| {
        out.lines.iter().any(|line| matches!(line.diagnostic, Diagnostic::BoundNotAsRead { .. }))
    };
    harness.overflow();
    let as_read = harness.read("w");
    assert!(!named(&as_read), "{:?}", as_read.lines);
    assert_eq!(harness.watch("w").label(), StateLabel::Idle);

    harness.overflow();
    let read = harness.disk().probe(harness.request("w"));
    harness.disk_mut().create("/w/d/e");
    let moved = harness.answer("w", read);

    assert!(named(&moved), "{:?}", moved.lines);
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "a burst opens from rest");
    harness.advance_to_read("w");
    assert_eq!(chains(&harness, "w"), [Path::new("/w/d")], "the moved directory, read itself");
}

/// An overflow asks again, by no claim, for the watch on `d`, which a waiting watch stands on and
/// `w`'s view lists, and the kernel keeps it: no claim there asked, so no view is compared, though
/// an entry was made in `d` since `w` read it. The reseed reads it.
#[test]
fn a_kept_watch_compares_no_view_whose_claim_did_not_ask() {
    let mut harness = watching(["/w/d/"]);
    harness.attach(request("x", "/w/d/x/y"));
    harness.disk_mut().create("/w/d/e");
    let asked = harness.watcher().asks().len();

    let overflowed = harness.overflow();

    assert!(harness.watcher().asks()[asked..].contains(&Path::new("/w/d")), "`d` asked again");
    let named = overflowed
        .lines
        .iter()
        .any(|line| matches!(line.diagnostic, Diagnostic::BoundNotAsRead { .. }));
    assert!(!named, "{:?}", overflowed.lines);
}

/// A departure said past an overflow is told, though the overflow left the slot's own word in doubt
/// and no read has asked for its watch again: a file removed once the run is over, as the read after
/// it is out, is no command's, and runs the watch again. Its mask hears no listing, so the file's
/// own departure is its one word of it.
#[test]
fn a_departure_past_an_overflow_under_a_run_is_run_on() {
    let mut harness = Harness::new(["/w/a", "/w/b"]);
    harness.attach(WatchRequest { events: ClassSet::CONTENT, ..request("w", "/w") });
    harness.read("w");
    harness.edit(|disk| disk.write("/w/a", 1));
    harness.conclude("w");
    harness.overflow();
    harness.end_run("w", EffectOutcome::Ok);
    assert_eq!(harness.watch("w").label(), StateLabel::Rebasing, "the read after the run is out");

    harness.edit(|disk| disk.remove("/w/b"));
    harness.read("w");

    let fired = harness.conclude("w");
    assert_eq!(fired.effects.len(), 1, "{:?}", fired.lines);
}
