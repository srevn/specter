//! The settle's pace: an event moves the window's close to a `settle` after it, a read in flight
//! standing and the window it meets open however late it answers, and an answer the walker could
//! not read rests the next read a `settle` on — neither backs off — so a storm's burst converges a
//! `settle` after the storm stops, unforced. And a look's pace, which ends with the tree it read.

use super::{path, read_ms, reads_in_ms, request, undischarged};
use specter_core::testkit::root_path;
use specter_core::{
    ClassSet, Departure, FsEvent, StateAccount, StateLabel, WindowAccount, WindowTrigger,
};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE};
use std::path::Path;
use std::time::Duration;

/// `build` on `/src`, hearing its files' content alone, at rest over `paths`.
fn watching<const N: usize>(paths: [&str; N]) -> Harness {
    let mut harness = Harness::new(paths);
    harness.attach(request("build", "/src", ClassSet::CONTENT));
    harness.read("build");
    harness
}

/// A storm of writes denser than a `settle` holds the burst at rest until it stops: the read is sent
/// a `settle` after the last write, not before it and not later, and concludes there, unforced, far
/// below the burst's deadline. Each write moves the window alone, and no instant the burst is due
/// at: its rest, as it falls, rests it again until the close.
#[test]
fn dense_event_storm_converges_naturally_below_burst_deadline() {
    let mut harness = watching(["/src/a.rs"]);

    // Eight writes, a half settle apart: each moves the close a settle past it.
    for size in 1..=8 {
        let due = harness.engine().next_due();
        harness.disk_mut().write("/src/a.rs", size);
        harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
        assert!(
            due.is_none_or(|at| harness.engine().next_due() == Some(at)),
            "write {size} moves the instant the burst is due at",
        );
        harness.advance(SETTLE / 2);
    }
    assert!(!harness.watch("build").is_probing(), "a half settle after the last write, it rests");
    harness.advance(SETTLE);

    assert_eq!(read_ms(&harness, "build"), 50, "the read was sent a settle after the last write");
    let fired = harness.read("build");
    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    assert!(!effect.forced, "unforced: the window closed short of the deadline");
}

/// No event cancels a read: an entry made while the Seed reads, heard at its anchor's listing, is
/// noted, the window opening at it, and the read stays in flight as it was sent.
#[test]
fn an_event_during_a_walk_keeps_the_walk() {
    let mut harness = Harness::new(["/src/a.rs"]);
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    let seed = harness.request("build").correlation;
    harness.disk_mut().create("/src/b.rs");

    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(harness.request("build").correlation, seed, "the Seed's read stands, the one sent");
    let StateAccount::Verifying { burst, .. } = harness.watch("build").state(harness.now()) else {
        panic!("it reads: {:?}", harness.watch("build").state(harness.now()))
    };
    let opened = WindowAccount {
        quiet_ms: 0,
        opened_by: WindowTrigger::Event,
        opened_path: Some(path("/src")),
    };
    assert_eq!(burst.opened, Some(opened), "the window opens at the entry's listing");
}

/// An answer is judged by the window its read met between its send and its answer: a write heard
/// while the read is in flight keeps that window open, however late the answer comes, so the burst
/// rests and runs nothing.
#[test]
fn an_event_inside_a_walk_keeps_its_window_open_however_late_it_answers() {
    let mut harness = watching(["/src/a.rs"]);
    harness.disk_mut().write("/src/a.rs", 1);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("build");
    harness.disk_mut().write("/src/a.rs", 2);
    harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance(SETTLE * 3);

    let late = harness.read("build");

    assert!(late.effects.is_empty(), "the window the read met is open: no run");
    assert_eq!(harness.watch("build").label(), StateLabel::Batching, "it rests");
}

/// Every answer that could not read what it was sent for — here a directory the walk may not read —
/// sends the next read a `settle` after it, however many came before: no backoff.
#[test]
fn sustained_undischarged_response_storm_paces_at_settle() {
    let mut harness = watching(["/src/file"]);
    // `opaque` is made, which no watch of the mask hears and the walk may not read.
    harness.disk_mut().create("/src/opaque/");
    harness.disk_mut().write("/src/file", 1);
    harness.inject("/src/file", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("build");

    for cycle in 0..3 {
        harness.answer("build", undischarged(&harness, harness.request("build"), ["/src/opaque"]));
        harness.advance(SETTLE + Duration::from_millis(10));
        assert_eq!(read_ms(&harness, "build"), 10, "answer {cycle}'s next read, a settle after it");
    }
}

/// A look whose root below the anchor is gone holds back the next read as one that read does: twenty
/// times what it cost, from its answer.
#[test]
fn a_look_whose_root_is_gone_paces_the_next_as_one_that_read_does() {
    let mut harness = Harness::new(["/src/d/"]);
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    harness.read("build");
    harness.disk_mut().create("/src/d/a.rs");
    harness.inject("/src/d", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.disk_mut().remove("/src/d");
    // Its look, sent at once, takes half a settle.
    harness.advance(SETTLE / 2);
    assert_eq!(root_path(harness.request("build")), Path::new("/src/d"), "rooted at d's listing");

    harness.read("build");

    assert_eq!(reads_in_ms(&harness, "build"), 1000, "twenty times what the look cost");
}

/// What a look cost holds back the reads of the tree it read, and of no other: read whole anew, over
/// an overflow or for another directory under its name, a watch closes a `settle` after its window
/// last opened, where the look's rest would have held it twenty times what the look cost.
#[test]
fn a_dear_looks_rest_ends_where_the_tree_is_read_anew() {
    let overflowed: fn(&mut Harness) = |harness| {
        harness.step(Input::SensorOverflow);
    };
    let replaced: fn(&mut Harness) = |harness| {
        harness.disk_mut().rename("/src", "/old");
        harness.disk_mut().create("/src/");
        harness.disk_mut().create("/src/b.rs");
        harness.inject("/src", FsEvent::Gone(Departure::Renamed));
    };
    for read_anew in [overflowed, replaced] {
        let mut harness = Harness::new(["/src/"]);
        harness.attach(request("build", "/src", DEFAULT_EVENTS));
        harness.read("build");
        harness.disk_mut().create("/src/a.rs");
        harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
        // Its look, sent at once, takes half a settle.
        harness.advance(SETTLE / 2);
        harness.read("build");
        assert_eq!(reads_in_ms(&harness, "build"), 1000, "twenty times what the look cost");

        read_anew(&mut harness);
        harness.read("build");

        assert_eq!(reads_in_ms(&harness, "build"), 100, "a settle after the window opened");
    }
}
