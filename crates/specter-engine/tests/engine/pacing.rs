//! The settle's pace: an event moves the window's close to a `settle` after it, a read in flight
//! standing and the window it meets open however late it answers, and an answer the walker could
//! not read rests the next read a `settle` on — neither backs off — so a storm's burst converges a
//! `settle` after the storm stops, unforced.

use super::{path, read_ms, undischarged};
use specter_core::{
    ClassSet, FsEvent, StateLabel, SubAttachAnchor, SubAttachRequest, WatchState, WindowAccount,
    WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use std::path::PathBuf;
use std::time::Duration;

/// `build` on `/src`, hearing its files' content alone, at rest over `paths`.
fn watching<const N: usize>(paths: [&str; N]) -> Harness {
    let mut harness = Harness::new(paths);
    let request = anchor_request("build", SubAttachAnchor::Path(PathBuf::from("/src")));
    harness.attach(SubAttachRequest { events: ClassSet::CONTENT, ..request });
    harness.read("build");
    harness
}

/// A storm of writes denser than a `settle` holds the burst at rest until it stops: the read is sent
/// a `settle` after the last write, not before it and not later, and concludes there, unforced, far
/// below the burst's deadline.
#[test]
fn dense_event_storm_converges_naturally_below_burst_deadline() {
    let mut harness = watching(["/src/a.rs"]);

    // Eight writes, a half settle apart: each moves the close a settle past it.
    for size in 1..=8 {
        harness.disk_mut().write("/src/a.rs", size);
        harness.inject("/src/a.rs", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance(SETTLE / 2);
    }
    assert!(!harness.watch("build").is_probing(), "a half settle after the last write, it rests");
    harness.advance(SETTLE);

    assert_eq!(read_ms(&harness, "build"), 50, "the read was sent a settle after the last write");
    let fired = harness.read("build");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert!(!effect.forced, "unforced: the window closed short of the deadline");
}

/// No event cancels a read: an entry made while the Seed reads, heard at its anchor's listing, is
/// noted, the window opening at it, and the read stays in flight as it was sent.
#[test]
fn an_event_during_a_walk_keeps_the_walk() {
    let mut harness = Harness::new(["/src/a.rs"]);
    let request = anchor_request("build", SubAttachAnchor::Path(PathBuf::from("/src")));
    harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..request });
    let seed = harness.request("build").correlation();
    harness.disk_mut().create("/src/b.rs");

    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));

    assert_eq!(
        harness.request("build").correlation(),
        seed,
        "the Seed's read stands, the one sent"
    );
    let WatchState::Verifying { burst, .. } = harness.watch("build").state(harness.now()) else {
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

    assert!(late.effects().is_empty(), "the window the read met is open: no run");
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
