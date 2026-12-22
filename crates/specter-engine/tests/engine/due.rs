//! What falls due with nothing said to it — a resting burst's next read, a burst's deadline — taken
//! in the order it fell: an instant at a time, by a tick that wakes past several too; the bursts
//! due at one instant by one step, in their watches' order; and a burst's deadline before the rest
//! that falls with it.

use super::{chains, reads_in_ms, request};
use specter_core::{ClassSet, FsEvent};
use specter_engine::Input;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE};
use std::path::Path;
use std::time::{Duration, Instant};

/// Two bursts that rest until one instant send their reads in their watches' order, not in the order
/// they were woken.
#[test]
fn bursts_due_at_one_instant_are_taken_in_their_watches_order() {
    let mut harness = Harness::new(["/b/f", "/a/f"]);
    for name in ["b", "a"] {
        harness.attach(request(name, &format!("/{name}"), ClassSet::CONTENT));
        harness.read(name);
    }
    assert!(harness.watch("b").id() < harness.watch("a").id(), "b is numbered first");
    for name in ["a", "b"] {
        let file = format!("/{name}/f");
        harness.disk_mut().write(&file, 1);
        harness.inject(file, FsEvent::Changed(ClassSet::CONTENT));
    }
    assert_eq!(reads_in_ms(&harness, "a"), reads_in_ms(&harness, "b"), "due at one instant");

    harness.advance(SETTLE);

    // A correlation is minted as its read is sent.
    let [a, b] = ["a", "b"].map(|name| harness.request(name).correlation.as_u64());
    assert!(b < a, "b's read first");
}

/// Two bursts that rest until one instant are taken by one step there, where a step a millisecond
/// before takes nothing and says nothing.
#[test]
fn bursts_due_at_one_instant_are_taken_by_one_step() {
    let mut harness = Harness::new(["/a/f", "/b/f"]);
    for name in ["a", "b"] {
        harness.attach(request(name, &format!("/{name}"), ClassSet::CONTENT));
        harness.read(name);
        let file = format!("/{name}/f");
        harness.disk_mut().write(&file, 1);
        harness.inject(file, FsEvent::Changed(ClassSet::CONTENT));
    }
    let rest = reads_in_ms(&harness, "a");
    assert_eq!(reads_in_ms(&harness, "b"), rest, "due at one instant");

    harness.delay(Duration::from_millis(rest - 1));
    let early = harness.step(Input::Due);
    assert!(early.probe_ops().is_empty() && early.diagnostics.is_empty(), "{early:?}");
    harness.delay(Duration::from_millis(1));
    harness.step(Input::Due);

    assert!(harness.watch("a").is_probing() && harness.watch("b").is_probing(), "both reads sent");
}

/// `w` on `/w`, which holds the directory `d`, at rest and bounded at `max_settle`: a listing's event
/// at `/w` at `t0` opens its burst, whose look, sent at once, is answered `cost` later, so the burst
/// rests twenty times that cost from the answer. Hands back the harness at the answer, and `t0`.
fn looked(max_settle: Duration, cost: Duration) -> (Harness, Instant) {
    let mut harness = Harness::new(["/w/d/"]);
    let mut watch = request("w", "/w", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = max_settle;
    harness.attach(watch);
    harness.read("w");
    let t0 = harness.now();
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    assert_eq!(chains(&harness, "w"), [Path::new("/w")], "the look, sent at once");
    harness.advance(cost);
    harness.read("w");
    (harness, t0)
}

/// A burst whose look is due at the instant its deadline falls takes the deadline first: its closing
/// read, of all it was told, in place of the look.
#[test]
fn a_deadline_that_falls_with_a_rest_is_taken_first() {
    let ms = Duration::from_millis;
    let (mut harness, t0) = looked(ms(2100), ms(100));
    harness.advance(t0 + ms(2050) - harness.now());
    harness.disk_mut().create("/w/d/e");
    harness.inject("/w/d", FsEvent::Changed(ClassSet::STRUCTURE));
    let rest = ms(reads_in_ms(&harness, "w"));
    assert_eq!(harness.now() + rest, t0 + ms(2100), "its look is due at its deadline");

    harness.advance(rest);

    assert_eq!(chains(&harness, "w"), [Path::new("/w"), Path::new("/w/d")], "its closing read");
}

/// A tick that wakes past a burst's look and its deadline after it takes the look first, and then
/// the deadline, which keeps the look in flight: its answer is followed at once by the closing read.
#[test]
fn a_late_tick_takes_a_rest_and_then_the_deadline_after_it() {
    let ms = Duration::from_millis;
    let (mut harness, t0) = looked(ms(2100), ms(95));
    harness.advance(t0 + ms(1950) - harness.now());
    harness.disk_mut().create("/w/d/e");
    harness.inject("/w/d", FsEvent::Changed(ClassSet::STRUCTURE));
    let rest = ms(reads_in_ms(&harness, "w"));
    assert!(harness.now() + rest < t0 + ms(2100), "its look is due before its deadline");
    harness.delay(t0 + ms(2100) - harness.now());

    harness.advance(Duration::ZERO);

    assert_eq!(chains(&harness, "w"), [Path::new("/w/d")], "the look, taken first");
    harness.read("w");
    let closing = [Path::new("/w"), Path::new("/w/d")];
    assert_eq!(chains(&harness, "w"), closing, "the closing read, the deadline reached");
}
