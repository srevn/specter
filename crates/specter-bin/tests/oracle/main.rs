//! The oracle: each test a row of the change matrix, as a scenario of the stepped world
//! (`specter_bin::testkit::world`) pinned to the daemon's answer, or, where the row turns on the
//! kernel's limits or on a command that runs, on the built daemon itself ([`daemon`]). A row is named
//! for its letter — from a first event to the fire (A), while the command runs (B), from the exit
//! to rest (C), outside the burst machine (D), what a quiet window may be read as (E), the read at
//! the exit (F), and the cases met beyond them (H) — and a row that answers for another names it in
//! its doc.
//!
//! Every world here holds its watched tree at `w`, under a watch named `w`, `settle` 1 s and
//! `max_settle` 8 s unless the row says otherwise. Its cold Seed reads `w` at 3 and pins at 4.

mod a;
mod b;
mod c;
mod d;
mod daemon;
mod e;
mod f;
mod h;

use specter_bin::testkit::world::{Op, Scenario, Watch};
use specter_core::ClassSet;

/// The default mask of a subtree watch: `structure` and `content`.
const DEFAULT: ClassSet = ClassSet::DEFAULT_SUBTREE_ROOT;
const STRUCTURE: ClassSet = ClassSet::STRUCTURE;

/// A world holding `w`, watched under `events`.
fn w(events: ClassSet) -> Scenario {
    on(Watch::at("w").events(events))
}

/// A world holding `w`, watched by `watch`.
fn on(watch: Watch) -> Scenario {
    Scenario::new().with(Op::mkdir("w")).watch(watch)
}

/// `prime.txt` made at 1000: the watch runs once, and has fired, before the row begins.
fn primed(scenario: Scenario) -> Scenario {
    scenario.at(1000, Op::write("w/prime.txt", 1))
}

/// A row's pin where the platform's watcher decides it: kqueue's, or inotify's.
fn per_watcher<T>(kqueue: T, inotify: T) -> T {
    if cfg!(target_os = "linux") { inotify } else { kqueue }
}

/// `w/<prefix>01`, `02`, … `n`, one byte each, the first at `from` and one every `step` ms.
fn creates(scenario: Scenario, prefix: &str, from: u64, step: u64, n: usize) -> Scenario {
    scenario.each(from, step, (1..=n).map(|i| Op::write(format!("w/{prefix}{i:02}"), 1)))
}
