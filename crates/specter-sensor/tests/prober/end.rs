//! The pool's end: it goes with its prober, and nothing waits for a worker.

use crossbeam::channel::{RecvTimeoutError, bounded, unbounded};
use specter_core::testkit::{anchor_file_request, key, non_zero};
use specter_sensor::testkit::EngineIn;
use specter_sensor::{Prober, WorkerProber};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

/// How long the test waits for what it holds nothing back from.
const PATIENCE: Duration = Duration::from_secs(2);

/// A prober let go is gone while a worker is held, here at its answer, as a walk over a large tree
/// holds one. Its answer taken, every worker ends, and with the last the sink they share.
#[test]
fn a_prober_let_go_waits_for_no_worker_and_each_ends_by_itself() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();
    // A channel that holds nothing: a worker waits at its answer until the test takes it.
    let (tx, rx) = bounded(0);
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(2)).unwrap();
    prober.submit(anchor_file_request(key(1), &path, 1));

    // On a thread of its own, so that a drop that waits fails the test and does not hang it.
    let (gone_tx, gone) = unbounded();
    thread::spawn(move || {
        drop(prober);
        gone_tx.send(()).expect("the test waits for it");
    });

    gone.recv_timeout(PATIENCE).expect("the prober is gone, its worker held");
    rx.recv_timeout(PATIENCE).expect("the walk it was asked for is answered");
    let after = rx.recv_timeout(PATIENCE);
    assert_eq!(after.err(), Some(RecvTimeoutError::Disconnected), "a worker holds the sink still");
}
