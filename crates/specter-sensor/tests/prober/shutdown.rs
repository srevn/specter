//! `shutdown(self)` cleanly drops the queue Sender, joins workers, and returns each worker's `(index,
//! thread::Result<()>)` for the bin to log. `drop(prober)` without an explicit shutdown still
//! terminates workers via channel disconnect — workers run to completion on pending probes, then
//! exit.

use super::{anchor_request, sink};
use crossbeam::channel::unbounded;
use specter_core::Input;
use specter_core::testkit::{key, non_zero};
use specter_sensor::{Prober, WorkerProber};
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn shutdown_with_no_pending_probes_returns_ok_per_worker() {
    let (tx, _rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(4)).unwrap();
    let results = prober.shutdown();
    assert_eq!(results.len(), 4);
    for (index, result) in results {
        result.unwrap_or_else(|_| panic!("worker {index} exited unclean"));
    }
}

#[test]
fn shutdown_after_completed_probe_returns_ok() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(2)).unwrap();
    let profile = key(1);
    prober.submit(anchor_request(profile, path, 1));
    let _ = rx.recv_timeout(Duration::from_secs(2)).expect("response");
    let results = prober.shutdown();
    assert_eq!(results.len(), 2);
    for (index, result) in results {
        result.unwrap_or_else(|_| panic!("worker {index} exited unclean"));
    }
}

#[test]
fn drop_without_shutdown_terminates_workers_via_channel_disconnect() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    {
        let prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
        let profile = key(1);
        prober.submit(anchor_request(profile, path, 1));
        // Wait for response before dropping — workers process the pending probe before the queue
        // Sender drop reaches them.
        let _ = rx.recv_timeout(Duration::from_secs(2)).expect("response");
        // Implicit drop here: queue_tx drops with prober → workers see Disconnected on next recv →
        // exit on their own. We don't observe their JoinHandle (detached).
    }
    // After drop, the prober's `Arc<dyn ProberResponseSender>` clones have all dropped (workers
    // exited), releasing the only `Sender<Input>` clone inside the sink. The receiver observes
    // `Disconnected`; either way, no spurious post-drop messages.
    assert!(rx.try_recv().is_err(), "no spurious post-drop messages");
}
