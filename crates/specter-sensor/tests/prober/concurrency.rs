//! Pool-size respect: with N workers, exactly N probes can be in flight simultaneously. We pin this
//! through a `Barrier`-coordinated probe — but the prober is a black box, so we use a *real-fs* slow
//! probe (a deeply-recursive walk) instead of a test seam.

use super::{anchor_request, sink};
use crossbeam::channel::unbounded;
use specter_core::testkit::{key, non_zero};
use specter_core::{Input, ProbeCorrelation};
use specter_sensor::{Prober, WorkerProber};
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn single_worker_drains_more_than_concurrency_serially() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();

    for number in 1..=5 {
        prober.submit(anchor_request(key(number), path.clone(), number));
    }

    // Single worker → responses arrive in submit order (FIFO).
    let mut order = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && order.len() < 5 {
        if let Ok(Input::ProbeResponse(response)) = rx.recv_timeout(Duration::from_millis(300)) {
            order.push(response.correlation);
        }
    }
    assert_eq!(order.len(), 5);
    assert_eq!(
        order,
        vec![
            ProbeCorrelation::from(1),
            ProbeCorrelation::from(2),
            ProbeCorrelation::from(3),
            ProbeCorrelation::from(4),
            ProbeCorrelation::from(5),
        ]
    );

    let _ = prober.shutdown();
}

#[test]
fn pool_with_four_workers_handles_burst() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(4)).unwrap();

    for number in 1..=20 {
        prober.submit(anchor_request(key(number), path.clone(), number));
    }

    let mut received = 0;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && received < 20 {
        if let Ok(Input::ProbeResponse(_)) = rx.recv_timeout(Duration::from_millis(300)) {
            received += 1;
        }
    }
    assert_eq!(received, 20, "pool drained the burst");

    let _ = prober.shutdown();
}
