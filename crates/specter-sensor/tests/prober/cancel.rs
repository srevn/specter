//! Cancellation contract: `cancel(profile)` is best-effort. The deterministic cases
//! (cancel-without-submit; resubmit-after-cancel runs; cancel-after-completion is a no-op) live here.
//! The racy-by-construction "cancel skips a queued probe" case is covered by sibling unit tests via
//! `run_worker` with a hand-seeded expectation map — that's where determinism is reachable.

use super::{anchor_request, sink};
use crossbeam::channel::unbounded;
use specter_core::testkit::{key, non_zero};
use specter_core::{Input, ProbeCorrelation, ProbeOutcome};
use specter_sensor::{Prober, WorkerProber};
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn cancel_without_prior_submit_is_noop() {
    let (tx, _rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);

    // No panic; subsequent submits unaffected.
    prober.cancel(profile);

    let _ = prober.shutdown();
}

#[test]
fn cancel_after_completion_is_noop() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);

    prober.submit(anchor_request(profile, path, 1));
    let response = match rx.recv_timeout(Duration::from_secs(2)).expect("response") {
        Input::ProbeResponse(r) => r,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(response.outcome, ProbeOutcome::AnchorOk(_)));

    // Cancel after completion: no panic; no spurious second response.
    prober.cancel(profile);
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());

    let _ = prober.shutdown();
}

#[test]
fn resubmit_after_cancel_runs_with_new_correlation() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);

    prober.submit(anchor_request(profile, path.clone(), 1));
    prober.cancel(profile);
    prober.submit(anchor_request(profile, path, 2));

    // c1 may or may not arrive (race). c2 must arrive.
    let mut got_c2 = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline && !got_c2 {
        if let Ok(Input::ProbeResponse(response)) = rx.recv_timeout(Duration::from_millis(200))
            && response.correlation == ProbeCorrelation::from(2)
        {
            got_c2 = true;
        }
    }
    assert!(got_c2, "c2 must arrive after resubmit");

    let _ = prober.shutdown();
}
