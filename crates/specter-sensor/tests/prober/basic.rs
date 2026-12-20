//! `WorkerProber` round-trip smoke tests against real `tempfile::TempDir` fixtures: `AnchorFile`
//! and Subtree probes, Vanished on missing/kind-mismatch.

use crossbeam::channel::{Receiver, unbounded};
use specter_core::testkit::{anchor_file_request, key, non_zero, subtree_walk};
use specter_core::{
    EntryKind, ProbeCorrelation, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse, Stamp,
    WatchId,
};
use specter_sensor::testkit::EngineIn;
use specter_sensor::{Prober, WorkerProber};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn subtree_request(watch: WatchId, anchor_path: &Path, correlation: u64) -> ProbeRequest {
    let anchor_path: Arc<Path> = Arc::from(anchor_path);
    ProbeRequest {
        owner: watch,
        correlation: ProbeCorrelation::from(correlation),
        anchor_path: Arc::clone(&anchor_path),
        read: ProbeRead::Subtree(subtree_walk(anchor_path)),
    }
}

fn recv_response(rx: &Receiver<ProbeResponse>) -> ProbeResponse {
    rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout")
}

#[test]
fn anchor_file_round_trip_emits_anchor_ok_with_leaf() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("foo.c");
    std::fs::write(&path, b"hello").unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();

    let watch = key(1);
    prober.submit(anchor_file_request(watch, &path, 1));

    let response = recv_response(&rx);
    assert_eq!(response.owner, watch);
    assert_eq!(response.correlation, ProbeCorrelation::from(1));
    let ProbeOutcome::AnchorOk(leaf) = response.outcome else {
        panic!("expected AnchorOk, got {:?}", response.outcome);
    };
    assert_eq!(leaf.kind(), EntryKind::File);
    assert_eq!(leaf.stamp().map(Stamp::size), Some(5));

    let _ = prober.shutdown();
}

#[test]
fn subtree_round_trip_emits_subtree_ok_with_children() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
    std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
    std::fs::write(temp_dir.path().join("sub/b.c"), b"x").unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();

    let watch = key(1);
    prober.submit(subtree_request(watch, temp_dir.path(), 7));

    let response = recv_response(&rx);
    assert_eq!(response.correlation, ProbeCorrelation::from(7));
    let ProbeOutcome::SubtreeProven { snapshot, .. } = response.outcome else {
        panic!("expected SubtreeProven");
    };
    let names: Vec<&str> =
        snapshot.entries().keys().map(compact_str::CompactString::as_str).collect();
    assert!(names.contains(&"a.c"));
    assert!(names.contains(&"sub"));
    let sub_arc = snapshot.find_covered_dir("sub").expect("recursive subtree present");
    assert!(sub_arc.entries().contains_key("b.c"));

    let _ = prober.shutdown();
}

#[test]
fn anchor_file_missing_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("nope");

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let watch = key(1);
    prober.submit(anchor_file_request(watch, &path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn subtree_missing_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("nope");

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let watch = key(1);
    prober.submit(subtree_request(watch, &path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn anchor_file_on_directory_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let watch = key(1);
    prober.submit(anchor_file_request(watch, temp_dir.path(), 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn subtree_on_file_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("file.txt");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let watch = key(1);
    prober.submit(subtree_request(watch, &path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn correlation_is_echoed_unchanged() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let watch = key(1);
    prober.submit(anchor_file_request(watch, &path, 99));

    let response = recv_response(&rx);
    assert_eq!(response.correlation, ProbeCorrelation::from(99));
    assert_eq!(response.owner, watch);

    let _ = prober.shutdown();
}
