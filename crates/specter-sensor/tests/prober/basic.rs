//! `WorkerProber` round-trip smoke tests against real `tempfile::TempDir` fixtures: `AnchorFile`
//! and Subtree probes, Vanished on missing/kind-mismatch.

use super::{anchor_request, sink};
use crossbeam::channel::unbounded;
use specter_core::testkit::{key, non_zero};
use specter_core::{
    EntryKind, Input, ProbeCorrelation, ProbeOutcome, ProbeRequest, ProfileId, ProofObligation,
    ScanConfig, Stamp, SubtreeScan,
};
use specter_sensor::{Prober, WorkerProber};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn subtree_request(profile: ProfileId, target_path: PathBuf, correlation: u64) -> ProbeRequest {
    let target_path: Arc<Path> = Arc::from(target_path);
    let anchor_path = Arc::clone(&target_path);
    ProbeRequest::Subtree {
        owner: profile,
        correlation: ProbeCorrelation::from(correlation),
        target_path,
        anchor_path,
        scan_config: Arc::new(ScanConfig::from(SubtreeScan::builder().build())),
        captured_with: 0,
        prior: None,
        obligation: ProofObligation::WholeSubtree,
    }
}

fn recv_response(rx: &crossbeam::channel::Receiver<Input>) -> specter_core::ProbeResponse {
    match rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout") {
        Input::ProbeResponse(r) => r,
        other => panic!("unexpected input: {other:?}"),
    }
}

#[test]
fn anchor_file_round_trip_emits_anchor_ok_with_leaf() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("foo.c");
    std::fs::write(&path, b"hello").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();

    let profile = key(1);
    prober.submit(anchor_request(profile, path, 1));

    let response = recv_response(&rx);
    assert_eq!(response.owner, profile);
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

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();

    let profile = key(1);
    prober.submit(subtree_request(profile, temp_dir.path().to_path_buf(), 7));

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

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    prober.submit(anchor_request(profile, path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn subtree_missing_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("nope");

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    prober.submit(subtree_request(profile, path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn anchor_file_on_directory_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    prober.submit(anchor_request(profile, temp_dir.path().to_path_buf(), 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn subtree_on_file_yields_vanished() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("file.txt");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    prober.submit(subtree_request(profile, path, 1));

    let response = recv_response(&rx);
    assert!(matches!(response.outcome, ProbeOutcome::Vanished));

    let _ = prober.shutdown();
}

#[test]
fn correlation_is_echoed_unchanged() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("f");
    std::fs::write(&path, b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    prober.submit(anchor_request(profile, path, 99));

    let response = recv_response(&rx);
    assert_eq!(response.correlation, ProbeCorrelation::from(99));
    assert_eq!(response.owner, profile);

    let _ = prober.shutdown();
}
