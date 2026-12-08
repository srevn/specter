//! A walk holds [`WALK_DESCRIPTORS`] at most, and one that runs out of descriptors says nothing of
//! the tree. With that many free, a walk two levels deep reads: it holds one directory open at a
//! time. With none, the walk root's open fails `EMFILE` and the probe answers `Failed(Pressure)`;
//! every open goes through the same classifier, so the root's open stands for all of them.
//!
//! The lowered rlimit is the process's; nextest runs each test in a process of its own.

use super::sink;
use crossbeam::channel::unbounded;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use specter_core::testkit::{key, non_zero};
use specter_core::{
    Input, ProbeCorrelation, ProbeFailure, ProbeOutcome, ProbeRequest, ProofObligation, ScanConfig,
    SubtreeScan,
};
use specter_sensor::{Prober, WALK_DESCRIPTORS, WorkerProber};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn a_walk_reads_with_its_descriptors_free_and_fails_under_pressure_with_none() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir_all(temp_dir.path().join("a/b")).unwrap();
    std::fs::write(temp_dir.path().join("a/b/f"), b"x").unwrap();
    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let owner = key(1);
    let root: Arc<Path> = Arc::from(temp_dir.path());

    // Lower the soft limit; each walk is made with every descriptor it leaves held but `free`.
    let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
    setrlimit(Resource::RLIMIT_NOFILE, 64, hard).expect("setrlimit");
    let walk_with_free = |free: usize, correlation: u64| {
        let mut held: Vec<File> = std::iter::from_fn(|| File::open("/dev/null").ok()).collect();
        held.truncate(held.len() - free);
        prober.submit(ProbeRequest::Subtree {
            owner,
            correlation: ProbeCorrelation::from(correlation),
            target_path: Arc::clone(&root),
            anchor_path: Arc::clone(&root),
            scan_config: Arc::new(ScanConfig::from(SubtreeScan::builder().build())),
            captured_with: 0,
            prior: None,
            obligation: ProofObligation::WholeSubtree,
        });
        let response = rx.recv_timeout(Duration::from_secs(10));
        // The descriptors go back before the next walk, and before `TempDir` needs one to remove
        // the tree.
        drop(held);
        match response {
            Ok(Input::ProbeResponse(response)) => response.outcome,
            other => panic!("expected a probe response, got {other:?}"),
        }
    };

    let read = walk_with_free(WALK_DESCRIPTORS, 1);
    assert!(matches!(read, ProbeOutcome::SubtreeProven { .. }), "the walk reads: {read:?}");
    let failed = walk_with_free(0, 2);
    assert!(
        matches!(failed, ProbeOutcome::Failed(ProbeFailure::Pressure { errno: libc::EMFILE })),
        "no descriptor free: {failed:?}",
    );
    let _ = prober.shutdown();
}
