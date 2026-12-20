//! A read owed the whole subtree, end to end on a real file system: it reads every directory afresh,
//! so an in-place rewrite, which moves no directory's `lstat`, is in its answer.

use crossbeam::channel::unbounded;
use specter_core::testkit::{entry_path, key, non_zero};
use specter_core::{
    Diff, DirSnapshot, EntryKind, EntryRef, FsIdentity, ProbeCorrelation, ProbeOutcome,
    ProbeRequest, ProofAuthority, ProofObligation, ScanConfig, SubtreeScan, diff_dir_pair,
};
use specter_sensor::testkit::EngineIn;
use specter_sensor::{Prober, WorkerProber};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn whole_subtree_reads_find_an_in_place_write() {
    let temp_dir = TempDir::new().unwrap();
    let root = temp_dir.path();
    std::fs::create_dir(root.join("data")).unwrap();
    std::fs::write(root.join("data/blob.bin"), b"AAAA").unwrap();
    std::fs::create_dir(root.join("incoming")).unwrap();

    let (tx, rx) = unbounded();
    let mut prober = WorkerProber::new(EngineIn(tx), non_zero(1)).unwrap();
    let scan_config = Arc::new(ScanConfig::from(SubtreeScan::builder().build()));
    let target: Arc<Path> = Arc::from(root);
    // The walker's answer to a read of the whole subtree over `prior`, the answer before it.
    let read = |correlation: u64, prior: Option<Arc<DirSnapshot>>| {
        prober.submit(ProbeRequest::Subtree {
            owner: key(1),
            correlation: ProbeCorrelation::from(correlation),
            target_path: Arc::clone(&target),
            anchor_path: Arc::clone(&target),
            scan_config: Arc::clone(&scan_config),
            prior,
            obligation: ProofObligation::WholeSubtree,
        });
        match rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout").outcome {
            ProbeOutcome::SubtreeProven { snapshot, authority: ProofAuthority::Authoritative } => {
                snapshot
            }
            other => panic!("expected an authoritative SubtreeProven, got {other:?}"),
        }
    };
    // The file at `relative` as a diff of two answers names it, the disk's own identity.
    let file = |relative: &str| EntryRef {
        relative: entry_path(relative),
        kind: EntryKind::File,
        fs_id: FsIdentity::from_metadata(&std::fs::symlink_metadata(root.join(relative)).unwrap()),
    };

    let snapshot0 = read(1, None);

    // A change a directory's `lstat` shows: `incoming` lists an entry more.
    std::fs::write(root.join("incoming/x"), b"x").unwrap();
    let snapshot1 = read(2, Some(Arc::clone(&snapshot0)));
    assert_eq!(
        diff_dir_pair(&snapshot0, &snapshot1),
        Diff { created: std::iter::once(file("incoming/x")).collect(), ..Diff::default() },
    );

    // A change no directory's `lstat` shows: an in-place rewrite moves the file's size and mtime,
    // and not `data`'s. The size keeps the leaf apart inside one mtime-granularity window.
    std::fs::write(root.join("data/blob.bin"), b"BBBBBBBB").unwrap();
    let snapshot2 = read(3, Some(Arc::clone(&snapshot1)));
    assert_eq!(
        diff_dir_pair(&snapshot1, &snapshot2),
        Diff { modified: std::iter::once(file("data/blob.bin")).collect(), ..Diff::default() },
        "no earlier listing of `data` stands in for its read",
    );

    // The writer stopped: the next read answers the tree as it was.
    let snapshot3 = read(4, Some(Arc::clone(&snapshot2)));
    assert_eq!(diff_dir_pair(&snapshot2, &snapshot3), Diff::default());

    let _ = prober.shutdown();
}
