//! The engine-obligation × walker-skip seam, end-to-end on a real filesystem.
//!
//! A mask that misses a class of the subtree's proof leaves no watch to speak for the whole subtree,
//! so every closing read the engine emits is anchor-rooted and `ProofObligation::WholeSubtree`, and
//! a write no event announced is found by the sort of a commit's diff ([`specter_core::reopens`]):
//! a difference nothing said reopens the window by a surprise, and the read after the writer stops
//! shows none. That is sound only if the walker delivers *full fresh reads* under `WholeSubtree` —
//! every frame refuses the mtime-skip against the view the last answer committed. An in-place rewrite
//! of an existing file bumps no parent-dir mtime, so any frame taken from the view unread would hide
//! it; under `Chains` the off-chain `data/` frame is exactly such a frame.
//!
//! Real `WorkerProber`, real `reopens`: the off-chain in-place write landing between two closing
//! reads is a surprise (no false quiet), and once the writer stops, the next read reopens nothing.

use super::sink;
use crossbeam::channel::unbounded;
use specter_core::testkit::{key, non_zero};
use specter_core::{
    ClassSet, EntryNote, EntryNotes, Input, PathScope, ProbeCorrelation, ProbeOutcome,
    ProbeRequest, ProofAuthority, ProofObligation, ScanConfig, SubtreeScan, TreeSnapshot,
    WindowReopening, WindowTrigger, diff_dir_pair, reopens,
};
use specter_sensor::{Prober, WorkerProber};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn recv_snapshot(
    rx: &crossbeam::channel::Receiver<Input>,
) -> (Arc<specter_core::DirSnapshot>, ProofAuthority) {
    match rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout") {
        Input::ProbeResponse(r) => match r.outcome {
            ProbeOutcome::SubtreeProven { snapshot, authority } => (snapshot, authority),
            other => panic!("expected SubtreeProven, got {other:?}"),
        },
        other => panic!("unexpected input: {other:?}"),
    }
}

#[test]
fn whole_subtree_reads_find_an_offchain_inplace_write() {
    let temp_dir = TempDir::new().unwrap();
    let root = temp_dir.path();
    std::fs::create_dir(root.join("data")).unwrap();
    std::fs::write(root.join("data/blob.bin"), b"AAAA").unwrap();
    std::fs::create_dir(root.join("incoming")).unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let profile = key(1);
    let scan_config = Arc::new(ScanConfig::from(SubtreeScan::builder().build()));
    let target: Arc<Path> = Arc::from(root.to_path_buf());

    // The shape the engine emits for every closing read of a mask that misses a class, and for a
    // Seed's: anchor-rooted, WholeSubtree-obligated. Only the view varies — the Seed's read has none;
    // each later read carries the one the answer before it committed.
    let whole =
        |correlation: u64, prior: Option<Arc<specter_core::DirSnapshot>>| ProbeRequest::Subtree {
            owner: profile,
            correlation: ProbeCorrelation::from(correlation),
            target_path: Arc::clone(&target),
            anchor_path: Arc::clone(&target),
            scan_config: Arc::clone(&scan_config),
            captured_with: 0,
            prior,
            obligation: ProofObligation::WholeSubtree,
        };
    // What a commit of `answer` over `prior` reopens, the burst told `told`.
    let sorted = |prior: &Arc<specter_core::DirSnapshot>,
                  answer: &Arc<specter_core::DirSnapshot>,
                  told: &EntryNotes| {
        reopens(
            &diff_dir_pair(prior, answer),
            root,
            Some(&TreeSnapshot::Dir(Arc::clone(prior))),
            &TreeSnapshot::Dir(Arc::clone(answer)),
            [told, &EntryNotes::default()],
            &PathScope::default(),
            ClassSet::SUBTREE_CHANGES,
        )
    };

    // The Seed's read of the resting tree.
    prober.submit(whole(1, None));
    let (snapshot0, authority0) = recv_snapshot(&rx);
    assert_eq!(authority0, ProofAuthority::Authoritative);

    // The point event that opens the Standard burst: `incoming`'s listing moved.
    std::fs::write(root.join("incoming/x"), b"x").unwrap();
    let mut told = EntryNotes::default();
    told.note(EntryNote::Listing(Arc::from(root.join("incoming"))));

    prober.submit(whole(2, Some(Arc::clone(&snapshot0))));
    let (snapshot1, authority1) = recv_snapshot(&rx);
    assert_eq!(authority1, ProofAuthority::Authoritative);
    assert_eq!(
        sorted(&snapshot0, &snapshot1, &told),
        Some(WindowReopening {
            by: WindowTrigger::Event,
            owed: specter_core::PathSet::new(),
            path: Some(Arc::from(root.join("incoming/x"))),
        }),
        "`incoming/x` is seen for the first time, announced by its listing",
    );

    // The mmap-style writer no event announces lands BETWEEN the reads: an in-place rewrite of an
    // existing file. The leaf's own size and mtime move; the parent dir's mtime does not — under a
    // Chains obligation this frame would be taken from the view unread and the write would hide.
    // The size change keeps the leaf distinct even inside one mtime-granularity window.
    std::fs::write(root.join("data/blob.bin"), b"BBBBBBBB").unwrap();

    prober.submit(whole(3, Some(Arc::clone(&snapshot1))));
    let (snapshot2, authority2) = recv_snapshot(&rx);
    assert_eq!(authority2, ProofAuthority::Authoritative);
    let blob: Arc<Path> = Arc::from(root.join("data/blob.bin"));
    assert_eq!(
        sorted(&snapshot1, &snapshot2, &told),
        Some(WindowReopening {
            by: WindowTrigger::Surprise,
            owed: std::iter::once(Arc::clone(&blob)).collect(),
            path: Some(blob),
        }),
        "the WholeSubtree read finds the write no event announced — no false quiet",
    );

    // Writer stopped: the next read shows nothing new.
    prober.submit(whole(4, Some(Arc::clone(&snapshot2))));
    let (snapshot3, authority3) = recv_snapshot(&rx);
    assert_eq!(authority3, ProofAuthority::Authoritative);
    assert_eq!(sorted(&snapshot2, &snapshot3, &told), None, "a quiet tree reopens nothing");

    let _ = prober.shutdown();
}
