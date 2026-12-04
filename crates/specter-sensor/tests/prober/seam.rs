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

#![cfg(unix)]

use crossbeam::channel::{Sender, unbounded};
use slotmap::SlotMap;
use specter_core::{
    ClassSet, Input, Named, Noted, Owed, ProbeCorrelation, ProbeOutcome, ProbeRequest, ProfileId,
    ProofAuthority, ProofObligation, Reopened, ScanConfig, SubtreeScan, TreeSnapshot, Unsettled,
    diff_dir_pair, reopens,
};
use specter_sensor::{ProbeResponse, Prober, ProberResponseSender, SendError, WorkerProber};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn fresh_profile_id() -> ProfileId {
    let mut sm = SlotMap::<ProfileId, ()>::with_key();
    sm.insert(())
}

struct TestProberSink {
    tx: Sender<Input>,
}

impl ProberResponseSender for TestProberSink {
    fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
        self.tx.send(Input::ProbeResponse(response)).map_err(|_| SendError::Disconnected)
    }
}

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
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir(root.join("data")).unwrap();
    std::fs::write(root.join("data/blob.bin"), b"AAAA").unwrap();
    std::fs::create_dir(root.join("incoming")).unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(Arc::new(TestProberSink { tx }), nz(1)).unwrap();
    let p = fresh_profile_id();
    let scan_config = Arc::new(ScanConfig::from(SubtreeScan::builder().build()));
    let target: Arc<Path> = Arc::from(root.to_path_buf());

    // The shape the engine emits for every closing read of a mask that misses a class, and for a
    // Seed's: anchor-rooted, WholeSubtree-obligated. Only the view varies — the Seed's read has none;
    // each later read carries the one the answer before it committed.
    let whole = |corr: u64, prior: Option<Arc<specter_core::DirSnapshot>>| ProbeRequest::Subtree {
        owner: p,
        correlation: ProbeCorrelation::from(corr),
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
                  told: &Named| {
        reopens(
            &diff_dir_pair(prior, answer),
            root,
            Some(&TreeSnapshot::Dir(Arc::clone(prior))),
            &TreeSnapshot::Dir(Arc::clone(answer)),
            [told, &Named::default()],
            &Owed::default(),
            ClassSet::SUBTREE_CHANGES,
        )
    };

    // The Seed's read of the resting tree.
    prober.submit(whole(1, None));
    let (s0, a0) = recv_snapshot(&rx);
    assert_eq!(a0, ProofAuthority::Authoritative);

    // The point event that opens the Standard burst: `incoming`'s listing moved.
    std::fs::write(root.join("incoming/x"), b"x").unwrap();
    let mut told = Named::default();
    told.note(Noted::Listing(Arc::from(root.join("incoming"))));

    prober.submit(whole(2, Some(Arc::clone(&s0))));
    let (s1, a1) = recv_snapshot(&rx);
    assert_eq!(a1, ProofAuthority::Authoritative);
    assert_eq!(
        sorted(&s0, &s1, &told),
        Some(Reopened {
            by: Unsettled::Event,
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

    prober.submit(whole(3, Some(Arc::clone(&s1))));
    let (s2, a2) = recv_snapshot(&rx);
    assert_eq!(a2, ProofAuthority::Authoritative);
    let blob: Arc<Path> = Arc::from(root.join("data/blob.bin"));
    assert_eq!(
        sorted(&s1, &s2, &told),
        Some(Reopened {
            by: Unsettled::Surprise,
            owed: std::iter::once(Arc::clone(&blob)).collect(),
            path: Some(blob),
        }),
        "the WholeSubtree read finds the write no event announced — no false quiet",
    );

    // Writer stopped: the next read shows nothing new.
    prober.submit(whole(4, Some(Arc::clone(&s2))));
    let (s3, a3) = recv_snapshot(&rx);
    assert_eq!(a3, ProofAuthority::Authoritative);
    assert_eq!(sorted(&s2, &s3, &told), None, "a quiet tree reopens nothing");

    let _ = prober.shutdown();
}

const fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("non-zero literal in test fixture")
}
