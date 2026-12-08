//! Real-fs recursive walks with `max_depth`, `exclude`, `pattern`, `hidden`. Pins the walker
//! semantics through the `WorkerProber` → `engine_inbound` channel surface.

use super::sink;
use crossbeam::channel::unbounded;
use specter_core::testkit::{key, non_zero};
use specter_core::{
    ChildEntry, DirChild, DirSnapshot, GlobPattern, Input, ProbeCorrelation, ProbeOutcome,
    ProbeRequest, ProofObligation, ScanConfig, SubtreeScan,
};
use specter_sensor::{Prober, WorkerProber};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn relative_paths(
    prober: &WorkerProber, rx: &crossbeam::channel::Receiver<Input>, anchor: PathBuf,
    scan_config: ScanConfig,
) -> BTreeSet<String> {
    let profile = key(1);
    let target_path: Arc<Path> = Arc::from(anchor);
    let anchor_path = Arc::clone(&target_path);
    prober.submit(ProbeRequest::Subtree {
        owner: profile,
        correlation: ProbeCorrelation::from(1),
        target_path,
        anchor_path,
        scan_config: Arc::new(scan_config),
        captured_with: 0,
        prior: None,
        obligation: ProofObligation::WholeSubtree,
    });
    let response = match rx.recv_timeout(Duration::from_secs(2)).expect("response") {
        Input::ProbeResponse(r) => r,
        other => panic!("unexpected: {other:?}"),
    };
    let ProbeOutcome::SubtreeProven { snapshot, .. } = response.outcome else {
        panic!("expected SubtreeProven");
    };
    let mut out = BTreeSet::new();
    collect_paths(&snapshot, "", &mut out);
    out
}

fn collect_paths(snapshot: &DirSnapshot, prefix: &str, out: &mut BTreeSet<String>) {
    for (name, child) in snapshot.entries() {
        let composed =
            if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        out.insert(composed.clone());
        if let ChildEntry::Dir(DirChild::Covered(listing)) = child {
            collect_paths(listing, &composed, out);
        }
    }
}

#[test]
fn recursive_walk_with_max_depth_three_collects_three_levels() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir_all(temp_dir.path().join("a/b/c")).unwrap();
    std::fs::write(temp_dir.path().join("a/b/c/file.c"), b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let scan_config =
        ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(3)).build());
    let paths = relative_paths(&prober, &rx, temp_dir.path().to_path_buf(), scan_config);
    // depth 1: a; 2: a/b; 3: a/b/c; 4 (file): excluded.
    assert!(paths.contains("a"));
    assert!(paths.contains("a/b"));
    assert!(paths.contains("a/b/c"));
    assert!(!paths.contains("a/b/c/file.c"));

    let _ = prober.shutdown();
}

#[test]
fn exclude_target_dir_omits_subtree_contents() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join("target")).unwrap();
    std::fs::write(temp_dir.path().join("target/foo"), b"x").unwrap();
    std::fs::write(temp_dir.path().join("target/bar"), b"x").unwrap();
    std::fs::create_dir(temp_dir.path().join("src")).unwrap();
    std::fs::write(temp_dir.path().join("src/main.c"), b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let scan_config = ScanConfig::from(
        SubtreeScan::builder().exclude(GlobPattern::compile("target/**").unwrap()).build(),
    );
    let paths = relative_paths(&prober, &rx, temp_dir.path().to_path_buf(), scan_config);
    // No entry under `target/` is emitted (every cumulative path starting with `target/` matches
    // the glob).
    assert!(paths.iter().all(|s| !s.starts_with("target/")));
    assert!(paths.contains("src"));
    assert!(paths.contains("src/main.c"));

    let _ = prober.shutdown();
}

#[test]
fn pattern_double_star_matches_recursive_files() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join("src")).unwrap();
    std::fs::write(temp_dir.path().join("src/main.c"), b"x").unwrap();
    std::fs::write(temp_dir.path().join("src/foo.txt"), b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let scan_config = ScanConfig::from(
        SubtreeScan::builder().pattern(GlobPattern::compile("**/*.c").unwrap()).build(),
    );
    let paths = relative_paths(&prober, &rx, temp_dir.path().to_path_buf(), scan_config);
    // Dirs always emit (pattern bypass); .c file emits; .txt does not.
    assert!(paths.contains("src"));
    assert!(paths.contains("src/main.c"));
    assert!(!paths.contains("src/foo.txt"));

    let _ = prober.shutdown();
}

#[test]
fn hidden_false_skips_dot_subtree_entirely() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join(".git")).unwrap();
    std::fs::write(temp_dir.path().join(".git/HEAD"), b"x").unwrap();
    std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let scan_config = ScanConfig::from(SubtreeScan::builder().hidden(false).build());
    let paths = relative_paths(&prober, &rx, temp_dir.path().to_path_buf(), scan_config);
    assert!(!paths.contains(".git"));
    assert!(!paths.contains(".git/HEAD"));
    assert!(paths.contains("main.c"));

    let _ = prober.shutdown();
}

#[test]
fn hidden_true_includes_dot_subtree() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join(".git")).unwrap();
    std::fs::write(temp_dir.path().join(".git/HEAD"), b"x").unwrap();

    let (tx, rx) = unbounded::<Input>();
    let mut prober = WorkerProber::new(sink(tx), non_zero(1)).unwrap();
    let scan_config = ScanConfig::from(SubtreeScan::builder().hidden(true).build());
    let paths = relative_paths(&prober, &rx, temp_dir.path().to_path_buf(), scan_config);
    assert!(paths.contains(".git"));
    assert!(paths.contains(".git/HEAD"));

    let _ = prober.shutdown();
}
