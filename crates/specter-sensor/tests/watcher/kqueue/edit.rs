//! In-place file edit (`echo 'test' > file.txt`) inside a subtree-root watched directory does **not**
//! bump the parent directory's mtime on APFS / HFS+, so a `STRUCTURE`-only watch on the parent emits
//! no event. The fix: when the user's events mask includes `CONTENT`, the engine sets
//! `has_per_file_fds = true` and registers a per-file FD on every covered Leaf (driven by
//! `claim_created` / `ensure_descendant` in `crates/specter-engine/src/graft.rs`). The kernel then
//! emits `NOTE_WRITE` plus `NOTE_EXTEND` on the file's own FD; the watcher normalizes that to a
//! `content` change.
//!
//! This test pins the **kernel + watcher + translator** half of the closure: when the watcher
//! installs both a Dir watch (STRUCTURE) and a per-file watch (CONTENT), an in-place edit fires a
//! `content` change on the file's FD and nothing on the dir's. The engine half is covered by
//! `crates/specter-engine/tests/engine/filtering.rs`'s
//! `default_subtree_root_emits_per_file_watch_on_leaves`.

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

/// In-place file edit (`>` redirect, no rename) fires a `content` change on the per-file FD installed
/// by the engine's `has_per_file_fds = true` reconciler gating (`claim_created`).
///
/// The setup mirrors what the engine produces for a `subtree-root` Sub with default events
/// (`STRUCTURE | CONTENT`):
/// - Parent dir watched with STRUCTURE (Dir-only fflags: `NOTE_WRITE` | `NOTE_EXTEND` | `NOTE_LINK`).
/// - Per-leaf file watched with CONTENT (File-only fflags: `NOTE_WRITE` | `NOTE_EXTEND`).
///
/// On APFS / HFS+, an in-place rewrite of `file.txt` does NOT modify the parent dir's mtime — the
/// dir's `NOTE_WRITE` does not fire. Without the per-file FD, the engine would never see this change.
/// With the per-file FD, the kernel emits `NOTE_WRITE` on the file directly, which the watcher
/// normalizes to a `content` change.
#[test]
fn in_place_edit_fires_content_changed_on_per_file_fd() {
    let temp_dir = TempDir::new().unwrap();
    let file_path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&file_path, "v1").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();

    // Engine's typical registration for a subtree-root × default events Sub: dir with STRUCTURE,
    // file with CONTENT.
    let dir_resource = key(1);
    let file_resource = key(2);
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let dir_watch = watcher.watch(dir_resource, &dir, ClassSet::STRUCTURE);
    assert!(
        matches!(dir_watch, WatchOutcome::Placed(_)),
        "watch dir with STRUCTURE: {dir_watch:?}"
    );
    let file_watch = watcher.watch(file_resource, &file_path, ClassSet::CONTENT);
    assert!(
        matches!(file_watch, WatchOutcome::Placed(_)),
        "watch file with CONTENT: {file_watch:?}"
    );

    // In-place edit. The shell's `>` redirect on macOS opens the existing file with O_TRUNC then
    // writes — same syscall pattern as `echo 'test' > file.txt`. Crucially this does NOT rename or
    // unlink, so the parent dir's mtime stays put.
    std::fs::write(&file_path, "v2 with more bytes").unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource
            && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
    })
    .expect("per-file FD must fire a content change on in-place edit");

    drop(watcher);
}

/// Confirm the symptom: a STRUCTURE-only Dir watch (no per-file FD) does NOT fire on in-place file
/// edits. This is the exact failure mode the event-filtering primitive's default mask was designed
/// to fix.
///
/// The test asserts the absence of an event for ~300 ms — long enough to be confident that the kernel
/// isn't going to deliver one. If APFS or HFS+ ever changes its mtime semantics this test will fail
/// and the design rationale needs revisiting.
#[test]
fn in_place_edit_does_not_fire_on_dir_watch_alone() {
    let temp_dir = TempDir::new().unwrap();
    let file_path = temp_dir.path().join("file.txt");
    std::fs::write(&file_path, "v1").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let dir_resource = key(1);
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let outcome = watcher.watch(dir_resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir: {outcome:?}");

    // Drain any registration ack noise so the post-edit drain is clean.
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    // In-place edit (the symptom case).
    std::fs::write(&file_path, "v2 with more bytes").unwrap();

    let out = drain_for(&mut watcher, Duration::from_millis(300));

    // The dir's STRUCTURE watch must NOT fire on an in-place edit. If it does, the documented design
    // assumption (APFS/HFS+ doesn't bump parent mtime on in-place writes) is violated and the
    // rationale needs revisiting.
    assert!(
        !out.iter()
            .any(|(resource, e)| *resource == dir_resource && changed_in(*e, ClassSet::STRUCTURE)),
        "design assumption: in-place edit does not bump parent dir mtime → \
         dir's STRUCTURE watch must stay silent; got {out:?}",
    );

    drop(watcher);
}
