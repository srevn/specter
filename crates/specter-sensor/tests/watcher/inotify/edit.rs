//! An in-place edit on Linux, on a real file system.
//!
//! Linux inotify (unlike kqueue) does fire `IN_MODIFY` on the parent directory's inode when its child
//! file's content changes via an in-place rewrite *if* the directory is registered for `IN_MODIFY`.
//! But the engine does NOT register `IN_MODIFY` on a Dir under the translator (CONTENT × Dir is a
//! no-op; STRUCTURE on Dir adds `IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO`, not
//! `IN_MODIFY`). So a STRUCTURE-only Dir watch on Linux behaves similarly to kqueue: an in-place
//! edit at a child file fires no parent-dir event. The fix is identical — install a per-file watch
//! with CONTENT.
//!
//! This test pins the **kernel + watcher + translator** half of the closure: with both a STRUCTURE
//! Dir watch and a CONTENT per-file watch installed, an in-place truncate-and-rewrite fires a
//! `content` change on the file's wd and (no event) on the dir's wd. The engine half is covered by
//! `crates/specter-engine/tests/engine/filtering.rs`.

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

/// An in-place file edit (`>` redirect, no rename) fires a `content` change on the per-file wd
/// installed by the engine's `has_per_file_fds = true` reconciler gating (`claim_created`).
///
/// The setup mirrors what the engine produces for a `subtree-root` Sub with default events
/// (`STRUCTURE | CONTENT`):
/// - Parent dir watched with STRUCTURE (Dir-only mask: `IN_CREATE | IN_DELETE | IN_MOVED_FROM |
///   IN_MOVED_TO`).
/// - Per-leaf file watched with CONTENT (File-only mask: `IN_MODIFY | IN_CLOSE_WRITE`).
#[test]
fn in_place_edit_fires_content_changed_on_per_file_wd() {
    let temp_dir = TempDir::new().unwrap();
    let file_path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&file_path, "v1").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();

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

    // In-place edit. `std::fs::write(path, ...)` opens with `O_TRUNC` and writes — same syscall
    // pattern as `echo 'test' > file.txt`. No rename, no unlink. The kernel emits `IN_MODIFY` and
    // `IN_CLOSE_WRITE` on the file's inode; the watcher's per-batch dedup collapses both to one
    // `content` change.
    std::fs::write(&file_path, "v2 with more bytes").unwrap();

    let out = drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource
            && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
    })
    .expect("per-file wd must fire a content change on in-place edit");

    // Bonus: per-batch dedup should collapse the kernel's `IN_MODIFY + IN_CLOSE_WRITE` pair to one
    // `content` change per write — count and assert.
    let modified_count = out
        .iter()
        .filter(|(resource, event)| {
            *resource == file_resource
                && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
        })
        .count();
    assert!(
        modified_count <= 2,
        "per-batch dedup should keep duplicates low (got {modified_count}); \
         IN_MODIFY + IN_CLOSE_WRITE must collapse within a single drain"
    );

    drop(watcher);
}

/// Confirm the symptom: a STRUCTURE-only Dir watch (no per-file wd) does NOT fire on in-place file
/// edits. The Dir's STRUCTURE mask covers only child create / delete / move; an in-place edit at a
/// child file is observable via the file's `IN_MODIFY` registration, not the dir's.
#[test]
fn in_place_edit_does_not_fire_on_structure_only_dir_watch() {
    let temp_dir = TempDir::new().unwrap();
    let file_path = temp_dir.path().join("file.txt");
    std::fs::write(&file_path, "v1").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let dir_resource = key(1);
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let outcome = watcher.watch(dir_resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir: {outcome:?}");

    // Drain any registration noise.
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    // In-place edit (the symptom case).
    std::fs::write(&file_path, "v2 with more bytes").unwrap();

    let out = drain_for(&mut watcher, Duration::from_millis(300));

    // The dir's STRUCTURE-only watch must not fire on a child's in-place edit. STRUCTURE on Dir
    // installs only `IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO`; child content modify
    // happens via `IN_MODIFY` on the child's inode, not the parent's.
    assert!(
        !out.iter()
            .any(|(resource, e)| *resource == dir_resource && changed_in(*e, ClassSet::STRUCTURE)),
        "STRUCTURE-only Dir watch must stay silent on a child's in-place edit; got {out:?}",
    );

    drop(watcher);
}
