//! Tmp diff file lifecycle (`SPECTER_DIFF_PATH`).
//!
//! Path: `temp_dir.join("specter-{actuator_pid}-{correlation:016x}.diff")`. Actuator-pid is used
//! (not the child pid; child pid isn't known until after `Command::spawn`, but the env var must be
//! set *before* spawn). Correlation is hex-padded to 16 chars for stable lexicographic ordering.
//! Both `temp_dir` and `actuator_pid` are captured once at actuator startup and held on
//! `pool::state::ActuatorState` — no per-Effect `getenv` or `getpid` syscall on the spawn path.
//!
//! Format (one entry per line, tab-separated, in this order):
//!
//! ```text
//! created<TAB><relative-path><TAB><inode>
//! deleted<TAB><relative-path><TAB><inode>
//! modified<TAB><relative-path><TAB><inode>
//! renamed_from<TAB><old-relative-path><TAB><inode>
//! renamed_to<TAB><new-relative-path><TAB><inode>
//! ```
//!
//! Each rename emits two consecutive lines (same inode in both, since a rename keeps its inode within
//! the one filesystem a probe reads). A path is the entry's from the directory the command runs in
//! ([`crate::resolve::render_relative`]).
//!
//! # Lifecycle
//!
//! [`DiffTempFile::create`] is atomic from the caller's perspective: either the file is fully written
//! and `sync_data`-flushed (`Ok`), or no file exists on disk (the `Err` arm runs a rollback unlink
//! before returning). Callers treating `Err` as "no file to track" are correct by construction.
//!
//! The handle is owned by its `pool::state::Plan`, which every step of the plan reads it from, and
//! dropped when the plan ends (`pool::state::ActuatorState::finish`), before its completion is sent:
//! [`DiffTempFile::drop`] unlinks the file (best-effort, ENOENT-silent). The leak-on-process-crash
//! case (no `Drop` runs on `process::exit`) is acceptable — a daemon crash is rare and tmpfiles.d /
//! periodic sweeps catch the orphan.
//!
//! # Embedded-delimiter limitation
//!
//! The sensor's walk accepts any filename byte except `/` and NUL — including `\n` and `\t`. Segments
//! carrying these bytes corrupt both this file's tab-separated format and the resolver's
//! newline-joined `SPECTER_{CREATED,DELETED,MODIFIED,RENAMED_FROM,RENAMED_TO,EXCLUDED}` env vars.
//! Operators with such filenames in watched trees should parse `SPECTER_DIFF_PATH` records
//! defensively (e.g., a NUL-terminated reader) or constrain their watch roots.

use crate::resolve::render_relative;
use specter_core::{CorrelationId, Diff, EntryRef};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Creation mode for the diff temp file. `0o600` is owner read/write only: the tab-separated body
/// discloses watched-path segments and inode numbers, and `temp_dir` is a shared location (real
/// `/tmp` on Linux) that other local users can list. Applied at `open` time, so the file is never
/// observable at a wider mode.
const DIFF_FILE_MODE: u32 = 0o600;

/// Owned handle to an actuator-materialised diff temp file.
///
/// Construction succeeds only when the file is fully written and `sync_data`-flushed; on any I/O
/// error the partially-written file is rolled back (best-effort unlink) before [`Self::create`]
/// returns. The handle's `Drop` impl unlinks the file (best-effort, ENOENT-silent) when its plan
/// ends — see the module docs for the per-plan lifecycle.
#[derive(Debug)]
pub(crate) struct DiffTempFile {
    path: PathBuf,
}

impl DiffTempFile {
    /// Allocate a path under `temp_dir` and atomically materialise the [`Diff`] into it, each entry
    /// said under `base`, its anchor's path from the directory its command runs in
    /// ([`render_relative`]). The file's name follows
    /// `specter-{actuator_pid}-{correlation:016x}.diff` (hex-padded correlation for stable
    /// lexicographic ordering across many concurrent Effects in the same `temp_dir`). On any I/O
    /// error during write or `sync_data`, the partial file is rolled back via a best-effort unlink
    /// before `Err` returns.
    pub(crate) fn create(
        temp_dir: &Path, actuator_pid: u32, correlation: CorrelationId, base: Option<&Path>,
        diff: &Diff,
    ) -> io::Result<Self> {
        let path = build_path(temp_dir, actuator_pid, correlation);
        write_diff(&path, base, diff).inspect_err(|_| unlink_quiet(&path))?;
        Ok(Self { path })
    }

    /// Borrow the on-disk path; the resolver borrows it for one `resolve_stage` call.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DiffTempFile {
    fn drop(&mut self) {
        unlink_quiet(&self.path);
    }
}

/// Build the temp path. Pure function; the caller decides whether to create the file at the returned
/// location.
fn build_path(temp_dir: &Path, actuator_pid: u32, correlation: CorrelationId) -> PathBuf {
    temp_dir.join(format!(
        "specter-{actuator_pid}-{correlation:016x}.diff",
        correlation = correlation.as_u64()
    ))
}

/// Write the [`Diff`] to `path` in the tab-separated format documented in this module's header,
/// creating `path` at [`DIFF_FILE_MODE`] (owner-only). The `BufWriter` coalesces the per-entry
/// `writeln!` calls into one `write` syscall at flush time.
fn write_diff(path: &Path, base: Option<&Path>, diff: &Diff) -> io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(DIFF_FILE_MODE)
        .open(path)?;
    let mut buf = std::io::BufWriter::new(file);
    for entry in &diff.created {
        write_entry(&mut buf, "created", base, entry)?;
    }
    for entry in &diff.deleted {
        write_entry(&mut buf, "deleted", base, entry)?;
    }
    for entry in &diff.modified {
        write_entry(&mut buf, "modified", base, entry)?;
    }
    for rename in &diff.renamed {
        write_entry(&mut buf, "renamed_from", base, &rename.from)?;
        write_entry(&mut buf, "renamed_to", base, &rename.to)?;
    }
    // `into_inner` flushes the buffer; an IntoInnerError carries the flush failure as its inner
    // `io::Error`.
    buf.into_inner().map_err(std::io::IntoInnerError::into_error)?.sync_data()
}

fn write_entry<W: Write>(
    writer: &mut W, kind: &str, base: Option<&Path>, entry: &EntryRef,
) -> io::Result<()> {
    writeln!(
        writer,
        "{kind}\t{relative}\t{inode}",
        relative = render_relative(&entry.relative, base),
        inode = entry.fs_id.inode()
    )
}

/// Best-effort unlink. Logs at `warn` on non-`NotFound` errors; ENOENT (already gone) is silent so
/// the [`DiffTempFile::drop`] arm tolerates a concurrent external unlink.
fn unlink_quiet(path: &Path) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(?path, ?error, "tmp diff file cleanup failed");
    }
}

#[cfg(test)]
mod tests {
    //! Sibling unit tests for [`crate::temp`].

    use super::*;
    use smallvec::smallvec;
    use specter_core::testkit::entry_path;
    use specter_core::{CorrelationId, Diff, EntryKind, EntryRef, FsIdentity, Rename};

    fn entry(relative: &str, inode: u64) -> EntryRef {
        EntryRef {
            relative: entry_path(relative),
            kind: EntryKind::File,
            fs_id: FsIdentity::synthetic(inode, 0),
        }
    }

    /// Pins the tmp-dir override and filename pattern: `create` MUST use its `temp_dir`,
    /// `actuator_pid`, and `correlation` arguments to build the on-disk path. A regression that reads
    /// from `std::env::temp_dir()` or `std::process::id()` would fail this test (custom `temp_dir` +
    /// custom pid won't appear in the resulting path).
    #[test]
    fn create_uses_provided_temp_dir_pid_and_correlation_in_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle =
            DiffTempFile::create(dir.path(), 42, CorrelationId::from(0xab), None, &Diff::default())
                .expect("create");
        let path = handle.path();
        assert!(
            path.starts_with(dir.path()),
            "tmp file under provided temp_dir: got {} vs {}",
            path.display(),
            dir.path().display(),
        );
        let name = path.file_name().expect("name").to_string_lossy().into_owned();
        assert_eq!(name, "specter-42-00000000000000ab.diff");
    }

    #[test]
    fn create_writes_all_categories_in_tab_separated_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let diff = Diff {
            created: smallvec![entry("c1", 1)],
            deleted: smallvec![entry("d1", 2)],
            modified: smallvec![entry("m1", 3)],
            renamed: smallvec![Rename { from: entry("from", 4), to: entry("to", 4) }],
        };
        let handle = DiffTempFile::create(dir.path(), 1, CorrelationId::from(0), None, &diff)
            .expect("create");
        let body = std::fs::read_to_string(handle.path()).expect("read");
        let expected = "created\tc1\t1\ndeleted\td1\t2\nmodified\tm1\t3\n\
                        renamed_from\tfrom\t4\nrenamed_to\tto\t4\n";
        assert_eq!(body, expected);
    }

    #[test]
    fn create_writes_rename_pair_consecutively() {
        let dir = tempfile::tempdir().expect("tempdir");
        let diff = Diff {
            renamed: smallvec![
                Rename { from: entry("a", 1), to: entry("A", 1) },
                Rename { from: entry("b", 2), to: entry("B", 2) },
            ],
            ..Default::default()
        };
        let handle = DiffTempFile::create(dir.path(), 1, CorrelationId::from(0), None, &diff)
            .expect("create");
        let body = std::fs::read_to_string(handle.path()).expect("read");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("renamed_from\ta\t"));
        assert!(lines[1].starts_with("renamed_to\tA\t"));
        assert!(lines[2].starts_with("renamed_from\tb\t"));
        assert!(lines[3].starts_with("renamed_to\tB\t"));
    }

    #[test]
    fn create_writes_a_nested_entry_by_its_whole_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let diff = Diff { created: smallvec![entry("src/sub/a.c", 7)], ..Default::default() };
        let handle = DiffTempFile::create(dir.path(), 1, CorrelationId::from(0), None, &diff)
            .expect("create");
        let body = std::fs::read_to_string(handle.path()).expect("read");
        assert_eq!(body, "created\tsrc/sub/a.c\t7\n");
    }

    /// A watched file's own entry is written by the file's name, its path from the directory its
    /// command runs in.
    #[test]
    fn create_writes_a_file_anchors_own_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let diff = Diff { modified: smallvec![entry("", 7)], ..Default::default() };
        let handle = DiffTempFile::create(
            dir.path(),
            1,
            CorrelationId::from(0),
            Some(Path::new("f")),
            &diff,
        )
        .expect("create");
        let body = std::fs::read_to_string(handle.path()).expect("read");
        assert_eq!(body, "modified\tf\t7\n");
    }

    /// The diff body discloses watched-path segments and inodes, and `temp_dir` is a shared location
    /// other local users can list. Pins the `0o600` creation mode — a regression to `File::create`
    /// (mode `0o644`) would leave the file world-readable and fail here.
    #[test]
    fn create_sets_owner_only_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let handle =
            DiffTempFile::create(dir.path(), 1, CorrelationId::from(0), None, &Diff::default())
                .expect("create");
        let mode = std::fs::metadata(handle.path()).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "diff tmp file must be owner read/write only");
    }

    /// On any I/O failure during write, the `Err` arm must roll back the partial file before
    /// returning. Without rollback, a caller treating `Err` as "no file to track" would leak the
    /// partial. Forcing the failure: pass a `temp_dir` whose "directory" is a regular file — the
    /// `open` returns ENOTDIR on the child path.
    #[test]
    fn create_returns_err_and_leaves_no_file_on_write_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("not_a_dir");
        std::fs::write(&blocker, "x").expect("write blocker");
        let bad_temp = blocker.as_path();
        let result =
            DiffTempFile::create(bad_temp, 1, CorrelationId::from(0), None, &Diff::default());
        assert!(result.is_err(), "create must fail when temp_dir is a regular file");
        let expected_path = bad_temp.join("specter-1-0000000000000000.diff");
        assert!(
            !expected_path.exists(),
            "no partial file left on disk after Err: {}",
            expected_path.display(),
        );
    }

    #[test]
    fn drop_unlinks_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle =
            DiffTempFile::create(dir.path(), 1, CorrelationId::from(0xc0), None, &Diff::default())
                .expect("create");
        let path = handle.path().to_path_buf();
        assert!(path.exists(), "file exists pre-drop");
        drop(handle);
        assert!(!path.exists(), "file unlinked on drop");
    }

    /// ENOENT-silent contract: a concurrent external unlink between create and drop must not panic
    /// the daemon thread. Pins the `unlink_quiet` arm in [`DiffTempFile::drop`].
    #[test]
    fn drop_silent_when_file_already_unlinked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle =
            DiffTempFile::create(dir.path(), 1, CorrelationId::from(0), None, &Diff::default())
                .expect("create");
        let path = handle.path().to_path_buf();
        std::fs::remove_file(&path).expect("preremove");
        assert!(!path.exists());
        drop(handle);
    }
}
