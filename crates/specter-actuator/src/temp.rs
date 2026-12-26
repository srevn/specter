//! A run's diff file, which `SPECTER_DIFF_PATH` names: what the run was handed, a line a change.
//!
//! # Its name
//!
//! `specter-{pid}-{number:016x}.diff` in the daemon's temp directory: the daemon's pid, for whoever
//! cleans up after one that was killed, and a number drawn for the file. Other users may write in
//! that directory, and one that put a file or a link at the name first would have the diff written
//! through it: so nobody can foresee the number, and the file is made only where nothing stands.
//!
//! # Its lines
//!
//! One entry a line, tab-separated, in this order:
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
//! # Its end
//!
//! The handle unlinks the file as it drops. A daemon that is killed, or that a second Ctrl-C ends
//! at once, drops nothing: its files are left, to whatever cleans the temp directory.
//!
//! # Embedded-delimiter limitation
//!
//! The sensor's walk accepts any filename byte except `/` and NUL — including `\n` and `\t`. Segments
//! carrying these bytes corrupt both this file's tab-separated format and the resolver's
//! newline-joined `SPECTER_{CREATED,DELETED,MODIFIED,RENAMED_FROM,RENAMED_TO,EXCLUDED}` env vars.
//! Operators with such filenames in watched trees should parse `SPECTER_DIFF_PATH` records
//! defensively (e.g., a NUL-terminated reader) or constrain their watch roots.

use crate::resolve::render_relative;
use specter_core::{Diff, EntryRef};
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Creation mode for the diff temp file. `0o600` is owner read/write only: the tab-separated body
/// discloses watched-path segments and inode numbers, and `temp_dir` is a shared location (real
/// `/tmp` on Linux) that other local users can list. Applied at `open` time, so the file is never
/// observable at a wider mode.
const DIFF_FILE_MODE: u32 = 0o600;

/// A diff file on disk, written whole, and unlinked as its handle drops.
#[derive(Debug)]
pub(crate) struct DiffTempFile {
    path: PathBuf,
}

impl DiffTempFile {
    /// Writes `diff` to a new file in `temp_dir`, whose name holds `pid`, the daemon's: each entry
    /// is said under `base`, its anchor's path from the directory its command runs in
    /// ([`render_relative`]). An error leaves no file.
    pub(crate) fn create(
        temp_dir: &Path, pid: u32, base: Option<&Path>, diff: &Diff,
    ) -> io::Result<Self> {
        // A hasher's key is the one thing std draws at random: what nothing hashes to under a new
        // one is a number nobody can foresee.
        let number = RandomState::new().hash_one(());
        Self::create_at(temp_dir.join(format!("specter-{pid}-{number:016x}.diff")), base, diff)
    }

    /// [`Self::create`] at `path`, where nothing may stand: a file or a link there is another's,
    /// which the open refuses, following no link, and which is left as it is.
    fn create_at(path: PathBuf, base: Option<&Path>, diff: &Diff) -> io::Result<Self> {
        let file =
            OpenOptions::new().write(true).create_new(true).mode(DIFF_FILE_MODE).open(&path)?;
        // The file is the handle's from here, so a write that fails unlinks it.
        let handle = Self { path };
        write_diff(file, base, diff)?;
        Ok(handle)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DiffTempFile {
    /// Best-effort, and silent where a command took the file away itself.
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(path = ?self.path, ?error, "tmp diff file cleanup failed");
        }
    }
}

/// Writes `diff` to `file`, in the lines this module's header lists. Flushed and not synced: its
/// readers are commands on this host.
fn write_diff(file: File, base: Option<&Path>, diff: &Diff) -> io::Result<()> {
    let mut buf = BufWriter::new(file);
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
    buf.flush()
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

#[cfg(test)]
mod tests {
    //! Sibling unit tests for [`crate::temp`].

    use super::*;
    use smallvec::smallvec;
    use specter_core::testkit::entry_path;
    use specter_core::{EntryKind, FsIdentity, Rename};
    use std::os::unix::fs::symlink;

    fn entry(relative: &str, inode: u64) -> EntryRef {
        EntryRef {
            relative: entry_path(relative),
            kind: EntryKind::File,
            fs_id: FsIdentity::synthetic(inode, 0),
        }
    }

    /// A file is made in the directory it is handed, by a name that holds the pid it is handed and
    /// a number of its own: two made at once part in that number.
    #[test]
    fn create_draws_each_file_a_name_of_its_own() {
        let dir = tempfile::tempdir().expect("tempdir");
        let create =
            || DiffTempFile::create(dir.path(), 42, None, &Diff::default()).expect("create");
        let (one, other) = (create(), create());
        assert_ne!(one.path(), other.path());
        for path in [one.path(), other.path()] {
            assert_eq!(path.parent(), Some(dir.path()));
            let name = path.file_name().expect("name").to_string_lossy();
            assert!(name.starts_with("specter-42-") && name.ends_with(".diff"), "{name}");
        }
    }

    /// What stands at the name is another's: a file, or a link, to a file or to nothing, is refused
    /// and left as it is, and no diff goes through it.
    #[test]
    fn create_refuses_what_stands_at_the_name_and_leaves_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("file"), "another's").expect("a file");
        symlink(at("file"), at("link")).expect("a link to it");
        symlink(at("nothing"), at("dangling")).expect("a link to nothing");
        let diff = Diff { created: smallvec![entry("c1", 1)], ..Default::default() };
        for name in ["file", "link", "dangling"] {
            let refused = DiffTempFile::create_at(at(name), None, &diff).expect_err(name);
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists, "{name}");
            assert!(at(name).symlink_metadata().is_ok(), "{name} stands");
        }
        assert_eq!(std::fs::read_to_string(at("file")).expect("read"), "another's");
        assert!(!at("nothing").exists(), "nothing is made through a link");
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
        let handle = DiffTempFile::create(dir.path(), 1, None, &diff).expect("create");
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
        let handle = DiffTempFile::create(dir.path(), 1, None, &diff).expect("create");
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
        let handle = DiffTempFile::create(dir.path(), 1, None, &diff).expect("create");
        let body = std::fs::read_to_string(handle.path()).expect("read");
        assert_eq!(body, "created\tsrc/sub/a.c\t7\n");
    }

    /// A watched file's own entry is written by the file's name, its path from the directory its
    /// command runs in.
    #[test]
    fn create_writes_a_file_anchors_own_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let diff = Diff { modified: smallvec![entry("", 7)], ..Default::default() };
        let handle =
            DiffTempFile::create(dir.path(), 1, Some(Path::new("f")), &diff).expect("create");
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
        let handle = DiffTempFile::create(dir.path(), 1, None, &Diff::default()).expect("create");
        let mode = std::fs::metadata(handle.path()).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "diff tmp file must be owner read/write only");
    }

    #[test]
    fn drop_unlinks_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle = DiffTempFile::create(dir.path(), 1, None, &Diff::default()).expect("create");
        let path = handle.path().to_path_buf();
        assert!(path.exists(), "file exists pre-drop");
        drop(handle);
        assert!(!path.exists(), "file unlinked on drop");
    }

    /// A file a command took away itself is no failure as its handle drops.
    #[test]
    fn drop_silent_when_file_already_unlinked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle = DiffTempFile::create(dir.path(), 1, None, &Diff::default()).expect("create");
        let path = handle.path().to_path_buf();
        std::fs::remove_file(&path).expect("preremove");
        assert!(!path.exists());
        drop(handle);
    }
}
