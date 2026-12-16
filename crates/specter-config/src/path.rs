//! A path resolved through the filesystem: as much of it as is there canonical, and the names not
//! there yet below it as written.

use specter_core::AttachPath;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// What the filesystem refuses of a path.
#[derive(Debug)]
pub enum PathError {
    /// The path cannot be resolved at `at`, the path itself or the deepest ancestor asked:
    /// `canonicalize` failed there other than `NotFound` (`EACCES`, `ELOOP`, `ENOTDIR`, `EIO`, …),
    /// or failed `NotFound` at a `..`, which below a name not there resolves nowhere. A path that
    /// cannot be made absolute is refused at itself.
    Inaccessible { at: PathBuf, source: io::Error },
    /// The path resolves onto a name that is not UTF-8, through a link or as written: `resolved` is
    /// the whole path, resolved.
    NonUtf8 { resolved: PathBuf },
}

/// `path` resolved through the filesystem, as a watch's path is.
///
/// It is made absolute from the directory the process runs in, its deepest ancestor there made
/// canonical (`realpath(3)`), and each name below it, not there yet, put back as written.
pub fn canonicalize_lenient(path: &Path) -> Result<AttachPath, PathError> {
    let path = std::path::absolute(path)
        .map_err(|source| PathError::Inaccessible { at: path.to_owned(), source })?;
    let mut head = path.as_path();
    let mut resolved = loop {
        match (fs::canonicalize(head), head.parent()) {
            (Ok(resolved), _) => break resolved,
            // One name less: an ancestor may be there. Neither a `..` nor `/` is a name: a `..` below
            // a name not there resolves nowhere, and no kernel answers `/` `NotFound`. Each is
            // refused as any other answer is.
            (Err(error), Some(parent))
                if error.kind() == ErrorKind::NotFound && head.file_name().is_some() =>
            {
                head = parent;
            }
            (Err(source), _) => {
                return Err(PathError::Inaccessible { at: head.to_owned(), source });
            }
        }
    };
    resolved.extend(path.strip_prefix(head).expect("`head` is `path` less the names walked up"));
    let resolved = resolved
        .into_os_string()
        .into_string()
        .map_err(|resolved| PathError::NonUtf8 { resolved: resolved.into() })?;
    // `realpath(3)` answers an absolute path, each `.` and `..` resolved, and what is put back below
    // it is the names walked up past.
    Ok(AttachPath::parse(&resolved).expect("a canonical path, names below it"))
}

#[cfg(test)]
mod tests {
    use super::{PathError, canonicalize_lenient};
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};

    fn canonical_temp_dir(temp_dir: &tempfile::TempDir) -> PathBuf {
        temp_dir.path().canonicalize().expect("tempdir canonicalizes")
    }

    #[test]
    fn existing_directory_canonicalizes() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let result = canonicalize_lenient(temp_dir.path()).unwrap();
        assert_eq!(result.as_path(), canonical);
    }

    #[test]
    fn missing_leaf_in_existing_parent() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let leaf = temp_dir.path().join("does-not-exist");
        let result = canonicalize_lenient(&leaf).unwrap();
        assert_eq!(result.as_path(), canonical.join("does-not-exist"));
    }

    #[test]
    fn deeply_pending_path_walks_up_to_existing_ancestor() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let pending = temp_dir.path().join("a").join("b").join("c").join("leaf.txt");
        let result = canonicalize_lenient(&pending).unwrap();
        assert_eq!(result.as_path(), canonical.join("a").join("b").join("c").join("leaf.txt"));
    }

    #[test]
    fn root_path_canonicalizes() {
        let result = canonicalize_lenient(Path::new("/")).unwrap();
        assert_eq!(result.as_path(), Path::new("/"));
    }

    #[test]
    fn pending_under_root_uses_root_canonical() {
        let result = canonicalize_lenient(Path::new("/this-component-does-not-exist-xyz")).unwrap();
        assert_eq!(result.as_path(), Path::new("/this-component-does-not-exist-xyz"));
    }

    #[test]
    fn symlinked_existing_prefix_resolves_through() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let target_dir = canonical.join("real");
        std::fs::create_dir(&target_dir).unwrap();
        let link = canonical.join("link");
        symlink(&target_dir, &link).unwrap();

        let pending = link.join("nope").join("leaf");
        let result = canonicalize_lenient(&pending).unwrap();
        assert_eq!(result.as_path(), target_dir.join("nope").join("leaf"));
    }

    #[test]
    fn broken_symlink_leaf_treated_as_pending() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let link = canonical.join("dangling");
        symlink(canonical.join("missing-target"), &link).unwrap();

        let result = canonicalize_lenient(&link).unwrap();
        assert_eq!(result.as_path(), canonical.join("dangling"));
    }

    #[test]
    fn dangling_symlink_midpath_treated_as_pending() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let dangling = canonical.join("dangling");
        symlink(canonical.join("never-exists"), &dangling).unwrap();
        let pending = dangling.join("leaf");

        // Walk-up passes the dangling symlink (which fails NotFound because its target doesn't exist)
        // and puts the literal tail back under the existing ancestor.
        let result = canonicalize_lenient(&pending).unwrap();
        assert!(result.as_path().ends_with("dangling/leaf"), "got {}", result.as_str());
    }

    /// A relative path is made absolute from the directory the process runs in.
    #[test]
    fn a_relative_path_resolves_from_the_directory_the_process_runs_in() {
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        let result = canonicalize_lenient(Path::new("not-there/x.toml")).unwrap();
        assert_eq!(result.as_path(), here.join("not-there/x.toml"));
    }

    /// A `..` is the kernel's to resolve: through a link it leads to the parent of the link's target,
    /// where a spelling would take the link's name away.
    #[test]
    fn a_dot_dot_through_a_link_is_resolved_by_the_kernel() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        std::fs::create_dir_all(canonical.join("deep/inner")).unwrap();
        symlink(canonical.join("deep/inner"), canonical.join("link")).unwrap();

        let result = canonicalize_lenient(&temp_dir.path().join("link/../x.toml")).unwrap();
        assert_eq!(result.as_path(), canonical.join("deep/x.toml"));
    }

    /// A `..` below a name not there resolves nowhere: the path is refused at the `..`, with the
    /// kernel's `NotFound`.
    #[test]
    fn a_dot_dot_below_a_name_not_there_is_refused_where_it_stands() {
        let temp_dir = tempfile::tempdir().unwrap();
        match canonicalize_lenient(&temp_dir.path().join("missing/../x.toml")) {
            Err(PathError::Inaccessible { at, source }) => {
                assert_eq!(at, temp_dir.path().join("missing/.."));
                assert_eq!(source.kind(), ErrorKind::NotFound);
            }
            other => panic!("expected Inaccessible, got {other:?}"),
        }
    }

    #[test]
    fn non_directory_traversal_rejected_as_inaccessible() {
        // `/regular-file/missing` triggers ENOTDIR — a non-`NotFound` `io::Error` — which collapses
        // to `Inaccessible`. Exercises the arm that maps any non-`NotFound` I/O error to
        // `Inaccessible`, without root-skip gymnastics. EACCES via `chmod 0` follows the same code
        // path; verified manually (we can't drop privileges inside a test process).
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let file = canonical.join("regular-file");
        std::fs::write(&file, b"hi").unwrap();
        let bad = file.join("nonexistent-child");

        let error = canonicalize_lenient(&bad).unwrap_err();
        assert!(matches!(error, PathError::Inaccessible { .. }), "got {error:?}");
    }

    /// A link resolved onto a name that is not UTF-8 is refused. Linux-only: ext4 / tmpfs accept
    /// raw bytes in filenames; APFS rejects non-UTF-8 at the FS layer, so we can't construct the
    /// scenario on macOS.
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_canonical_result_rejected() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let bad_name = std::ffi::OsStr::from_bytes(b"non\xffutf8");
        let bad_dir = canonical.join(bad_name);
        std::fs::create_dir(&bad_dir).expect("non-UTF-8 dir create");
        let link = canonical.join("link");
        symlink(&bad_dir, &link).expect("symlink to non-UTF-8 target");

        let error = canonicalize_lenient(&link).unwrap_err();
        assert!(matches!(error, PathError::NonUtf8 { .. }), "got {error:?}");
    }
}
