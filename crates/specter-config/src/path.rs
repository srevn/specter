//! A watch's path resolved through the filesystem: as much of it as is there canonical, and the names
//! not there yet below it as written.

use specter_core::AttachPath;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::PathBuf;

/// What the filesystem refuses of a path.
#[derive(Debug)]
pub(crate) enum PathError {
    /// `canonicalize` failed other than `NotFound` (`EACCES`, `ELOOP`, `ENOTDIR`, `EIO`, …) at `at`:
    /// the path itself, or the deepest ancestor asked.
    Inaccessible { at: PathBuf, source: io::Error },
    /// The path resolves through a link onto a name that is not UTF-8: `resolved` is the whole path,
    /// resolved.
    NonUtf8 { resolved: PathBuf },
}

/// `path` resolved through the filesystem: its deepest ancestor there made canonical (`realpath(3)`),
/// and each name below it, not there yet, put back as written.
pub(crate) fn canonicalize_lenient(path: &AttachPath) -> Result<AttachPath, PathError> {
    let mut head = path.as_path();
    let mut resolved = loop {
        match (fs::canonicalize(head), head.parent()) {
            (Ok(resolved), _) => break resolved.into_os_string(),
            // One name less: an ancestor may be there. `/` has none, so a `NotFound` there, which
            // no kernel answers, is refused as any other answer is.
            (Err(error), Some(parent)) if error.kind() == ErrorKind::NotFound => head = parent,
            (Err(source), _) => {
                return Err(PathError::Inaccessible { at: head.to_owned(), source });
            }
        }
    };
    resolved.push(&path.as_str()[head.as_os_str().len()..]);
    let resolved = resolved
        .into_string()
        .map_err(|resolved| PathError::NonUtf8 { resolved: resolved.into() })?;
    // `realpath(3)` answers an absolute path, each `.` and `..` resolved, and what is put back below
    // it is a parsed path's names.
    Ok(AttachPath::parse(&resolved).expect("a canonical path, a parsed path's names below it"))
}

#[cfg(test)]
mod tests {
    use super::{PathError, canonicalize_lenient};
    use specter_core::AttachPath;
    use std::path::{Path, PathBuf};

    fn canonical_temp_dir(temp_dir: &tempfile::TempDir) -> PathBuf {
        temp_dir.path().canonicalize().expect("tempdir canonicalizes")
    }

    /// `path`, a fixture's, parsed and resolved.
    fn resolve(path: &Path) -> Result<AttachPath, PathError> {
        let path = path.to_str().expect("a fixture's path is UTF-8");
        canonicalize_lenient(&AttachPath::parse(path).expect("a fixture's path is absolute"))
    }

    #[test]
    fn existing_directory_canonicalizes() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let result = resolve(temp_dir.path()).unwrap();
        assert_eq!(result.as_path(), canonical);
    }

    #[test]
    fn missing_leaf_in_existing_parent() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let leaf = temp_dir.path().join("does-not-exist");
        let result = resolve(&leaf).unwrap();
        assert_eq!(result.as_path(), canonical.join("does-not-exist"));
    }

    #[test]
    fn deeply_pending_path_walks_up_to_existing_ancestor() {
        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let pending = temp_dir.path().join("a").join("b").join("c").join("leaf.txt");
        let result = resolve(&pending).unwrap();
        assert_eq!(result.as_path(), canonical.join("a").join("b").join("c").join("leaf.txt"));
    }

    #[test]
    fn root_path_canonicalizes() {
        let result = resolve(Path::new("/")).unwrap();
        assert_eq!(result.as_path(), Path::new("/"));
    }

    #[test]
    fn pending_under_root_uses_root_canonical() {
        let result = resolve(Path::new("/this-component-does-not-exist-xyz")).unwrap();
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
        let result = resolve(&pending).unwrap();
        assert_eq!(result.as_path(), target_dir.join("nope").join("leaf"));
    }

    #[test]
    fn broken_symlink_leaf_treated_as_pending() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let canonical = canonical_temp_dir(&temp_dir);
        let link = canonical.join("dangling");
        symlink(canonical.join("missing-target"), &link).unwrap();

        let result = resolve(&link).unwrap();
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
        let result = resolve(&pending).unwrap();
        assert!(result.as_path().ends_with("dangling/leaf"), "got {}", result.as_str());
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

        let error = resolve(&bad).unwrap_err();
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

        let error = resolve(&link).unwrap_err();
        assert!(matches!(error, PathError::NonUtf8 { .. }), "got {error:?}");
    }
}
