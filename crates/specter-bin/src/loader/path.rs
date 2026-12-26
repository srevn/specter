//! Where a path leads, asked of the disk: the config file's own, and each a `[[watch]]` writes.

use specter_core::AttachPath;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// What the disk refused of a path as it was looked up ([`resolve`]).
#[derive(Debug)]
pub(super) struct PathRefusal {
    /// The first name from `/` that does not resolve, below its directory as that one resolves.
    pub(super) at: PathBuf,
    pub(super) source: io::Error,
    /// The path as far as it was resolved, each name below that as written: where a watch can wait
    /// for it. None where no watched path spells it: a name on it is not UTF-8, or a `..` stands
    /// below a name not there, which leads nowhere.
    pub(super) anchor: Option<AttachPath>,
}

/// `path` as the disk resolves it whole (`realpath(3)`). A name on it that is not there is a refusal,
/// and so is one it resolves to that is not UTF-8, which no watched path holds.
fn canonicalize(path: &Path) -> io::Result<AttachPath> {
    let resolved = fs::canonicalize(path)?;
    let spelled = resolved.to_str().ok_or_else(|| {
        let why = format!("resolves to {}, which is not UTF-8", resolved.display());
        io::Error::new(ErrorKind::InvalidData, why)
    })?;
    Ok(AttachPath::parse(spelled).expect("a canonical path is absolute, each `..` resolved"))
}

/// Where `path` leads, a relative one from the directory the process runs in: its deepest ancestor
/// that resolves ([`canonicalize`]), and each name below it as written.
///
/// A watch follows no link on its path, so each is followed here, to what it names, there or not:
/// the watch waits where its tree will be, and what comes and goes there moves no answer. Two paths
/// that lead to one place, a pattern's prefix among them, so anchor at one slot.
///
/// A name not there is no refusal, for a watch waits for it. Any other answer of the disk is one.
pub(super) fn resolve(path: &Path) -> Result<AttachPath, PathRefusal> {
    let path = &std::path::absolute(path).map_err(|source| PathRefusal {
        at: path.to_owned(),
        source,
        anchor: None,
    })?;
    let mut source = match canonicalize(path) {
        Ok(resolved) => return Ok(resolved),
        Err(source) => source,
    };
    // Up to the deepest ancestor that resolves: `source` is why the name below it does not.
    let mut head = path.as_path();
    let resolved = loop {
        head = head.parent().expect("`/` resolves");
        match canonicalize(head) {
            Ok(resolved) => break resolved,
            Err(error) => source = error,
        }
    };
    let mut below = path.strip_prefix(head).expect("`head` is an ancestor of it").components();
    let name = below.next().expect("a name below `head` does not resolve");
    let at = resolved.as_path().join(name);
    // A link is followed past the answers that say where it ends: at a name not there, in a directory
    // the daemon may not search, or below a file. A loop ends nowhere, and past its answer neither
    // would this recursion: that is `ELOOP`, or, where the names the loop adds pile up, macOS's
    // `ENAMETOOLONG`. So what is followed past is listed here, and not what stops it.
    if matches!(
        source.kind(),
        ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::NotADirectory
    ) && let Ok(target) = fs::read_link(&at)
    {
        // Name by name: a `/` at the target's end would have the disk refuse a file named before it.
        let target = resolved.as_path().join(target);
        return resolve(&target.components().chain(below).collect::<PathBuf>());
    }
    let anchor = at.join(below).to_str().and_then(|spelled| AttachPath::parse(spelled).ok());
    match anchor {
        Some(anchor) if source.kind() == ErrorKind::NotFound => Ok(anchor),
        anchor => Err(PathRefusal { at, source, anchor }),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve;
    use specter_core::AttachPath;
    use specter_sensor::testkit::ModeGuard;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use tempfile::TempDir;

    /// A path leads where the kernel resolves it, and past what is there by each name as written
    /// and each link to what it names.
    #[test]
    fn a_path_leads_to_its_deepest_ancestor_there_and_each_name_below() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        fs::create_dir_all(root.join("deep/real")).unwrap();
        fs::write(root.join("deep/file"), "").unwrap();
        for (target, link) in [
            ("deep/real", "link"),
            ("gone", "dangling"),
            ("dangling", "chain"),
            ("../vol", "deep/up"),
            ("deep/file/", "slashed"),
        ] {
            symlink(target, root.join(link)).unwrap();
        }
        for (written, leads_to) in [
            ("link", "deep/real"),
            ("link/not/there", "deep/real/not/there"),
            // Through a link a `..` leads to the parent of what the link names.
            ("link/../x.toml", "deep/x.toml"),
            // Below a name not there nothing is refused, whatever a name is.
            ("missing/a\0b/x", "missing/a\0b/x"),
            ("dangling/x", "gone/x"),
            ("chain", "gone"),
            // A target is read from its link's directory.
            ("deep/up/x", "vol/x"),
            // Linux and FreeBSD refuse a file with a `/` after its name, and macOS does not.
            ("slashed", "deep/file"),
        ] {
            let anchor =
                resolve(&root.join(written)).unwrap_or_else(|r| panic!("{written}: {r:?}"));
            assert_eq!(anchor.as_path(), root.join(leads_to), "{written}");
        }
        for path in ["/", "/this-component-does-not-exist-xyz"] {
            assert_eq!(resolve(Path::new(path)).unwrap().as_str(), path);
        }
        let here = fs::canonicalize(".").unwrap();
        assert_eq!(resolve(Path::new("no.toml")).unwrap().as_path(), here.join("no.toml"));
    }

    /// A path the disk refuses is refused at the first name from `/` that does not resolve, past
    /// each link that can be read, and stands as far as it was resolved.
    #[test]
    fn a_refused_path_stands_as_far_as_it_was_resolved() {
        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        fs::create_dir_all(root.join("real/closed/in")).unwrap();
        fs::write(root.join("real/file"), "").unwrap();
        let piling = format!("piling/{}", "n".repeat(255));
        for (target, link) in [
            ("real", "link"),
            ("real/closed/in", "into"),
            ("real/file/x", "through"),
            ("loop", "loop"),
            (&piling, "piling"),
            ("missing/../real", "nowhere"),
        ] {
            symlink(target, root.join(link)).unwrap();
        }
        let _closed = ModeGuard::set(&root.join("real/closed"), 0o000);
        for (written, at, anchor) in [
            ("link/closed/in/x", "real/closed/in", Some("real/closed/in/x")),
            ("into/x", "real/closed/in", Some("real/closed/in/x")),
            ("link/file/x/y", "real/file/x", Some("real/file/x/y")),
            ("through/y", "real/file/x", Some("real/file/x/y")),
            ("link/a\0b/x", "real/a\0b", Some("real/a\0b/x")),
            ("loop/x", "loop", Some("loop/x")),
            // A loop that adds a name each time round, which macOS answers by the path's length.
            ("piling/x", "piling", Some("piling/x")),
            // Below a name not there a `..` leads nowhere.
            ("nowhere", "missing", None),
        ] {
            let refusal = resolve(&root.join(written)).expect_err(written);
            assert_eq!(refusal.at, root.join(at), "{written}");
            assert_eq!(
                refusal.anchor.as_ref().map(AttachPath::as_path),
                anchor.map(|anchor| root.join(anchor)).as_deref(),
                "{written}",
            );
        }
    }

    /// A name that is not UTF-8 is refused, and why: led to through a link, the path stands at the
    /// link; on the path as written, nowhere. Linux alone: APFS makes no such name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_not_utf8_is_refused() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let temp_dir = TempDir::new().unwrap();
        let root = fs::canonicalize(temp_dir.path()).unwrap();
        let named = root.join(OsStr::from_bytes(b"not\xffutf8"));
        fs::create_dir(&named).unwrap();
        let link = root.join("link");
        symlink(&named, &link).unwrap();
        for (path, at, anchor) in
            [(link.join("x"), &link, Some(link.join("x"))), (named.join("x"), &named, None)]
        {
            let refusal = resolve(&path).unwrap_err();
            assert_eq!(refusal.at, *at);
            assert_eq!(
                refusal.source.to_string(),
                format!("resolves to {}, which is not UTF-8", named.display()),
            );
            assert_eq!(refusal.anchor.as_ref().map(AttachPath::as_path), anchor.as_deref());
        }
    }
}
