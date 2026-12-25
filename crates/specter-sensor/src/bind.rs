//! What both backends share: the look at a name a watcher is asked for, and of a bind the stat of
//! what a descriptor is on, the look at its name once a watch is registered through it, the answers
//! a bind gives where it places no watch, and what a watcher says of an answer: a warning at its
//! first refusal for want of a resource, and a line where a bind finds nothing at its name.

use crate::{ProbeFailure, ProbeFailureExt, WatchFailure, WatchFailureExt, uninterrupted};
use specter_core::{EntryKind, EntryStat, FsIdentity, LookOutcome, ResourceId, WatchOutcome};
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Once;

/// What `path` names, looked at as [`Watcher::look`](crate::Watcher::look) looks: one `lstat`, its
/// absence drawn as any read's is ([`ProbeFailureExt::from_io`]).
pub(crate) fn look(path: &Path) -> LookOutcome {
    match uninterrupted(|| std::fs::symlink_metadata(path)).map_err(|e| ProbeFailure::from_io(&e)) {
        Ok(metadata) => LookOutcome::Found(EntryKind::from(metadata.file_type())),
        Err(None) => LookOutcome::Vanished,
        Err(Some(failure)) => LookOutcome::Failed(failure),
    }
}

/// What a watch is on. A bind puts one on a regular file or a directory and on nothing else, so no
/// other kind reaches a translator or a normalizer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum WatchKind {
    File,
    Dir,
}

impl WatchKind {
    /// The kind of the entry `stat` describes.
    pub(crate) const fn from_stat(stat: EntryStat) -> Self {
        match stat {
            EntryStat::File { .. } => Self::File,
            EntryStat::Dir(_) => Self::Dir,
        }
    }
}

/// What a bind answers where the name holds what no watch is put on: a symlink, or a special file —
/// a watch on a FIFO is one of its readers, and one on a device runs its driver's `open`. No call
/// failed, so the `errno` says what was refused: the operation is not supported.
pub(crate) const UNWATCHABLE_KIND: WatchOutcome =
    WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::ENOTSUP });

/// A watcher's warning that it refuses watches for want of a resource — a descriptor, a kernel watch,
/// memory — given at its first such refusal and never again; the daemon writes each refusal on a
/// line of its own besides. At its limit a watcher places and refuses in turn, a replaced object
/// bound again in its slot's place, so a line at each placement would come back with every save
/// there, and say nothing of the entries it refused, which stay unwatched.
#[derive(Debug)]
pub(crate) struct PressureWarning(Once);

impl PressureWarning {
    pub(crate) const fn new() -> Self {
        Self(Once::new())
    }

    /// Warn where `outcome`, a bind's answer, is the watcher's first refusal for want of a resource.
    pub(crate) fn note(&self, outcome: &WatchOutcome) {
        if let WatchOutcome::Failed(WatchFailure::Pressure { errno }) = *outcome {
            self.0.call_once(|| {
                tracing::warn!(errno, "the watcher refuses watches for want of a resource");
            });
        }
    }
}

/// Say, at debug, that `outcome`, the answer of `resource`'s bind at `path`, found nothing to watch
/// there: no object, or another since the bind resolved the name.
pub(crate) fn note_vanished(resource: ResourceId, path: &Path, outcome: &WatchOutcome) {
    if *outcome == WatchOutcome::Vanished {
        tracing::debug!(
            %resource,
            ?path,
            "watch found nothing at its name, or another object since"
        );
    }
}

/// What a bind answers where a read of its name, or of the object it found there, failed with
/// `error`: nothing at the name where the read found none — the name empty, or its object gone —
/// else what the read met. The slot keeps whatever it held either way.
pub(crate) fn unbound(error: &io::Error) -> WatchOutcome {
    if means_absent(error) { WatchOutcome::Vanished } else { failed(error) }
}

/// What a bind answers where its registration failed with `error`: what the call met. A registration
/// is made on a descriptor already open, so its failure says nothing of the name, and is never its
/// absence.
pub(crate) fn failed(error: &io::Error) -> WatchOutcome {
    WatchOutcome::Failed(WatchFailure::from_io(error))
}

/// Whether `error` says a name holds nothing: no entry, or a component on the way that is no
/// directory.
fn means_absent(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
}

/// What `path` names, opened by `flags` for a watch to be registered through, a link at the name
/// not followed. std closes the descriptor on exec, so a command inherits none, and makes an
/// interrupted open again.
pub(crate) fn open(path: &Path, flags: libc::c_int) -> Result<File, WatchOutcome> {
    File::options()
        .read(true)
        .custom_flags(flags | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| unbound(&e))
}

/// What `file` is on, beside the whole stat that says it.
pub(crate) fn stat(file: &File) -> Result<(EntryStat, Metadata), WatchOutcome> {
    watchable(uninterrupted(|| file.metadata()))
}

/// What a stat says a watch can be on, beside the stat itself, or the bind's answer where it says
/// anything else.
pub(crate) fn watchable(
    metadata: io::Result<Metadata>,
) -> Result<(EntryStat, Metadata), WatchOutcome> {
    let metadata = metadata.map_err(|e| unbound(&e))?;
    let stat = EntryStat::from_metadata(&metadata).ok_or(UNWATCHABLE_KIND)?;
    Ok((stat, metadata))
}

/// The stat a watch just registered through `file`, its flags picked for `kind`, answers with, beside
/// the whole stat that says it: that of the object `file` is on, where it is of `kind` and `path`
/// still holds it once the registration stands. The name was resolved before the registration stood,
/// and a change of hands in between is no change the registration reports: where the name holds
/// another object, or none, the object the bind found has left it.
pub(crate) fn placed(
    file: &File, path: &Path, kind: WatchKind,
) -> Result<(EntryStat, Metadata), WatchOutcome> {
    let (stat, metadata) = stat(file)?;
    if WatchKind::from_stat(stat) == kind
        && named(path, stat.fs_id()).map_err(|e| failed(&e))?.is_some()
    {
        Ok((stat, metadata))
    } else {
        Err(WatchOutcome::Vanished)
    }
}

/// The stat of `path` where it holds the object `id`, looked at without following it: none where
/// the name holds another object, or nothing.
pub(crate) fn named(path: &Path, id: FsIdentity) -> io::Result<Option<Metadata>> {
    match uninterrupted(|| std::fs::symlink_metadata(path)) {
        Ok(metadata) => Ok((FsIdentity::from_metadata(&metadata) == id).then_some(metadata)),
        Err(e) if means_absent(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{WatchKind, failed, look, open, placed, unbound};
    use crate::testkit::kernel::make_fifo;
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use specter_core::{
        EntryKind, EntryStat, LookOutcome, ProbeFailure, WatchFailure, WatchOutcome,
    };
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A look finds each name's kind, a link's own and not its target's, and a FIFO's without opening
    /// it, which no writer would let return. A name not there, one under a file and one through a
    /// link that loops each hold nothing. A directory the daemon may search and not read lets the
    /// look through; one it may not search refuses it.
    #[test]
    fn a_look_finds_a_names_kind_and_draws_a_reads_absence() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();
        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("file"), "x").unwrap();
        symlink(&dir, root.join("link")).unwrap();
        make_fifo(&root.join("fifo")).unwrap();
        symlink(root.join("loop"), root.join("loop")).unwrap();

        for (name, kind) in [
            ("dir/file", EntryKind::File),
            ("dir", EntryKind::Dir),
            ("link", EntryKind::Symlink),
            ("fifo", EntryKind::Special),
        ] {
            assert_eq!(look(&root.join(name)), LookOutcome::Found(kind), "{name}");
        }
        for name in ["missing", "dir/file/under", "loop/under"] {
            assert_eq!(look(&root.join(name)), LookOutcome::Vanished, "{name}");
        }

        let denied = LookOutcome::Failed(ProbeFailure::Denied { errno: libc::EACCES });
        for (mode, outcome) in [(0o311, LookOutcome::Found(EntryKind::File)), (0o000, denied)] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let looked = look(&dir.join("file"));
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(looked, outcome, "under a directory of mode {mode:o}");
        }
    }

    /// What a bind opens closes on exec: a command would otherwise inherit a descriptor for each
    /// watched entry.
    #[test]
    fn what_a_bind_opens_closes_on_exec() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file = open(temp_dir.path(), 0).unwrap();
        let flags = FdFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFD).unwrap());
        assert!(flags.contains(FdFlag::FD_CLOEXEC));
    }

    /// A read of the bind's name that finds nothing there answers so, and one the name refused fails
    /// with what it met. A registration reads no name: even its `ENOENT` fails.
    #[test]
    fn only_a_read_draws_absence() {
        let read = |errno| unbound(&io::Error::from_raw_os_error(errno));
        for errno in [libc::ENOENT, libc::ENOTDIR] {
            assert_eq!(read(errno), WatchOutcome::Vanished, "errno {errno}");
        }
        for errno in [libc::EACCES, libc::ELOOP, libc::EMLINK] {
            let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno });
            assert_eq!(read(errno), refused, "errno {errno}");
        }
        let registration = failed(&io::Error::from_raw_os_error(libc::ENOENT));
        let met = WatchOutcome::Failed(WatchFailure::Invariant { errno: libc::ENOENT });
        assert_eq!(registration, met);
    }

    /// A registration is placed where its name still holds what it is on, an object of the kind its
    /// flags were picked for. Where the name holds nothing or another object, or the descriptor is
    /// on another kind, the object the bind found has left the name.
    #[test]
    fn a_registration_is_placed_only_where_its_name_still_holds_its_object() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("f");
        fs::write(&path, "x").unwrap();
        let file = File::open(&path).unwrap();

        let placed = |kind| placed(&file, &path, kind).map(|(stat, _)| stat);
        let held = placed(WatchKind::File);
        assert!(matches!(held, Ok(EntryStat::File { .. })), "{held:?}");
        let other_kind = placed(WatchKind::Dir);
        assert_eq!(other_kind, Err(WatchOutcome::Vanished), "flags picked for another kind");

        fs::rename(&path, temp_dir.path().join("g")).unwrap();
        assert_eq!(placed(WatchKind::File), Err(WatchOutcome::Vanished), "nothing at the name");

        fs::write(&path, "y").unwrap();
        assert_eq!(
            placed(WatchKind::File),
            Err(WatchOutcome::Vanished),
            "another object at the name"
        );
    }

    /// A closing look the name refuses fails with what it met: the bind cannot tell the name's
    /// object, so it does not say the object left.
    #[test]
    fn a_closing_look_the_name_refuses_fails_with_what_it_met() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dir = temp_dir.path().join("d");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("f");
        fs::write(&path, "x").unwrap();
        let file = File::open(&path).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let refused = placed(&file, &path, WatchKind::File).map(|(stat, _)| stat);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let met = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EACCES });
        assert_eq!(refused, Err(met));
    }
}
