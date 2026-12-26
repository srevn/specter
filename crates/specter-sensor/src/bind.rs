//! What both backends share: the look at a name a watcher is asked for; of a bind, the open of what
//! the name holds, the stat of what was opened, the look at the name once a watch is registered,
//! and the answers it gives where it places no watch; and what a watcher says of an answer: a warning
//! at its first refusal for want of a resource, and a line where a bind finds nothing at its name.

use crate::{ProbeFailure, ProbeFailureExt, WatchFailure, uninterrupted};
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
const UNWATCHABLE_KIND: WatchOutcome =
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

/// What a bind answers where a read of its name, or of the object it opened there, failed with
/// `error`: nothing at the name where every read finds none ([`ProbeFailureExt::from_io`]), a want
/// of a resource, or a path that refused the read, which no watch is put on. The slot keeps whatever
/// it held.
fn unbound(error: &io::Error) -> WatchOutcome {
    match ProbeFailure::from_io(error) {
        None => WatchOutcome::Vanished,
        Some(ProbeFailure::Pressure { errno }) => {
            WatchOutcome::Failed(WatchFailure::Pressure { errno })
        }
        Some(ProbeFailure::Denied { errno }) => {
            WatchOutcome::Failed(WatchFailure::Unwatchable { errno })
        }
    }
}

/// What a bind answers where its registration, or its read of the watcher's queue, failed with
/// `error`, met on a descriptor already open: so it says nothing of the name, and is never its
/// absence, nor a want of a descriptor. `ENOSPC` is inotify's `max_user_watches` spent.
pub(crate) fn failed(error: &io::Error) -> WatchOutcome {
    WatchOutcome::Failed(match error.raw_os_error() {
        Some(errno @ (libc::ENOSPC | libc::ENOMEM)) => WatchFailure::Pressure { errno },
        Some(errno @ (libc::EACCES | libc::EPERM)) => WatchFailure::Unwatchable { errno },
        other => WatchFailure::Invariant { errno: other.unwrap_or(libc::EIO) },
    })
}

/// What a bind's look finds at `path`, where a watch can be on it: the stat of a regular file or a
/// directory, neither followed nor opened.
pub(crate) fn found(path: &Path) -> Result<EntryStat, WatchOutcome> {
    watchable(uninterrupted(|| std::fs::symlink_metadata(path))).map(|(stat, _)| stat)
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

/// What `file` is on, where a watch can be: the stat of a regular file or a directory.
pub(crate) fn opened(file: &File) -> Result<EntryStat, WatchOutcome> {
    watchable(uninterrupted(|| file.metadata())).map(|(stat, _)| stat)
}

/// What `path` holds once a watch on the object `id` is registered, beside the whole stat that says
/// it: that object still. The bind resolved the name before the registration stood, and what happened
/// to it in between raised no note: where the name holds another object, or none, the one the watch
/// is on has left it.
pub(crate) fn placed(path: &Path, id: FsIdentity) -> Result<(EntryStat, Metadata), WatchOutcome> {
    named(path, id).transpose().ok_or(WatchOutcome::Vanished).and_then(watchable)
}

/// What a stat says a watch can be on, beside the stat itself, or the bind's answer where it says
/// anything else.
fn watchable(metadata: io::Result<Metadata>) -> Result<(EntryStat, Metadata), WatchOutcome> {
    let metadata = metadata.map_err(|e| unbound(&e))?;
    let stat = EntryStat::from_metadata(&metadata).ok_or(UNWATCHABLE_KIND)?;
    Ok((stat, metadata))
}

/// The stat of `path` where it holds the object `id`, looked at without following it: none where
/// the name holds another object, or nothing.
pub(crate) fn named(path: &Path, id: FsIdentity) -> io::Result<Option<Metadata>> {
    match uninterrupted(|| std::fs::symlink_metadata(path)) {
        Ok(metadata) => Ok((FsIdentity::from_metadata(&metadata) == id).then_some(metadata)),
        Err(e) if ProbeFailure::from_io(&e).is_none() => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{failed, look, open, opened, placed, unbound};
    use crate::testkit::ModeGuard;
    use crate::testkit::kernel::make_fifo;
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use specter_core::{EntryKind, LookOutcome, ProbeFailure, WatchFailure, WatchOutcome};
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

    /// An open for reading follows no link at the name: what the look before it found has left, on
    /// the three kernels alike, though FreeBSD says it by an errno of its own. inotify's open reads
    /// nothing and is of the link itself, which is refused for what it is.
    #[test]
    fn a_link_met_by_an_open_is_not_followed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("link");
        symlink(temp_dir.path(), &link).unwrap();
        assert_eq!(open(&link, 0).err(), Some(WatchOutcome::Vanished));
        #[cfg(target_os = "linux")]
        assert_eq!(opened(&open(&link, libc::O_PATH).unwrap()), Err(super::UNWATCHABLE_KIND));
    }

    /// What a failed call makes a bind answer, by its errno: a read of the name, or of what was
    /// opened there, draws absence as every read does, and what it met otherwise is of the path or
    /// a resource; a registration reads no name, so even its `ENOENT` is the watcher's fault.
    #[test]
    fn a_failed_read_and_a_failed_registration_are_classed_apart() {
        let read = |errno| unbound(&io::Error::from_raw_os_error(errno));
        let registration = |errno| failed(&io::Error::from_raw_os_error(errno));
        let pressure = |errno| WatchOutcome::Failed(WatchFailure::Pressure { errno });
        let unwatchable = |errno| WatchOutcome::Failed(WatchFailure::Unwatchable { errno });
        let invariant = |errno| WatchOutcome::Failed(WatchFailure::Invariant { errno });
        for errno in [libc::ENOENT, libc::ENOTDIR, libc::ELOOP, libc::EMLINK] {
            assert_eq!(read(errno), WatchOutcome::Vanished, "a read, errno {errno}");
            assert_eq!(registration(errno), invariant(errno), "a registration, errno {errno}");
        }
        for errno in [libc::ENOSPC, libc::ENOMEM] {
            assert_eq!(read(errno), pressure(errno), "a read, errno {errno}");
            assert_eq!(registration(errno), pressure(errno), "a registration, errno {errno}");
        }
        for errno in [libc::EACCES, libc::EPERM] {
            assert_eq!(read(errno), unwatchable(errno), "a read, errno {errno}");
            assert_eq!(registration(errno), unwatchable(errno), "a registration, errno {errno}");
        }
        assert_eq!(read(libc::EIO), unwatchable(libc::EIO), "the path's");
        assert_eq!(registration(libc::EIO), invariant(libc::EIO), "the watcher's");
        assert_eq!(read(libc::EMFILE), pressure(libc::EMFILE));
    }

    /// A registration is placed where its name still holds the object it is on. Where the name holds
    /// nothing, or another object, the one the bind opened has left it.
    #[test]
    fn a_registration_is_placed_only_where_its_name_still_holds_its_object() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("f");
        fs::write(&path, "x").unwrap();
        let on = opened(&File::open(&path).unwrap()).unwrap();
        let placed = || placed(&path, on.fs_id()).map(|(stat, _)| stat);
        assert_eq!(placed(), Ok(on));

        fs::rename(&path, temp_dir.path().join("g")).unwrap();
        assert_eq!(placed(), Err(WatchOutcome::Vanished), "nothing at the name");
        fs::write(&path, "y").unwrap();
        assert_eq!(placed(), Err(WatchOutcome::Vanished), "another object at the name");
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
        let on = opened(&File::open(&path).unwrap()).unwrap();

        let _closed = ModeGuard::set(&dir, 0o000);
        let met = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EACCES });
        assert_eq!(placed(&path, on.fs_id()).err(), Some(met));
    }
}
