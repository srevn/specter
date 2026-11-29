//! What both backends' binds share: the stat of what a descriptor is on, and the answers a bind gives
//! where it places no watch.

use crate::{WatchFailure, WatchFailureExt, uninterrupted};
use specter_core::{EntryStat, WatchOutcome};
use std::fs::{File, Metadata};
use std::io;

/// What a watch is on. A bind puts one on a regular file or a directory and on nothing else, so no
/// other kind reaches a translator or a normalizer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    File,
    Dir,
}

impl Kind {
    /// The kind of the entry `stat` describes.
    pub(crate) const fn of(stat: EntryStat) -> Self {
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

/// What a bind answers where a read of its name, or of the object it found there, failed with `e`:
/// nothing at the name where the read found none — the name empty, or its object gone — else what
/// the read met. The slot keeps whatever it held either way.
pub(crate) fn unbound(e: &io::Error) -> WatchOutcome {
    if absent(e) { WatchOutcome::Vanished } else { failed(e) }
}

/// What a bind answers where its registration failed with `e`: what the call met. A registration is
/// made on a descriptor already open, so its failure says nothing of the name, and is never its
/// absence.
pub(crate) fn failed(e: &io::Error) -> WatchOutcome {
    WatchOutcome::Failed(WatchFailure::from_io(e))
}

/// Whether `e` says a name holds nothing: no entry, or a component on the way that is no directory.
fn absent(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
}

/// What `file` is on.
pub(crate) fn stat(file: &File) -> Result<EntryStat, WatchOutcome> {
    watchable(uninterrupted(|| file.metadata()))
}

/// What a stat says a watch can be on, or the bind's answer where it says anything else.
fn watchable(meta: io::Result<Metadata>) -> Result<EntryStat, WatchOutcome> {
    EntryStat::from_metadata(&meta.map_err(|e| unbound(&e))?).ok_or(UNWATCHABLE_KIND)
}

#[cfg(test)]
mod tests {
    use super::{failed, unbound};
    use specter_core::{WatchFailure, WatchOutcome};
    use std::io;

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
}
