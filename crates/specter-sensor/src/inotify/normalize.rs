//! inotify's record masks, read: a drain gathers each watch's records into one mask, so one mask
//! can say several things. A move-self says the watched inode left its name only where a look at
//! the name does not find it there (the watcher's).

use crate::held::NoteSet;
use libc::{
    IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_IGNORED, IN_MODIFY,
    IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
};
use specter_core::Departure;

/// The departure `mask` says whatever the watch's name holds: an unmount, then a delete-self, which
/// the kernel raises once the inode's last link and last holder are gone, or the `IN_IGNORED` that
/// follows either, which an overflow can leave where it took that word. Never looked at the name
/// for: a file system may hand the gone inode's number to the next file made there.
///
/// So a directory removed while a process has its working directory in it says nothing of that until
/// the process leaves. A file's unlink raises an attribute record on the file besides; a directory's
/// removal raises one on its parent alone.
pub(super) const fn departure(mask: u32) -> Option<Departure> {
    if mask & IN_UNMOUNT != 0 {
        Some(Departure::Revoked)
    } else if mask & (IN_DELETE_SELF | IN_IGNORED) != 0 {
        Some(Departure::Removed)
    } else {
        None
    }
}

/// What `mask` says outright: a modify or a close-write writes a file's data, a child created,
/// deleted or moved writes a directory's listing, and the attribute record changes an attribute.
pub(super) fn note_set(mask: u32) -> NoteSet {
    let mut notes = NoteSet::default();
    if mask & (IN_MODIFY | IN_CLOSE_WRITE | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)
        != 0
    {
        notes |= NoteSet::WRITE;
    }
    if mask & IN_ATTRIB != 0 {
        notes |= NoteSet::ATTRIBUTE;
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::{departure, note_set};
    use crate::held::NoteSet;
    use libc::{
        IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_IGNORED, IN_MODIFY,
        IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
    };
    use specter_core::Departure;

    /// An unmount outranks a delete-self; the kernel's removal of the watch says one of the two went
    /// where neither was read; a move-self is no departure the mask says alone.
    #[test]
    fn an_unmount_then_a_delete_self_is_a_departure_whatever_the_name_holds() {
        assert_eq!(departure(IN_UNMOUNT | IN_DELETE_SELF | IN_MODIFY), Some(Departure::Revoked));
        assert_eq!(departure(IN_UNMOUNT | IN_IGNORED), Some(Departure::Revoked));
        assert_eq!(departure(IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB), Some(Departure::Removed));
        assert_eq!(departure(IN_IGNORED | IN_MOVE_SELF | IN_ATTRIB), Some(Departure::Removed));
        assert_eq!(departure(IN_MOVE_SELF | IN_ATTRIB | IN_MODIFY), None);
    }

    /// A file's write and a directory's child each write the object's data; the attribute record
    /// says its own word; a departure says none of them.
    #[test]
    fn each_bit_says_its_word() {
        for write in [IN_MODIFY, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_MOVED_FROM, IN_MOVED_TO] {
            assert_eq!(note_set(write), NoteSet::WRITE, "{write:#x}");
        }
        assert_eq!(note_set(IN_ATTRIB), NoteSet::ATTRIBUTE);
        assert_eq!(note_set(IN_MODIFY | IN_ATTRIB), NoteSet::WRITE | NoteSet::ATTRIBUTE);
        assert_eq!(note_set(IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT), NoteSet::default());
    }
}
