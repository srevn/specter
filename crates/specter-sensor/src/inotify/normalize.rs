//! inotify `(mask, kind)` → [`FsEvent`]. Mirror of [`crate::kqueue::normalize`].
//!
//! A record's mask can carry several bits (the kernel raises `IN_MODIFY | IN_CLOSE_WRITE` on close,
//! for instance). A departure outranks the rest: `IN_UNMOUNT`, then `IN_DELETE_SELF`, then
//! `IN_MOVE_SELF`. Otherwise the record is every class its bits stand for: a child created, deleted
//! or moved is a directory's `structure`; a modify or a close-write a file's `content` (a directory's
//! `structure`, where a kernel anomaly raised one there); `IN_ATTRIB` `metadata` — inotify has no
//! `NOTE_LINK`, and a link count change raises it.
//!
//! `IN_IGNORED` is the watcher's ([`super::watches::Watches::route`] consumes it before this is
//! asked); the guard against one that slipped through keeps it from reading as a change.

use crate::bind::Kind;
use libc::{
    IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_IGNORED, IN_MODIFY,
    IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
};
use specter_core::{ClassSet, Departure, FsEvent};

/// What a record carrying `mask` says of the object of `kind` it was raised on, where it says
/// anything.
#[must_use]
pub(super) fn mask_to_fs_event(mask: u32, kind: Kind) -> Option<FsEvent> {
    if mask & IN_IGNORED != 0 {
        return None;
    }
    if mask & IN_UNMOUNT != 0 {
        return Some(FsEvent::Gone(Departure::Revoked));
    }
    if mask & IN_DELETE_SELF != 0 {
        return Some(FsEvent::Gone(Departure::Removed));
    }
    if mask & IN_MOVE_SELF != 0 {
        return Some(FsEvent::Gone(Departure::Renamed));
    }
    let mut classes = ClassSet::EMPTY;
    if mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO) != 0 {
        classes |= ClassSet::STRUCTURE;
    }
    if mask & (IN_MODIFY | IN_CLOSE_WRITE) != 0 {
        classes |= match kind {
            Kind::File => ClassSet::CONTENT,
            Kind::Dir => ClassSet::STRUCTURE,
        };
    }
    if mask & IN_ATTRIB != 0 {
        classes |= ClassSet::METADATA;
    }
    FsEvent::changed(classes)
}

#[cfg(test)]
mod tests {
    use super::mask_to_fs_event;
    use crate::bind::Kind;
    use libc::{
        IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_IGNORED, IN_MODIFY,
        IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
    };
    use specter_core::{ClassSet, Departure, FsEvent};

    /// A departure outranks whatever else the record carries: an unmount, then a delete-self, then
    /// a move-self.
    #[test]
    fn a_departure_outranks_the_rest_of_its_record() {
        let gone = |departure| Some(FsEvent::Gone(departure));
        let all = IN_UNMOUNT | IN_DELETE_SELF | IN_MOVE_SELF | IN_MODIFY;
        assert_eq!(mask_to_fs_event(all, Kind::File), gone(Departure::Revoked));
        let delete_self = IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB;
        assert_eq!(mask_to_fs_event(delete_self, Kind::Dir), gone(Departure::Removed));
        assert_eq!(
            mask_to_fs_event(IN_MOVE_SELF | IN_MODIFY, Kind::File),
            gone(Departure::Renamed)
        );
    }

    /// A child's arrival or departure is a directory's structure; a write a file's content, and a
    /// directory's structure where a kernel anomaly raised one there; an attribute record metadata.
    #[test]
    fn each_bit_is_its_class_by_the_kind_it_was_raised_on() {
        for child in [IN_CREATE, IN_DELETE, IN_MOVED_FROM, IN_MOVED_TO] {
            assert_eq!(
                mask_to_fs_event(child, Kind::Dir),
                Some(FsEvent::Changed(ClassSet::STRUCTURE))
            );
        }
        for write in [IN_MODIFY, IN_CLOSE_WRITE] {
            assert_eq!(
                mask_to_fs_event(write, Kind::File),
                Some(FsEvent::Changed(ClassSet::CONTENT))
            );
            assert_eq!(
                mask_to_fs_event(write, Kind::Dir),
                Some(FsEvent::Changed(ClassSet::STRUCTURE))
            );
        }
        for kind in [Kind::Dir, Kind::File] {
            assert_eq!(
                mask_to_fs_event(IN_ATTRIB, kind),
                Some(FsEvent::Changed(ClassSet::METADATA))
            );
        }
    }

    /// A record that carries bits of two classes is both.
    #[test]
    fn a_record_of_two_classes_is_both() {
        let both = Some(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA));
        assert_eq!(mask_to_fs_event(IN_MODIFY | IN_ATTRIB, Kind::File), both);
    }

    #[test]
    fn an_ignored_record_or_one_with_no_bit_says_nothing() {
        for paired in [0, IN_MODIFY, IN_CREATE, IN_ATTRIB] {
            assert_eq!(mask_to_fs_event(IN_IGNORED | paired, Kind::File), None, "{paired:#x}");
        }
        assert_eq!(mask_to_fs_event(0, Kind::File), None);
        assert_eq!(mask_to_fs_event(0, Kind::Dir), None);
    }
}
