//! kqueue `(fflags, kind)` → [`FsEvent`].
//!
//! A note's flags are those raised since its last drain (`EV_CLEAR`), so one note can say several
//! things. A departure outranks the rest: `NOTE_REVOKE`, then `NOTE_DELETE`, then `NOTE_RENAME`.
//! Otherwise the note is every class its flags stand for: a write or an extend is a file's `content`
//! and a directory's `structure`; `NOTE_LINK` a file's `metadata` (its link count) and a directory's
//! `structure` (a subdirectory's `..` came or went); `NOTE_ATTRIB` `metadata`.

use crate::bind::Kind;
use libc::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
};
use specter_core::{ClassSet, Departure, FsEvent};

/// What a note carrying `fflags` says of the object of `kind` it was raised on, where it says
/// anything.
pub(super) fn kevent_to_fs_event(fflags: u32, kind: Kind) -> Option<FsEvent> {
    if fflags & NOTE_REVOKE != 0 {
        return Some(FsEvent::Gone(Departure::Revoked));
    }
    if fflags & NOTE_DELETE != 0 {
        return Some(FsEvent::Gone(Departure::Removed));
    }
    if fflags & NOTE_RENAME != 0 {
        return Some(FsEvent::Gone(Departure::Renamed));
    }
    let (write, link) = match kind {
        Kind::File => (ClassSet::CONTENT, ClassSet::METADATA),
        Kind::Dir => (ClassSet::STRUCTURE, ClassSet::STRUCTURE),
    };
    let mut classes = ClassSet::EMPTY;
    if fflags & (NOTE_WRITE | NOTE_EXTEND) != 0 {
        classes |= write;
    }
    if fflags & NOTE_LINK != 0 {
        classes |= link;
    }
    if fflags & NOTE_ATTRIB != 0 {
        classes |= ClassSet::METADATA;
    }
    FsEvent::changed(classes)
}

#[cfg(test)]
mod tests {
    use super::kevent_to_fs_event;
    use crate::bind::Kind;
    use libc::{
        NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
    };
    use specter_core::{ClassSet, Departure, FsEvent};

    /// A departure outranks whatever else the note carries: a revoke, then a delete, then a rename.
    #[test]
    fn a_departure_outranks_the_rest_of_its_note() {
        let note = |fflags| kevent_to_fs_event(fflags, Kind::File);
        let gone = |departure| Some(FsEvent::Gone(departure));
        assert_eq!(note(NOTE_REVOKE | NOTE_DELETE | NOTE_WRITE), gone(Departure::Revoked));
        assert_eq!(note(NOTE_DELETE | NOTE_RENAME | NOTE_LINK), gone(Departure::Removed));
        assert_eq!(note(NOTE_RENAME | NOTE_WRITE | NOTE_ATTRIB), gone(Departure::Renamed));
    }

    /// A write or an extend is a file's content and a directory's structure; a link is a file's
    /// metadata and a directory's structure; an attribute note is metadata.
    #[test]
    fn each_flag_is_its_class_by_the_kind_it_was_raised_on() {
        for write in [NOTE_WRITE, NOTE_EXTEND] {
            assert_eq!(
                kevent_to_fs_event(write, Kind::File),
                Some(FsEvent::Changed(ClassSet::CONTENT))
            );
            assert_eq!(
                kevent_to_fs_event(write, Kind::Dir),
                Some(FsEvent::Changed(ClassSet::STRUCTURE))
            );
        }
        assert_eq!(
            kevent_to_fs_event(NOTE_LINK, Kind::File),
            Some(FsEvent::Changed(ClassSet::METADATA))
        );
        assert_eq!(
            kevent_to_fs_event(NOTE_LINK, Kind::Dir),
            Some(FsEvent::Changed(ClassSet::STRUCTURE))
        );
        assert_eq!(
            kevent_to_fs_event(NOTE_ATTRIB, Kind::File),
            Some(FsEvent::Changed(ClassSet::METADATA))
        );
    }

    /// A note that carries flags of two classes is both: a link and a write on a file are its content
    /// and its metadata.
    #[test]
    fn a_note_of_two_classes_is_both() {
        let both = Some(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA));
        assert_eq!(kevent_to_fs_event(NOTE_LINK | NOTE_WRITE, Kind::File), both);
        assert_eq!(kevent_to_fs_event(NOTE_ATTRIB | NOTE_EXTEND, Kind::File), both);
    }

    #[test]
    fn a_note_with_no_flag_says_nothing() {
        assert_eq!(kevent_to_fs_event(0, Kind::File), None);
        assert_eq!(kevent_to_fs_event(0, Kind::Dir), None);
    }
}
