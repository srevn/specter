//! kqueue's flags, read: a note's flags are those raised since its last drain (`EV_CLEAR`), and a
//! drain gathers each watch's notes into one set, so one set can say several things.
//!
//! A flag that rides one hint with a registered one is raised though unregistered: an unlink raises
//! `NOTE_DELETE | NOTE_LINK` on a watch that registered the delete alone.

use crate::held::NoteSet;
use libc::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
};
use specter_core::Departure;

/// The departure `fflags` say, where they say one: a revoke, then a delete, then a rename.
pub(super) const fn departure(fflags: u32) -> Option<Departure> {
    if fflags & NOTE_REVOKE != 0 {
        Some(Departure::Revoked)
    } else if fflags & NOTE_DELETE != 0 {
        Some(Departure::Removed)
    } else if fflags & NOTE_RENAME != 0 {
        Some(Departure::Renamed)
    } else {
        None
    }
}

/// What `fflags` say outright: a write or an extend writes the object's data, the attribute flag
/// changes an attribute, and the link flag makes or lets go of a link — on a directory, the `..` of
/// a subdirectory its listing gained or lost.
pub(super) fn note_set(fflags: u32) -> NoteSet {
    let mut notes = NoteSet::default();
    if fflags & (NOTE_WRITE | NOTE_EXTEND) != 0 {
        notes |= NoteSet::WRITE;
    }
    if fflags & NOTE_ATTRIB != 0 {
        notes |= NoteSet::ATTRIBUTE;
    }
    if fflags & NOTE_LINK != 0 {
        notes |= NoteSet::LINK;
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::{departure, note_set};
    use crate::held::NoteSet;
    use libc::{
        NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
    };
    use specter_core::Departure;

    /// A revoke outranks a delete, and a delete a rename; the other flags say no departure.
    #[test]
    fn a_departure_is_a_revoke_then_a_delete_then_a_rename() {
        assert_eq!(departure(NOTE_REVOKE | NOTE_DELETE | NOTE_RENAME), Some(Departure::Revoked));
        assert_eq!(departure(NOTE_DELETE | NOTE_RENAME | NOTE_LINK), Some(Departure::Removed));
        assert_eq!(departure(NOTE_RENAME | NOTE_WRITE), Some(Departure::Renamed));
        assert_eq!(departure(NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK), None);
    }

    /// A write and an extend each write the object's data; the attribute and link flags say their
    /// own word; a departure flag says none of them.
    #[test]
    fn each_flag_says_its_word() {
        assert_eq!(note_set(NOTE_WRITE), NoteSet::WRITE);
        assert_eq!(note_set(NOTE_EXTEND), NoteSet::WRITE);
        assert_eq!(note_set(NOTE_ATTRIB), NoteSet::ATTRIBUTE);
        assert_eq!(note_set(NOTE_LINK | NOTE_DELETE), NoteSet::LINK);
        assert_eq!(note_set(NOTE_WRITE | NOTE_ATTRIB), NoteSet::WRITE | NoteSet::ATTRIBUTE);
        assert_eq!(note_set(NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE), NoteSet::default());
    }
}
