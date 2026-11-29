//! kqueue's flags, read: a note's flags are those raised since its last drain (`EV_CLEAR`), and a
//! drain gathers each watch's notes into one set, so one set can say several things.
//!
//! A flag that rides one hint with a registered one is raised though unregistered: an unlink raises
//! `NOTE_DELETE | NOTE_LINK` on a watch that registered the delete alone.

use crate::held::Said;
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
pub(super) fn said(fflags: u32) -> Said {
    let mut said = Said::default();
    if fflags & (NOTE_WRITE | NOTE_EXTEND) != 0 {
        said |= Said::WRITE;
    }
    if fflags & NOTE_ATTRIB != 0 {
        said |= Said::ATTRIBUTE;
    }
    if fflags & NOTE_LINK != 0 {
        said |= Said::LINK;
    }
    said
}

#[cfg(test)]
mod tests {
    use super::{departure, said};
    use crate::held::Said;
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
        assert_eq!(said(NOTE_WRITE), Said::WRITE);
        assert_eq!(said(NOTE_EXTEND), Said::WRITE);
        assert_eq!(said(NOTE_ATTRIB), Said::ATTRIBUTE);
        assert_eq!(said(NOTE_LINK | NOTE_DELETE), Said::LINK);
        assert_eq!(said(NOTE_WRITE | NOTE_ATTRIB), Said::WRITE | Said::ATTRIBUTE);
        assert_eq!(said(NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE), Said::default());
    }
}
