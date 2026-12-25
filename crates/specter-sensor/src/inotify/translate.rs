//! `(ClassSet, WatchKind) → inotify mask`: what a watch registers for its slot's classes.
//!
//! | Class       | Dir bits                                                  | File bits                     |
//! |-------------|-----------------------------------------------------------|-------------------------------|
//! | `STRUCTURE` | `IN_CREATE \| IN_DELETE \| IN_MOVED_FROM \| IN_MOVED_TO`  | ∅                             |
//! | `CONTENT`   | ∅                                                         | `IN_MODIFY \| IN_CLOSE_WRITE` |
//! | `METADATA`  | ∅                                                         | ∅                             |
//!
//! Every file watch registers `IN_ATTRIB`, whatever its slot's classes: it is the one record raised
//! where the watched name is unlinked while another link or an open descriptor keeps the inode, and
//! the one a `touch` raises; it is a link count's record too, inotify raising no link record. A
//! directory registers it under no mask: its own attributes are no part of what a read compares.
//!
//! A store through a shared mapping raises no record of its own: the file's stamps move at the
//! store's write fault (`mm/memory.c fault_dirty_shared_page`, or the file system's own
//! `page_mkwrite`), and `IN_CLOSE_WRITE` is its one record, raised when the file's last reference
//! goes (`fs/file_table.c __fput`), which the mapping holds: at the close, at the `munmap` where
//! the descriptor closed first, at the writer's exit, or when a process it left behind lets go.
//!
//! ## The flags an add leaves out
//!
//! - `IN_EXCL_UNLINK` drops what is done to a file through a name since removed
//!   (`fs/notify/fsnotify.c fsnotify_handle_inode_event`): a writer that opened that name goes on,
//!   and the file's other names would hear nothing of it.
//! - `IN_DONT_FOLLOW` refuses the add: it is made through `/proc/self/fd/N`, a magic symlink the
//!   kernel resolves to the inode the descriptor is on, and would be taken itself. The bind's open
//!   follows no symlink at the name ([`crate::bind::open`]).
//! - `IN_ONLYDIR` guards an add made by name: the bind reads the kind off the descriptor it adds by.

use crate::bind::WatchKind;
use libc::{
    IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MODIFY, IN_MOVE_SELF,
    IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
};
use specter_core::ClassSet;

/// A watch's own departure — its deletion, its move, its volume's unmount — registered whatever its
/// slot's classes: the engine is owed every departure.
const IDENTITY_FLOOR: u32 = IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT;

/// The mask a watch on an object of `kind` registers for `events`: always [`IDENTITY_FLOOR`], and
/// `IN_ATTRIB` on a file.
#[must_use]
pub(super) const fn class_set_to_mask(events: ClassSet, kind: WatchKind) -> u32 {
    let mut mask = IDENTITY_FLOOR;
    match kind {
        WatchKind::Dir => {
            if events.intersects(ClassSet::STRUCTURE) {
                mask |= IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
            }
        }
        WatchKind::File => {
            mask |= IN_ATTRIB;
            if events.intersects(ClassSet::CONTENT) {
                mask |= IN_MODIFY | IN_CLOSE_WRITE;
            }
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::{IDENTITY_FLOOR, class_set_to_mask};
    use crate::bind::WatchKind;
    use libc::{
        IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MODIFY, IN_MOVE_SELF,
        IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
    };
    use specter_core::ClassSet;

    /// `IDENTITY_FLOOR` membership is a load-bearing invariant; pin it explicitly so a refactor that
    /// drops a bit fails this test.
    #[test]
    fn identity_floor_includes_delete_move_unmount() {
        assert_ne!(IDENTITY_FLOOR & IN_DELETE_SELF, 0, "DELETE_SELF missing");
        assert_ne!(IDENTITY_FLOOR & IN_MOVE_SELF, 0, "MOVE_SELF missing");
        assert_ne!(IDENTITY_FLOOR & IN_UNMOUNT, 0, "UNMOUNT missing");
        // The floor must NOT include any class-gated bits.
        assert_eq!(IDENTITY_FLOOR & IN_CREATE, 0, "floor leaks CREATE");
        assert_eq!(IDENTITY_FLOOR & IN_MODIFY, 0, "floor leaks MODIFY");
        assert_eq!(IDENTITY_FLOOR & IN_ATTRIB, 0, "floor leaks ATTRIB");
    }

    /// EMPTY registers the floor on a directory, and `IN_ATTRIB` beside it on a file: every file
    /// watch hears its name unlinked while its inode is held.
    #[test]
    fn empty_class_set_yields_the_floor_and_a_files_attrib() {
        assert_eq!(class_set_to_mask(ClassSet::EMPTY, WatchKind::Dir), IDENTITY_FLOOR);
        assert_eq!(class_set_to_mask(ClassSet::EMPTY, WatchKind::File), IDENTITY_FLOOR | IN_ATTRIB);
    }

    // ── STRUCTURE ─────────────────────────────────────────────────────

    #[test]
    fn structure_on_dir_adds_create_delete_moved_from_to() {
        let mask = class_set_to_mask(ClassSet::STRUCTURE, WatchKind::Dir);
        assert_eq!(
            mask,
            IDENTITY_FLOOR | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO,
            "STRUCTURE × Dir wrong"
        );
    }

    #[test]
    fn structure_on_file_is_noop() {
        // STRUCTURE is dir-only; on File it contributes no extra bits.
        assert_eq!(
            class_set_to_mask(ClassSet::STRUCTURE, WatchKind::File),
            IDENTITY_FLOOR | IN_ATTRIB,
        );
    }

    // ── CONTENT ───────────────────────────────────────────────────────

    #[test]
    fn content_on_file_adds_modify_close_write() {
        let mask = class_set_to_mask(ClassSet::CONTENT, WatchKind::File);
        assert_eq!(mask, IDENTITY_FLOOR | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB);
    }

    #[test]
    fn content_on_dir_is_noop() {
        // CONTENT is file-only; on Dir it contributes no extra bits.
        assert_eq!(class_set_to_mask(ClassSet::CONTENT, WatchKind::Dir), IDENTITY_FLOOR,);
    }

    // ── METADATA ──────────────────────────────────────────────────────

    /// A directory registers no attribute record under any mask.
    #[test]
    fn metadata_on_dir_is_noop() {
        let mask = class_set_to_mask(ClassSet::METADATA, WatchKind::Dir);
        assert_eq!(mask, IDENTITY_FLOOR);
    }

    /// A file's metadata is heard by the attribute record every file watch registers.
    #[test]
    fn metadata_on_file_adds_nothing_more() {
        let mask = class_set_to_mask(ClassSet::METADATA, WatchKind::File);
        assert_eq!(mask, IDENTITY_FLOOR | IN_ATTRIB);
    }

    // ── Combinations ──────────────────────────────────────────────────

    #[test]
    fn structure_and_content_on_dir_only_structure_applies() {
        let mask = class_set_to_mask(ClassSet::STRUCTURE | ClassSet::CONTENT, WatchKind::Dir);
        assert_eq!(mask, IDENTITY_FLOOR | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO,);
    }

    #[test]
    fn default_subtree_root_on_file_yields_content_only() {
        // STRUCTURE | CONTENT × File = CONTENT (STRUCTURE no-op on File).
        let mask = class_set_to_mask(ClassSet::DEFAULT_SUBTREE_ROOT, WatchKind::File);
        assert_eq!(mask, IDENTITY_FLOOR | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB);
    }

    #[test]
    fn all_classes_on_dir_yields_full_dir_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let mask = class_set_to_mask(all, WatchKind::Dir);
        // Dir gets STRUCTURE (CREATE | DELETE | MOVED_*); CONTENT and METADATA are no-ops on Dir.
        assert_eq!(mask, IDENTITY_FLOOR | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO,);
    }

    #[test]
    fn all_classes_on_file_yields_full_file_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let mask = class_set_to_mask(all, WatchKind::File);
        // File gets ATTRIB + CONTENT (MODIFY | CLOSE_WRITE); STRUCTURE and METADATA add nothing.
        assert_eq!(mask, IDENTITY_FLOOR | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB);
    }
}
