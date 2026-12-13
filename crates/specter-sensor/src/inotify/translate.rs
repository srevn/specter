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
//! directory registers it under no mask: its own attributes are no part of what a read compares. A
//! directory watch adds `IN_ONLYDIR` at install, a flag of the add and no event
//! (`super::watcher::install_mask`).
//!
//! A store through a shared mapping raises no record of its own: the file's stamps move at the
//! store's write fault (`mm/memory.c fault_dirty_shared_page`, or the file system's own
//! `page_mkwrite`), and `IN_CLOSE_WRITE` is its one record, raised when the file's last reference
//! goes (`fs/file_table.c __fput`), which the mapping holds: at the close, at the `munmap` where
//! the descriptor closed first, at the writer's exit, or when a process it left behind lets go.
//!
//! ## Why no `IN_DONT_FOLLOW`
//!
//! kqueue's `O_NOFOLLOW` symlink defense lives at the file-open seam, and the inotify port preserves
//! that discipline by passing `O_NOFOLLOW` to the [`crate::inotify::ffi::open_o_path`] step that
//! fronts every `add_watch`. The follow-up `inotify_add_watch` is then issued on a `/proc/self/fd/N`
//! magic-symlink path, which the kernel resolves to the exact inode the fd refers to.
//!
//! Including `IN_DONT_FOLLOW` would tell the kernel to *not* follow the `/proc/self/fd/N` magic
//! symlink — i.e., to install on the symlink itself rather than the inode it points at. The kernel
//! rejects such installs (`EACCES` on a regular-file underlying inode; `ENOTDIR` when `IN_ONLYDIR`
//! is also set) because magic symlinks aren't watchable inodes. The user-path symlink defense is
//! satisfied entirely by `O_NOFOLLOW`; adding `IN_DONT_FOLLOW` would actively break the race-free
//! install.

use crate::bind::WatchKind;
use libc::{
    IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_EXCL_UNLINK, IN_MODIFY,
    IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_UNMOUNT,
};
use specter_core::ClassSet;

/// A watch's own departure — its deletion, its move, its volume's unmount — registered whatever its
/// slot's classes: the engine is owed every departure.
pub(super) const IDENTITY_FLOOR: u32 = IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT;

/// Defensive flags applied on every `inotify_add_watch`:
///
/// - `IN_EXCL_UNLINK` — stop firing events on an unlinked-but-still-open inode. kqueue auto-removes
///   the registration when the fd closes; inotify's path-based registration would otherwise keep
///   delivering `IN_MODIFY` on a deleted inode held open by a writer. Setting `IN_EXCL_UNLINK` aligns
///   inotify's semantics with kqueue's "registration ends when the inode is unreachable."
///
/// Symlink defense lives at the file-open seam (`O_NOFOLLOW` on
/// [`crate::inotify::ffi::open_o_path`]), not in the install mask — see the module docs above.
/// `IN_DONT_FOLLOW` is incompatible with the `/proc/self/fd/N` race-free install path and is
/// therefore not included here.
pub(super) const ADD_WATCH_DEFENCE: u32 = IN_EXCL_UNLINK;

/// The mask a watch on an object of `kind` registers for `events`: always [`IDENTITY_FLOOR`] and
/// [`ADD_WATCH_DEFENCE`], and `IN_ATTRIB` on a file.
#[must_use]
pub(super) const fn class_set_to_mask(events: ClassSet, kind: WatchKind) -> u32 {
    let mut mask = IDENTITY_FLOOR | ADD_WATCH_DEFENCE;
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
    use super::{ADD_WATCH_DEFENCE, IDENTITY_FLOOR, class_set_to_mask};
    use crate::bind::WatchKind;
    use libc::{
        IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW,
        IN_EXCL_UNLINK, IN_MODIFY, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_ONLYDIR,
        IN_UNMOUNT,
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

    /// `ADD_WATCH_DEFENCE` membership is the kqueue-parity invariant (`IN_EXCL_UNLINK` mirrors
    /// kqueue's auto-detach on unlink-then-fd-close). Symlink defense lives at the file-open seam
    /// (`open_o_path`'s `O_NOFOLLOW`), not in the install mask — see module docs.
    #[test]
    fn add_watch_defence_pins_excl_unlink() {
        assert_ne!(ADD_WATCH_DEFENCE & IN_EXCL_UNLINK, 0, "EXCL_UNLINK missing");
    }

    /// `ADD_WATCH_DEFENCE` must not include `IN_DONT_FOLLOW` — it would break the `/proc/self/fd/N`
    /// race-free install path.
    #[test]
    fn add_watch_defence_excludes_dont_follow() {
        assert_eq!(
            ADD_WATCH_DEFENCE & IN_DONT_FOLLOW,
            0,
            "ADD_WATCH_DEFENCE must not OR IN_DONT_FOLLOW: combined with /proc/self/fd/N \
             the kernel rejects the install (EACCES on a regular-file inode; ENOTDIR \
             with IN_ONLYDIR). O_NOFOLLOW at open() is the symlink defense."
        );
    }

    /// `ADD_WATCH_DEFENCE` must not include `IN_ONLYDIR` either — that directional flag is applied
    /// per-install in `super::install_mask` only when the resource is a Dir. Including it
    /// unconditionally would reject every File watch.
    #[test]
    fn add_watch_defence_excludes_onlydir() {
        assert_eq!(
            ADD_WATCH_DEFENCE & IN_ONLYDIR,
            0,
            "ADD_WATCH_DEFENCE must not OR IN_ONLYDIR: it's a per-install directional \
             flag the watcher OR-s only on Dir watches via install_mask."
        );
    }

    /// EMPTY registers the floor and the defence on a directory, and `IN_ATTRIB` beside them on a
    /// file: every file watch hears its name unlinked while its inode is held.
    #[test]
    fn empty_class_set_yields_floor_and_defence_and_a_files_attrib() {
        let floor = IDENTITY_FLOOR | ADD_WATCH_DEFENCE;
        assert_eq!(class_set_to_mask(ClassSet::EMPTY, WatchKind::Dir), floor);
        assert_eq!(class_set_to_mask(ClassSet::EMPTY, WatchKind::File), floor | IN_ATTRIB);
    }

    // ── STRUCTURE ─────────────────────────────────────────────────────

    #[test]
    fn structure_on_dir_adds_create_delete_moved_from_to() {
        let mask = class_set_to_mask(ClassSet::STRUCTURE, WatchKind::Dir);
        assert_eq!(
            mask,
            IDENTITY_FLOOR
                | ADD_WATCH_DEFENCE
                | IN_CREATE
                | IN_DELETE
                | IN_MOVED_FROM
                | IN_MOVED_TO,
            "STRUCTURE × Dir wrong"
        );
    }

    #[test]
    fn structure_on_file_is_noop() {
        // STRUCTURE is dir-only; on File it contributes no extra bits.
        assert_eq!(
            class_set_to_mask(ClassSet::STRUCTURE, WatchKind::File),
            IDENTITY_FLOOR | ADD_WATCH_DEFENCE | IN_ATTRIB,
        );
    }

    // ── CONTENT ───────────────────────────────────────────────────────

    #[test]
    fn content_on_file_adds_modify_close_write() {
        let mask = class_set_to_mask(ClassSet::CONTENT, WatchKind::File);
        assert_eq!(
            mask,
            IDENTITY_FLOOR | ADD_WATCH_DEFENCE | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB
        );
    }

    #[test]
    fn content_on_dir_is_noop() {
        // CONTENT is file-only; on Dir it contributes no extra bits.
        assert_eq!(
            class_set_to_mask(ClassSet::CONTENT, WatchKind::Dir),
            IDENTITY_FLOOR | ADD_WATCH_DEFENCE,
        );
    }

    // ── METADATA ──────────────────────────────────────────────────────

    /// A directory registers no attribute record under any mask.
    #[test]
    fn metadata_on_dir_is_noop() {
        let mask = class_set_to_mask(ClassSet::METADATA, WatchKind::Dir);
        assert_eq!(mask, IDENTITY_FLOOR | ADD_WATCH_DEFENCE);
    }

    /// A file's metadata is heard by the attribute record every file watch registers.
    #[test]
    fn metadata_on_file_adds_nothing_more() {
        let mask = class_set_to_mask(ClassSet::METADATA, WatchKind::File);
        assert_eq!(mask, IDENTITY_FLOOR | ADD_WATCH_DEFENCE | IN_ATTRIB);
    }

    // ── Combinations ──────────────────────────────────────────────────

    #[test]
    fn structure_and_content_on_dir_only_structure_applies() {
        let mask = class_set_to_mask(ClassSet::STRUCTURE | ClassSet::CONTENT, WatchKind::Dir);
        assert_eq!(
            mask,
            IDENTITY_FLOOR
                | ADD_WATCH_DEFENCE
                | IN_CREATE
                | IN_DELETE
                | IN_MOVED_FROM
                | IN_MOVED_TO,
        );
    }

    #[test]
    fn default_subtree_root_on_file_yields_content_only() {
        // STRUCTURE | CONTENT × File = CONTENT (STRUCTURE no-op on File).
        let mask = class_set_to_mask(ClassSet::DEFAULT_SUBTREE_ROOT, WatchKind::File);
        assert_eq!(
            mask,
            IDENTITY_FLOOR | ADD_WATCH_DEFENCE | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB
        );
    }

    #[test]
    fn all_classes_on_dir_yields_full_dir_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let mask = class_set_to_mask(all, WatchKind::Dir);
        // Dir gets STRUCTURE (CREATE | DELETE | MOVED_*); CONTENT and METADATA are no-ops on Dir.
        assert_eq!(
            mask,
            IDENTITY_FLOOR
                | ADD_WATCH_DEFENCE
                | IN_CREATE
                | IN_DELETE
                | IN_MOVED_FROM
                | IN_MOVED_TO,
        );
    }

    #[test]
    fn all_classes_on_file_yields_full_file_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let mask = class_set_to_mask(all, WatchKind::File);
        // File gets ATTRIB + CONTENT (MODIFY | CLOSE_WRITE); STRUCTURE and METADATA add nothing.
        assert_eq!(
            mask,
            IDENTITY_FLOOR | ADD_WATCH_DEFENCE | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB
        );
    }

    /// Re-translation determinism: pure function ⇒ same input always yields the same mask. Protects
    /// the diff-skip optimization the watcher's `watch` relies on.
    #[test]
    fn translate_is_deterministic() {
        for events in [
            ClassSet::EMPTY,
            ClassSet::STRUCTURE,
            ClassSet::CONTENT,
            ClassSet::METADATA,
            ClassSet::DEFAULT_SUBTREE_ROOT,
            ClassSet::DEFAULT_PER_FILE,
            ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
        ] {
            for kind in [WatchKind::Dir, WatchKind::File] {
                let first = class_set_to_mask(events, kind);
                let second = class_set_to_mask(events, kind);
                assert_eq!(first, second, "{events:?} × {kind:?} not deterministic");
            }
        }
    }
}
