//! kqueue `(flags, fflags, kind)` → `FsEvent` mapping.
//!
//! A single `kevent` may carry multiple NOTE flags (e.g., `NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB`
//! on a file truncate + chmod). We emit at most one `FsEvent` per kevent by priority order:
//!
//! ```text
//! Revoked > Removed > Renamed > <NOTE_LINK kind-aware> > StructureChanged > ContentChanged > MetadataChanged
//! ```
//!
//! The terminal flags (`NOTE_REVOKE` / `NOTE_DELETE` / `NOTE_RENAME`) are exclusive — once one fires,
//! no further events arrive on the fd. Pairing a non-terminal flag with a terminal one (the kernel
//! can do this when flags coalesce) reports the terminal: emitting both would be noise the engine
//! doesn't act on. The non-terminal `ContentChanged` / `MetadataChanged` coalescing is acceptable
//! because the engine's `Settling` state debounces either as "something changed; reschedule."
//!
//! `NOTE_LINK` is kind-aware: on a Dir it's a structural signal (subdirectory created/removed via
//! `..` backref count change); on a File it's a metadata signal (hardlink count change via
//! `ln`/`unlink`). Placed before WRITE/EXTEND in the priority order so a coalesced `(LINK | WRITE)`
//! kevent on a File maps to `MetadataChanged` rather than `ContentChanged`. On a Dir both branches
//! collapse to `StructureChanged` so ordering is observationally irrelevant — but placing LINK first
//! makes the structural intent explicit.
//!
//! `flags` carries `EV_*` bits (e.g., `EV_EOF` from the kernel's auto-detach signal); v1 ignores
//! them. The terminal `FsEvent` is the only signal the engine acts on, and `EV_EOF` always coincides
//! with a terminal `fflag`.

use crate::bind::Kind;
use libc::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
};
use specter_core::FsEvent;

/// Map a single kevent's flags into at most one `FsEvent`. Returns `None` if the event carries no
/// actionable signal (e.g., `EV_EOF` alone, or registration acks where no NOTE bit is set).
pub(super) const fn kevent_to_fs_event(_flags: u16, fflags: u32, kind: Kind) -> Option<FsEvent> {
    // Terminal flags first — if any fires, that's the only thing the engine cares about.
    if fflags & NOTE_REVOKE != 0 {
        return Some(FsEvent::Revoked);
    }
    if fflags & NOTE_DELETE != 0 {
        return Some(FsEvent::Removed);
    }
    if fflags & NOTE_RENAME != 0 {
        return Some(FsEvent::Renamed);
    }

    // NOTE_LINK is kind-aware. On a Dir, link-count changes via child-dir creation / removal (the
    // parent's `..` backref count shifts); the engine treats that as `StructureChanged`. On a File,
    // NOTE_LINK fires on hardlink ops (`ln`, `unlink` on a hardlinked inode) — a metadata signal
    // under the class taxonomy.
    //
    // Placed before the WRITE/EXTEND arm so a coalesced `(LINK | WRITE)` kevent on a File yields
    // MetadataChanged (LINK semantics dominate the hardlink-count interpretation). On a Dir both
    // branches yield StructureChanged so ordering is observationally irrelevant — the explicit
    // ordering documents intent.
    if fflags & NOTE_LINK != 0 {
        return Some(match kind {
            Kind::Dir => FsEvent::StructureChanged,
            Kind::File => FsEvent::MetadataChanged,
        });
    }

    // Non-terminal: WRITE / EXTEND collapse based on resource kind. A dir's NOTE_WRITE is "an entry
    // in this dir changed" — the engine treats that as `StructureChanged` (probe the dir, diff
    // against current). A file's NOTE_WRITE is `ContentChanged` (file content changed; probe the
    // file's kind/size/mtime).
    if fflags & (NOTE_WRITE | NOTE_EXTEND) != 0 {
        return Some(match kind {
            Kind::Dir => FsEvent::StructureChanged,
            Kind::File => FsEvent::ContentChanged,
        });
    }

    if fflags & NOTE_ATTRIB != 0 {
        return Some(FsEvent::MetadataChanged);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::kevent_to_fs_event;
    use crate::bind::Kind;
    use libc::{
        NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
    };
    use specter_core::FsEvent;

    // ── Terminal priority ─────────────────────────────────────────────

    #[test]
    fn revoke_takes_priority() {
        let fflags = NOTE_REVOKE | NOTE_DELETE | NOTE_WRITE;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::Revoked));
    }

    #[test]
    fn remove_takes_priority_over_rename() {
        let fflags = NOTE_DELETE | NOTE_RENAME;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::Removed));
    }

    #[test]
    fn rename_takes_priority_over_write() {
        let fflags = NOTE_RENAME | NOTE_WRITE;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::Renamed));
    }

    #[test]
    fn terminal_takes_priority_over_link() {
        // Terminal flags (REVOKE / DELETE / RENAME) outrank LINK — once the vnode has been reaped,
        // the link-count signal is moot.
        let fflags = NOTE_DELETE | NOTE_LINK;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::Removed));
    }

    // ── WRITE / EXTEND ────────────────────────────────────────────────

    #[test]
    fn write_on_dir_is_structure_changed() {
        assert_eq!(kevent_to_fs_event(0, NOTE_WRITE, Kind::Dir), Some(FsEvent::StructureChanged));
    }

    #[test]
    fn write_on_file_is_content_changed() {
        assert_eq!(kevent_to_fs_event(0, NOTE_WRITE, Kind::File), Some(FsEvent::ContentChanged));
    }

    #[test]
    fn extend_alone_collapses_with_write() {
        assert_eq!(kevent_to_fs_event(0, NOTE_EXTEND, Kind::File), Some(FsEvent::ContentChanged));
        assert_eq!(kevent_to_fs_event(0, NOTE_EXTEND, Kind::Dir), Some(FsEvent::StructureChanged));
    }

    // ── ATTRIB ────────────────────────────────────────────────────────

    #[test]
    fn attrib_alone_is_metadata() {
        assert_eq!(kevent_to_fs_event(0, NOTE_ATTRIB, Kind::File), Some(FsEvent::MetadataChanged));
    }

    #[test]
    fn attrib_with_write_emits_write() {
        // WRITE > ATTRIB; the engine's debouncing handles the metadata change as part of the same
        // Settling burst.
        let fflags = NOTE_ATTRIB | NOTE_WRITE;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::ContentChanged));
    }

    // ── NOTE_LINK is kind-aware ───────────────────────────────────────

    #[test]
    fn link_on_dir_is_structure_changed() {
        // NOTE_LINK on a Dir == subdirectory was added/removed (the `..` backref count changed).
        // Structural signal.
        assert_eq!(kevent_to_fs_event(0, NOTE_LINK, Kind::Dir), Some(FsEvent::StructureChanged));
    }

    #[test]
    fn link_on_file_is_metadata_changed() {
        // NOTE_LINK on a File == hardlink count changed (via `ln`, `unlink` on a hardlinked inode).
        // Metadata signal.
        assert_eq!(kevent_to_fs_event(0, NOTE_LINK, Kind::File), Some(FsEvent::MetadataChanged));
    }

    #[test]
    fn link_takes_priority_over_write_on_file() {
        // Ordering: LINK before WRITE. On a File, a coalesced (LINK | WRITE) kevent maps to
        // MetadataChanged — the link-count shift is the dominant signal even when content also
        // changed in the same kernel batch.
        let fflags = NOTE_LINK | NOTE_WRITE;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::File), Some(FsEvent::MetadataChanged));
    }

    #[test]
    fn link_with_write_on_dir_remains_structure_changed() {
        // On a Dir, both LINK and WRITE map to StructureChanged. The LINK arm runs first per the
        // priority order, but the result is observationally identical regardless of which arm fires.
        let fflags = NOTE_LINK | NOTE_WRITE;
        assert_eq!(kevent_to_fs_event(0, fflags, Kind::Dir), Some(FsEvent::StructureChanged));
    }

    // ── No-actionable-signal fallthrough ──────────────────────────────

    #[test]
    fn no_actionable_signal_returns_none() {
        assert_eq!(kevent_to_fs_event(0, 0, Kind::File), None);
        assert_eq!(kevent_to_fs_event(0, 0, Kind::Dir), None);
    }
}
