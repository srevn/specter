//! `(ClassSet, Kind) → kqueue NOTE_* fflags`: what a watch registers for its slot's classes.
//!
//! | Class      | Dir bits                                  | File bits                                 |
//! |------------|-------------------------------------------|-------------------------------------------|
//! | `STRUCTURE`| `NOTE_WRITE \| NOTE_EXTEND \| NOTE_LINK`  | ∅                                         |
//! | `CONTENT`  | ∅                                         | `NOTE_WRITE \| NOTE_EXTEND \| NOTE_ATTRIB` |
//! | `METADATA` | ∅                                         | `NOTE_ATTRIB \| NOTE_LINK`                 |
//!
//! A truncation, an `O_TRUNC` open and a modification time set by hand raise the attribute flag
//! alone, so `content` registers it on a file, and the drain judges the flag by what moved. A
//! directory registers it under no mask: its own attributes are no part of what a read compares.
//! The link flag is a file's link count, and on a directory the `..` of a subdirectory its listing
//! gained or lost.

use crate::bind::Kind;
use libc::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
};
use specter_core::ClassSet;

/// A watch's own departure — its deletion, its rename, its revoke — registered whatever its slot's
/// classes: the engine is owed every departure.
pub(super) const IDENTITY_FLOOR: u32 = NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE;

/// The fflags a watch on an object of `kind` registers for `events`: always [`IDENTITY_FLOOR`].
#[must_use]
pub(super) const fn class_set_to_fflags(events: ClassSet, kind: Kind) -> u32 {
    let mut fflags = IDENTITY_FLOOR;
    match kind {
        Kind::Dir => {
            if events.intersects(ClassSet::STRUCTURE) {
                fflags |= NOTE_WRITE | NOTE_EXTEND | NOTE_LINK;
            }
        }
        Kind::File => {
            if events.intersects(ClassSet::CONTENT) {
                fflags |= NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB;
            }
            if events.intersects(ClassSet::METADATA) {
                fflags |= NOTE_ATTRIB | NOTE_LINK;
            }
        }
    }
    fflags
}

#[cfg(test)]
mod tests {
    use super::{IDENTITY_FLOOR, class_set_to_fflags};
    use crate::bind::Kind;
    use libc::{
        NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_WRITE,
    };
    use specter_core::ClassSet;

    /// `IDENTITY_FLOOR` membership is a load-bearing invariant; pin it explicitly so a refactor that
    /// drops a bit is a test failure.
    #[test]
    fn identity_floor_includes_delete_rename_revoke() {
        assert_ne!(IDENTITY_FLOOR & NOTE_DELETE, 0, "DELETE missing from floor");
        assert_ne!(IDENTITY_FLOOR & NOTE_RENAME, 0, "RENAME missing from floor");
        assert_ne!(IDENTITY_FLOOR & NOTE_REVOKE, 0, "REVOKE missing from floor");
        // Floor does NOT include WRITE/EXTEND/ATTRIB/LINK — those are class-gated.
        assert_eq!(IDENTITY_FLOOR & NOTE_WRITE, 0, "floor leaks WRITE");
        assert_eq!(IDENTITY_FLOOR & NOTE_EXTEND, 0, "floor leaks EXTEND");
        assert_eq!(IDENTITY_FLOOR & NOTE_ATTRIB, 0, "floor leaks ATTRIB");
        assert_eq!(IDENTITY_FLOOR & NOTE_LINK, 0, "floor leaks LINK");
    }

    /// EMPTY × any-kind always degrades to identity-floor only. This is the v1 fallback for
    /// fixture-defaulted `ClassSet::EMPTY` watches.
    #[test]
    fn empty_class_set_yields_identity_floor_only() {
        for kind in [Kind::Dir, Kind::File] {
            assert_eq!(
                class_set_to_fflags(ClassSet::EMPTY, kind),
                IDENTITY_FLOOR,
                "EMPTY × {kind:?} leaked non-floor bits"
            );
        }
    }

    // ── STRUCTURE ────────────────────────────────────────────────────

    #[test]
    fn structure_on_dir_adds_write_extend_link() {
        let f = class_set_to_fflags(ClassSet::STRUCTURE, Kind::Dir);
        assert_eq!(
            f,
            IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_LINK,
            "STRUCTURE × Dir wrong"
        );
    }

    #[test]
    fn structure_on_file_is_noop() {
        // STRUCTURE is dir-only; on File it contributes no extra bits.
        assert_eq!(class_set_to_fflags(ClassSet::STRUCTURE, Kind::File), IDENTITY_FLOOR);
    }

    // ── CONTENT ──────────────────────────────────────────────────────

    /// A truncation raises the attribute flag alone: content registers it on a file, and not the
    /// link flag.
    #[test]
    fn content_on_file_adds_write_extend_attrib() {
        let f = class_set_to_fflags(ClassSet::CONTENT, Kind::File);
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB);
    }

    #[test]
    fn content_on_dir_is_noop() {
        // CONTENT is file-only; on Dir it contributes no extra bits.
        assert_eq!(class_set_to_fflags(ClassSet::CONTENT, Kind::Dir), IDENTITY_FLOOR);
    }

    // ── METADATA ─────────────────────────────────────────────────────

    /// A directory registers no attribute flag under any mask, and its link flag is structure's.
    #[test]
    fn metadata_on_dir_is_noop() {
        assert_eq!(class_set_to_fflags(ClassSet::METADATA, Kind::Dir), IDENTITY_FLOOR);
    }

    #[test]
    fn metadata_on_file_adds_attrib_and_link() {
        // NOTE_LINK on a File is METADATA (hardlink count change).
        let f = class_set_to_fflags(ClassSet::METADATA, Kind::File);
        assert_eq!(f, IDENTITY_FLOOR | NOTE_ATTRIB | NOTE_LINK);
    }

    // ── Combinations ─────────────────────────────────────────────────

    #[test]
    fn structure_and_content_on_dir_only_structure_applies() {
        // STRUCTURE | CONTENT on Dir: STRUCTURE wins; CONTENT is no-op.
        let f = class_set_to_fflags(ClassSet::STRUCTURE | ClassSet::CONTENT, Kind::Dir);
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_LINK);
    }

    #[test]
    fn structure_and_content_on_file_only_content_applies() {
        // STRUCTURE | CONTENT on File: CONTENT wins; STRUCTURE is no-op. This is the
        // `DEFAULT_SUBTREE_ROOT` × file-leaf case.
        let f = class_set_to_fflags(ClassSet::DEFAULT_SUBTREE_ROOT, Kind::File);
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB);
    }

    #[test]
    fn content_and_metadata_on_file_yields_full_file_mask() {
        // The `DEFAULT_PER_FILE` mask × File anchor.
        let f = class_set_to_fflags(ClassSet::DEFAULT_PER_FILE, Kind::File);
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK);
    }

    #[test]
    fn all_classes_on_dir_yields_full_dir_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let f = class_set_to_fflags(all, Kind::Dir);
        // Dir gets STRUCTURE (W|E|L); CONTENT and METADATA are no-ops.
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_LINK);
    }

    #[test]
    fn all_classes_on_file_yields_full_file_mask() {
        let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
        let f = class_set_to_fflags(all, Kind::File);
        // File gets CONTENT (W|E|A) + METADATA (A|L); STRUCTURE is no-op.
        assert_eq!(f, IDENTITY_FLOOR | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK);
    }

    /// Re-translation determinism: the function is pure, so the same inputs always yield the same
    /// fflags. This protects the diff-skip optimization in `KqueueWatcher::watch`: two equal
    /// `(events, kind)` pairs must produce identical u32s.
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
            for kind in [Kind::Dir, Kind::File] {
                let a = class_set_to_fflags(events, kind);
                let b = class_set_to_fflags(events, kind);
                assert_eq!(a, b, "{events:?} × {kind:?} not deterministic");
            }
        }
    }
}
