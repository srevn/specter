//! `Diff`, `EntryRef`, `Rename` — what one tree shows over another, entry by entry.
//!
//! [`crate::diff_dir_pair`] walks two listings lock-step and emits this flat shape, and
//! [`crate::diff_leaf`] the two leaves of a file anchor.
//!
//! Output ordering: each list is in stable depth-first pre-order — `BTreeMap` iteration
//! (lexicographic within a directory) plus fixed recursion, so a directory entry is immediately
//! followed by the entries of its subtree, before the directory's lexical siblings. Deterministic
//! and replay-stable (`Diff: PartialEq`) but **not** a flat lexicographic sort of `parent/child`
//! paths. `renamed` follows the old side's (deleted) traversal order, not a sort by `from`.
//! `modified` carries the *new* entry's `EntryRef` payload (downstream consumers read the new state).
//!
//! Hardlinks (same inode at several paths) collide in the `fs_id` rename map; later entry wins, a
//! stated limit.

use crate::inode::FsIdentity;
use crate::path::EntryPath;
use crate::snapshot::EntryKind;
use smallvec::SmallVec;

/// Classification of entry-level differences between two snapshots.
///
/// Each list is in stable depth-first pre-order (not a flat-lex sort); see module docs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Diff {
    pub created: SmallVec<[EntryRef; 4]>,
    pub deleted: SmallVec<[EntryRef; 4]>,
    pub modified: SmallVec<[EntryRef; 4]>,
    pub renamed: SmallVec<[Rename; 4]>,
}

impl Diff {
    /// `true` iff every list is empty — the snapshots agree on every entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.created.is_empty()
            && self.deleted.is_empty()
            && self.modified.is_empty()
            && self.renamed.is_empty()
    }
}

/// An entry a diff lists: its path under the diff's root, the root's own entry at a file anchor's
/// leaf ([`EntryRef::at_anchor`]), its kind and its identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryRef {
    pub relative: EntryPath,
    pub kind: EntryKind,
    pub fs_id: FsIdentity,
}

/// One object under another name, whatever took the name it left: another object there is an entry
/// of its own, created or renamed to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rename {
    pub from: EntryRef,
    pub to: EntryRef,
}
