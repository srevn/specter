//! An anchor's tree as a read hands it back whole: its hash, an answer spliced into it, and the diff
//! of two.

use smallvec::smallvec;
use specter_core::{
    Diff, DirSnapshot, EntryPath, EntryRef, LeafEntry, ResourceKind, diff_dir_pair, diff_leaf,
    splice,
};
use std::sync::Arc;

/// What a read hands back of an anchor, whole: a file anchor's [`LeafEntry`], or a directory anchor's
/// `Arc<DirSnapshot>` (the recursive tree).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TreeSnapshot {
    File(LeafEntry),
    Dir(Arc<DirSnapshot>),
}

impl TreeSnapshot {
    /// Anchor-rooted snapshot hash. Dispatches to the variant's eager digest:
    /// [`DirSnapshot::dir_hash`] for `Dir`, [`LeafEntry::leaf_hash`] for `File`. Both are 128-bit
    /// SipHash-2-4 digests computed once at snapshot construction and stored as plain fields — the
    /// read is a field access, not a lazy-cache fill.
    #[must_use]
    pub fn hash(&self) -> u128 {
        match self {
            Self::Dir(listing) => listing.dir_hash(),
            Self::File(leaf) => leaf.leaf_hash(),
        }
    }

    /// The kind of the anchor it was read at.
    #[must_use]
    pub(crate) const fn kind(&self) -> ResourceKind {
        match self {
            Self::File(_) => ResourceKind::File,
            Self::Dir(_) => ResourceKind::Dir,
        }
    }

    /// Whether it shows no entry: a directory that lists none. A file's own leaf is the one entry
    /// it shows.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::File(_) => false,
            Self::Dir(listing) => listing.entries().is_empty(),
        }
    }

    /// This tree with `answer`, read at `root`, in place of what it holds there ([`splice`]), and
    /// what that was. `None` where it holds no place for it: a name on the way to `root` is no
    /// directory it lists, or `answer` is of the other kind.
    #[must_use]
    pub(crate) fn splice(&self, root: &EntryPath, answer: &Self) -> Option<(Self, Self)> {
        match (self, answer) {
            (Self::Dir(view), Self::Dir(answer)) => {
                let (view, prior) = splice(view, root.segments(), Arc::clone(answer))?;
                Some((Self::Dir(view), Self::Dir(Arc::clone(prior))))
            }
            (Self::File(_), Self::File(_)) if root.is_base() => {
                Some((answer.clone(), self.clone()))
            }
            (Self::Dir(_), Self::File(_)) | (Self::File(_), Self::File(_) | Self::Dir(_)) => None,
        }
    }
}

/// [`Diff`] over two parallel [`TreeSnapshot`] trees: what `new` shows over `old`.
///
/// Anchor-shape-dispatching surface: matches the [`TreeSnapshot`] variant pair to [`diff_dir_pair`]
/// (Dir/Dir) or [`diff_leaf`] (File/File). Per-list ordering is [`diff_dir_pair`]'s — stable
/// depth-first pre-order.
///
/// Where the anchor's name holds an object of the other kind, the old object is deleted and the new
/// one created, each with every entry it holds: as [`diff_leaf`] has a file anchor's identity change,
/// the anchor's own leaf at [`specter_core::EntryPath::BASE`].
#[must_use]
pub(crate) fn diff_tree(old: &TreeSnapshot, new: &TreeSnapshot) -> Diff {
    match (old, new) {
        (TreeSnapshot::Dir(old), TreeSnapshot::Dir(new)) => diff_dir_pair(old, new),
        (TreeSnapshot::File(old), TreeSnapshot::File(new)) => diff_leaf(old, new),
        (TreeSnapshot::Dir(old), TreeSnapshot::File(new)) => {
            Diff { created: smallvec![EntryRef::at_anchor(new)], ..Diff::all_deleted(old) }
        }
        (TreeSnapshot::File(old), TreeSnapshot::Dir(new)) => {
            Diff { deleted: smallvec![EntryRef::at_anchor(old)], ..Diff::all_created(new) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TreeSnapshot, diff_tree};
    use specter_core::testkit::{dir_snapshot, entry_path, file_leaf};
    use specter_core::{EntryKind, EntryPath, EntryRef};
    use std::sync::Arc;

    /// A file's leaf takes the place of another at the anchor, which is handed back, and nowhere
    /// below it; neither kind of tree holds a place for an answer of the other.
    #[test]
    fn splice_takes_an_answer_of_the_trees_own_kind_alone() {
        let listed = TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 7)]));
        let filed = TreeSnapshot::File(file_leaf(EntryKind::File, 9));
        let answer = TreeSnapshot::File(file_leaf(EntryKind::File, 10));
        let base = EntryPath::BASE;
        assert_eq!(filed.splice(&base, &answer), Some((answer.clone(), filed.clone())));
        assert_eq!(filed.splice(&entry_path("a"), &answer), None, "below a leaf");
        assert_eq!(filed.splice(&base, &listed), None, "a listing over a leaf");
        assert_eq!(listed.splice(&base, &answer), None, "a leaf over a listing");
    }

    #[test]
    fn diff_tree_across_a_kind_change_deletes_the_old_anchor_and_creates_the_new() {
        fn relative_paths(entries: &[EntryRef]) -> Vec<&str> {
            entries.iter().map(|e| e.relative.as_str()).collect()
        }
        let listed = TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 7)]));
        let filed = TreeSnapshot::File(file_leaf(EntryKind::File, 9));
        let forward = diff_tree(&listed, &filed);
        assert_eq!(
            (relative_paths(&forward.deleted), relative_paths(&forward.created)),
            (vec!["a"], vec![""])
        );
        let reverse = diff_tree(&filed, &listed);
        assert_eq!(
            (relative_paths(&reverse.deleted), relative_paths(&reverse.created)),
            (vec![""], vec!["a"])
        );
    }

    #[test]
    fn hash_returns_dir_hash_for_dir_variant() {
        let listing = dir_snapshot(&[]);
        let tree_snapshot = TreeSnapshot::Dir(Arc::clone(&listing));
        assert_eq!(tree_snapshot.hash(), listing.dir_hash());
    }

    #[test]
    fn hash_returns_leaf_hash_for_file_variant() {
        let leaf = file_leaf(EntryKind::File, 42);
        let tree_snapshot = TreeSnapshot::File(leaf.clone());
        assert_eq!(tree_snapshot.hash(), leaf.leaf_hash());
    }
}
