//! An anchor's tree as a read hands it back whole: its hash, an answer spliced into it, a bound entry
//! compared with it, and the diff of two.

use smallvec::smallvec;
use specter_core::{
    ChildEntry, Diff, DirChild, DirMetadata, DirSnapshot, EntryKind, EntryPath, EntryRef,
    EntryStat, FsIdentity, LeafEntry, ResourceKind, diff_dir_pair, diff_leaf, listing_at, splice,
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
    pub(in crate::watch) const fn kind(&self) -> ResourceKind {
        match self {
            Self::File(_) => ResourceKind::File,
            Self::Dir(_) => ResourceKind::Dir,
        }
    }

    /// The identity of the object it was read of.
    #[must_use]
    pub(in crate::watch) fn fs_id(&self) -> FsIdentity {
        match self {
            Self::File(leaf) => leaf.fs_id(),
            Self::Dir(listing) => listing.root_metadata().fs_id(),
        }
    }

    /// Whether it shows no entry: a directory that lists none. A file's own leaf is the one entry
    /// it shows.
    #[must_use]
    pub(in crate::watch) fn is_empty(&self) -> bool {
        match self {
            Self::File(_) => false,
            Self::Dir(listing) => listing.entries().is_empty(),
        }
    }

    /// This tree with `answer`, read at `root`, in place of what it holds there ([`splice`]), and
    /// what that was. `None` where it holds no place for it: a name on the way to `root` is no
    /// directory it lists, or `answer` is of the other kind.
    #[must_use]
    pub(in crate::watch) fn splice(&self, root: &EntryPath, answer: &Self) -> Option<(Self, Self)> {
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

    /// How `bound`, a bind's stat of the entry `names` lead to from the anchor, of the anchor itself
    /// where there are none, stands against this tree's read of that entry. `None` where it holds
    /// no such read: of a name it does not list, or of one below a leaf.
    #[must_use]
    pub(in crate::watch) fn compare(
        &self, names: &[&str], bound: EntryStat,
    ) -> Option<ViewVerdict> {
        Some(match (self, names) {
            (Self::File(leaf), []) => ViewVerdict::leaf(leaf, bound),
            (Self::Dir(root), []) => ViewVerdict::dir(root.root_metadata(), bound),
            (Self::Dir(root), [above @ .., name]) => {
                match listing_at(root, above.iter().copied())?.entries().get(*name)? {
                    ChildEntry::Leaf(leaf) => ViewVerdict::leaf(leaf, bound),
                    ChildEntry::Dir(DirChild::Covered(listing)) => {
                        ViewVerdict::dir(listing.root_metadata(), bound)
                    }
                    ChildEntry::Dir(DirChild::Uncovered(read) | DirChild::Denied(read)) => {
                        ViewVerdict::identity(*read, bound)
                    }
                }
            }
            // A file lists nothing.
            (Self::File(_), [_, ..]) => return None,
        })
    }
}

/// How an entry a bind found stands against a tree's read of it ([`TreeSnapshot::compare`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::watch) enum ViewVerdict {
    /// The bind found what the tree holds.
    AsRead,
    /// The object the tree holds, moved since it was read: a directory's listing, or a file.
    Moved(ResourceKind),
    /// Another object under the name.
    Other,
}

impl ViewVerdict {
    /// A leaf read as `leaf`: as read where the bind found a regular file of its identity and stamp.
    fn leaf(leaf: &LeafEntry, bound: EntryStat) -> Self {
        match bound {
            EntryStat::File { fs_id, stamp }
                if leaf.kind() == EntryKind::File && leaf.fs_id() == fs_id =>
            {
                if leaf.stamp() == Some(stamp) {
                    Self::AsRead
                } else {
                    Self::Moved(ResourceKind::File)
                }
            }
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }

    /// A directory listed under `read`.
    fn dir(read: DirMetadata, bound: EntryStat) -> Self {
        match bound {
            EntryStat::Dir(metadata) if metadata.fs_id() == read.fs_id() => {
                if metadata == read {
                    Self::AsRead
                } else {
                    Self::Moved(ResourceKind::Dir)
                }
            }
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }

    /// A directory the tree holds by its identity alone, `read`: a boundary, which the shape does
    /// not list, or one no walk could read.
    fn identity(read: FsIdentity, bound: EntryStat) -> Self {
        match bound {
            EntryStat::Dir(metadata) if metadata.fs_id() == read => Self::AsRead,
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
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
pub(in crate::watch) fn diff_tree(old: &TreeSnapshot, new: &TreeSnapshot) -> Diff {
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
    use super::{TreeSnapshot, ViewVerdict, diff_tree};
    use specter_core::testkit::{
        covered_at, denied, dir_snapshot, dir_snapshot_nested_at, entry_path, file_leaf, leaf,
        uncovered,
    };
    use specter_core::{
        DirMetadata, EntryKind, EntryPath, EntryRef, EntryStat, FsIdentity, ResourceKind, Stamp,
    };
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    /// A regular file's stat, as the fixtures' leaves are read: size `size`, mtime the epoch.
    fn file(inode: u64, size: u64) -> EntryStat {
        EntryStat::File {
            fs_id: FsIdentity::synthetic(inode, 0),
            stamp: Stamp::synthetic(size, UNIX_EPOCH),
        }
    }

    /// A directory's stat, its mtime `secs` past the epoch the fixtures' listings are stamped at.
    fn dir(inode: u64, secs: u64) -> EntryStat {
        EntryStat::Dir(DirMetadata::synthetic(
            UNIX_EPOCH + Duration::from_secs(secs),
            FsIdentity::synthetic(inode, 0),
        ))
    }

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

    /// The compare tells a read entry from a moved one, whose kind it says, and from another object
    /// under its name: for a leaf, by identity, kind and stamp; for a listed directory, the root
    /// among them, by identity and stamp; for one held by its identity alone, by that. A name the
    /// tree lacks and one below a leaf have no read to compare.
    #[test]
    fn the_compare_tells_a_read_entry_from_a_moved_one_and_another_object() {
        let listed = TreeSnapshot::Dir(dir_snapshot_nested_at(
            1,
            &[
                ("f", leaf(EntryKind::File, 2)),
                ("link", leaf(EntryKind::Symlink, 3)),
                ("d", covered_at(4, &[("g", leaf(EntryKind::File, 5))])),
                ("rim", uncovered(6)),
                ("shut", denied(7)),
            ],
        ));
        let filed = TreeSnapshot::File(file_leaf(EntryKind::File, 8));
        let as_read = Some(ViewVerdict::AsRead);
        let moved = |kind| Some(ViewVerdict::Moved(kind));
        let other = Some(ViewVerdict::Other);
        for (tree, names, bound, verdict) in [
            (&listed, "", dir(1, 0), as_read),
            (&listed, "", dir(1, 1), moved(ResourceKind::Dir)),
            (&listed, "", dir(9, 0), other),
            (&listed, "f", file(2, 0), as_read),
            (&listed, "f", file(2, 1), moved(ResourceKind::File)),
            (&listed, "f", file(9, 0), other),
            // A directory of the file's number, and a file of the link's.
            (&listed, "f", dir(2, 0), other),
            (&listed, "link", file(3, 0), other),
            (&listed, "d", dir(4, 0), as_read),
            (&listed, "d", dir(4, 1), moved(ResourceKind::Dir)),
            (&listed, "d", dir(9, 0), other),
            (&listed, "d/g", file(5, 0), as_read),
            // No stamp of it is held.
            (&listed, "rim", dir(6, 9), as_read),
            (&listed, "rim", dir(9, 0), other),
            (&listed, "shut", dir(7, 9), as_read),
            (&listed, "absent", file(9, 0), None),
            (&listed, "f/below", file(9, 0), None),
            (&filed, "", file(8, 0), as_read),
            (&filed, "", file(9, 0), other),
            (&filed, "below", file(9, 0), None),
        ] {
            let names: Vec<_> = names.split_terminator('/').collect();
            assert_eq!(tree.compare(&names, bound), verdict, "{names:?}, found as {bound:?}");
        }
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
